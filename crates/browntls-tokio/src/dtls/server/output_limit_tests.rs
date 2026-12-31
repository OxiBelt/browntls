//! A post-handshake CertificateRequest that the retained output has no room
//! for ends its association once. The tickets that fill it are longer than
//! an `Acceptor` lets a connection issue, so this one is made without.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use browntls_core::client::danger::HandshakeSignatureValid;
use browntls_core::dtls::ClientConnection;
use browntls_core::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls_core::version::TLS13;
use browntls_core::{
    AlertDescription, ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore,
    SignatureScheme,
};

use super::tests::{cookies, empty_config, insert, provider};
use super::*;

/// Issues opaque 40 kB tickets that never resume.
#[derive(Debug)]
struct LargeTickets;

impl browntls_core::server::ProducesTickets for LargeTickets {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        3600
    }

    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        Some(vec![0; 40_000])
    }

    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// A client verifier whose root hints are empty until `grown` is set.
#[derive(Debug)]
struct GrowingHints {
    inner: Arc<dyn ClientCertVerifier>,
    hints: Vec<DistinguishedName>,
    grown: AtomicBool,
}

impl ClientCertVerifier for GrowingHints {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        match self.grown.load(Ordering::Relaxed) {
            true => &self.hints,
            false => &[],
        }
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A connected client and server whose two 40 kB tickets await their ACK.
fn connected(
    verifier: Arc<dyn ClientCertVerifier>,
    (cert, key): (CertificateDer<'static>, PrivateKeyDer<'static>),
    peer: SocketAddr,
) -> (ClientConnection, ServerConnection) {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert.clone()], key.clone_key())
        .unwrap();
    config.enable_post_handshake_auth = true;
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .unwrap();
    config.hello_retry_cookies = Some(cookies());
    config.request_client_auth_after_handshake = true;
    config.ticketer = Arc::new(LargeTickets);
    config.send_tls13_tickets = 2;
    let settings = Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    let mut server =
        ServerConnection::new_with_settings(Arc::new(config), &address_bytes(peer), settings)
            .unwrap();
    let mut out = Vec::new();
    for _ in 0..8 {
        while client.write_datagram(&mut out, Duration::ZERO).unwrap() {
            server.read_datagram(&mut out, Duration::ZERO).unwrap();
            out.clear();
        }
        while server.is_handshaking() && server.write_datagram(&mut out, Duration::ZERO).unwrap() {
            client.read_datagram(&mut out, Duration::ZERO).unwrap();
            out.clear();
        }
    }
    assert!(!server.is_handshaking());
    (client, server)
}

#[tokio::test]
async fn the_event_server_reports_a_retained_output_failure_once() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    // 128 KiB cannot retain both tickets and a request with 60 kB of CA
    // hints. The tickets leave room for the request the verifier would ask
    // for when they are issued; its hints grow only afterwards.
    let verifier = Arc::new(GrowingHints {
        inner: WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap(),
        hints: (0..60)
            .map(|i| DistinguishedName::in_sequence(&[i; 1000]))
            .collect(),
        grown: AtomicBool::new(false),
    });
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = client_socket.local_addr().unwrap();
    let (mut client, conn) = connected(verifier.clone(), (cert, key), peer);
    let mut server = UdpServer::new(empty_config(), socket).unwrap();
    insert(&mut server, peer, conn);
    server.set_read_timeout(Some(Duration::from_secs(10)));

    verifier.grown.store(true, Ordering::Relaxed);
    let err = server.request_client_auth(peer).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        err.get_ref()
            .and_then(|source| source.downcast_ref::<Error>()),
        Some(&Error::DtlsHandshakeOutputLimitExceeded)
    );
    let mut buf = vec![0; MAX_DATAGRAM];
    let received = tokio::time::timeout(Duration::from_secs(10), client_socket.recv(&mut buf));
    let len = received.await.unwrap().unwrap();
    assert_eq!(
        client
            .read_datagram(&mut buf[..len], Duration::ZERO)
            .unwrap_err(),
        Error::AlertReceived(AlertDescription::InternalError)
    );
    assert!(matches!(
        server.next_event().await.unwrap(),
        ServerEvent::Failed(addr, Error::DtlsHandshakeOutputLimitExceeded) if addr == peer
    ));
    assert!(server.connection(peer).is_none());
    server.set_read_timeout(Some(Duration::ZERO));
    assert_eq!(
        server.next_event().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let _ = server.next_event().await;
    assert!(server.remove(peer).is_none(), "failed peer is retired");
}
