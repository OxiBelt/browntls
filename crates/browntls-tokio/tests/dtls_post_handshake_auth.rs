//! Post-handshake client authentication (RFC 9147 §5.8.4) through the
//! Tokio DTLS event server and session handles, over loopback.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use browntls_core::client::danger::HandshakeSignatureValid;
use browntls_core::pki_types::{CertificateDer, UnixTime};
use browntls_core::revocation::{PeerEvidence, RevocationCheck};
use browntls_core::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls_core::server::{PostHandshakeAuthStatus, WebPkiClientVerifier};
use browntls_core::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme,
};
use browntls_tokio::dtls::{
    Recv, ServerEvent, SessionDriver, SessionLimits, UdpClient, UdpListener, UdpServer, UdpSession,
};
use common::{Pki, localhost, provider};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(10);
const TLS13: &browntls_core::SupportedProtocolVersion = &browntls_core::version::TLS13;

/// A server that verifies clients against `pki`'s CA after the
/// handshake.
fn server_config(pki: &Pki) -> Arc<ServerConfig> {
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
        .build()
        .unwrap();
    server_config_with(pki, verifier)
}

/// A server that authenticates clients with `verifier` after the
/// handshake.
fn server_config_with(pki: &Pki, verifier: Arc<dyn ClientCertVerifier>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
    #[cfg(feature = "native")]
    let cookies = Arc::new(
        browntls_core::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .unwrap(),
    );
    #[cfg(not(feature = "native"))]
    let cookies = browntls_core::crypto::rustcrypto::Ticketer::new().unwrap();
    config.hello_retry_cookies = Some(cookies);
    config.send_tls13_tickets = 0;
    config.request_client_auth_after_handshake = true;
    Arc::new(config)
}

/// A client that trusts `pki`'s server and presents `client`'s
/// certificate, offering post-handshake authentication when `offer` is
/// set.
fn client_config(pki: &Pki, client: &Pki, offer: bool) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[TLS13])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_client_auth_cert(client.client_chain.clone(), client.client_key())
        .unwrap();
    config.enable_post_handshake_auth = offer;
    Arc::new(config)
}

async fn client(config: Arc<ClientConfig>, server: SocketAddr) -> UdpClient {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    let mut client = UdpClient::new(config, localhost(), socket).unwrap();
    client.set_timeout(Some(DEADLINE));
    client
}

async fn client_with_settings(
    config: Arc<ClientConfig>,
    server: SocketAddr,
    settings: browntls_core::dtls::Settings,
) -> UdpClient {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    let mut client = UdpClient::new_with_settings(config, localhost(), socket, settings).unwrap();
    client.set_timeout(Some(DEADLINE));
    client
}

/// A server and a client that completed their handshake, with client
/// authentication deferred when the client offers it.
async fn connected(pki: &Pki, client_pki: &Pki, offer: bool) -> (UdpServer, UdpClient, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut server = UdpServer::new(server_config(pki), socket).unwrap();
    server.set_read_timeout(Some(DEADLINE));
    let mut client = client(client_config(pki, client_pki, offer), address).await;
    let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
    handshake.unwrap();
    let peer = client.socket().local_addr().unwrap();
    assert!(matches!(event.unwrap(), ServerEvent::Connected(addr) if addr == peer));
    // A client that does not offer is authenticated during the handshake.
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.peer_certificates().is_none(), offer);
    assert_eq!(conn.post_handshake_auth_offered(), offer);
    (server, client, peer)
}

#[tokio::test]
async fn the_event_server_authenticates_a_client_after_the_handshake() {
    timeout(DEADLINE, async {
        let mut buf = [0; 64];
        let pki = Pki::new();
        let (mut server, mut client, peer) = connected(&pki, &pki, true).await;
        let unknown = SocketAddr::from(([127, 0, 0, 1], 0));
        assert_eq!(
            server
                .request_client_auth(unknown)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );

        for round in 1..=2 {
            server.request_client_auth(peer).await.unwrap();
            // One request at a time; the association carries on.
            assert_eq!(
                server.request_client_auth(peer).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            // The client answers while it receives.
            let (received, event) = tokio::join!(client.recv(&mut buf), async {
                let event = server.next_event().await.unwrap();
                server.send_to(b"authenticated", peer).await.unwrap();
                event
            });
            assert_eq!(received.unwrap(), Recv::Data(13));
            assert!(matches!(
                event,
                ServerEvent::ClientAuthCompleted(addr, PostHandshakeAuthStatus::Authenticated)
                    if addr == peer
            ));
            assert_eq!(
                server
                    .connection(peer)
                    .unwrap()
                    .peer_certificates()
                    .unwrap(),
                pki.client_chain
            );
            assert_eq!(client.connection().post_handshake_auth_responses(), round);
        }

        // A request made through the connection is reported too.
        server
            .connection_mut(peer)
            .unwrap()
            .request_client_auth()
            .unwrap();
        let (received, event) = tokio::join!(client.recv(&mut buf), async {
            let event = server.next_event().await.unwrap();
            server.send_to(b"again", peer).await.unwrap();
            event
        });
        assert_eq!(received.unwrap(), Recv::Data(5));
        assert!(matches!(
            event,
            ServerEvent::ClientAuthCompleted(addr, PostHandshakeAuthStatus::Authenticated)
                if addr == peer
        ));
        assert_eq!(client.connection().post_handshake_auth_responses(), 3);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn minimum_retained_output_setting_completes_handshake_and_repeated_pha() {
    timeout(DEADLINE, async {
        let mut buf = [0; 64];
        let pki = Pki::new();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut server = UdpServer::new(server_config(&pki), socket).unwrap();
        server.set_read_timeout(Some(DEADLINE));
        let settings = browntls_core::dtls::Settings::default()
            .with_max_retained_handshake_bytes(128 * 1024)
            .unwrap();
        let mut client =
            client_with_settings(client_config(&pki, &pki, true), address, settings).await;
        let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
        handshake.unwrap();
        let peer = client.socket().local_addr().unwrap();
        assert!(matches!(event.unwrap(), ServerEvent::Connected(addr) if addr == peer));

        for round in 1..=3 {
            server.request_client_auth(peer).await.unwrap();
            let (received, event) = tokio::join!(client.recv(&mut buf), async {
                let event = server.next_event().await.unwrap();
                server.send_to(b"authenticated", peer).await.unwrap();
                event
            });
            assert_eq!(received.unwrap(), Recv::Data(13));
            assert!(matches!(
                event,
                ServerEvent::ClientAuthCompleted(addr, PostHandshakeAuthStatus::Authenticated)
                    if addr == peer
            ));
            assert_eq!(client.connection().post_handshake_auth_responses(), round);
        }
    })
    .await
    .unwrap();
}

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

#[tokio::test]
async fn the_event_server_reports_a_retained_output_failure_once() {
    timeout(DEADLINE, async {
        let pki = Pki::new();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        // Two 40 kB tickets await their ACK when the server asks for a
        // certificate with 60 kB of CA hints: 128 KiB cannot retain all
        // three. The tickets leave room for the request the verifier
        // would ask for when they are issued; its hints grow only
        // afterwards.
        let verifier = Arc::new(GrowingHints {
            inner: WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
                .build()
                .unwrap(),
            hints: (0..60)
                .map(|i| DistinguishedName::in_sequence(&[i; 1000]))
                .collect(),
            grown: AtomicBool::new(false),
        });
        let mut config = (*server_config_with(&pki, verifier.clone())).clone();
        config.ticketer = Arc::new(LargeTickets);
        config.send_tls13_tickets = 2;
        let settings = browntls_core::dtls::Settings::default()
            .with_max_retained_handshake_bytes(128 * 1024)
            .unwrap();
        let mut server = UdpServer::new_with_settings(Arc::new(config), socket, settings).unwrap();
        server.set_read_timeout(Some(DEADLINE));
        let mut client = client(client_config(&pki, &pki, true), address).await;
        let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
        handshake.unwrap();
        let peer = client.socket().local_addr().unwrap();
        assert!(matches!(event.unwrap(), ServerEvent::Connected(addr) if addr == peer));

        verifier.grown.store(true, Ordering::Relaxed);
        let err = server.request_client_auth(peer).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            err.get_ref()
                .and_then(|source| source.downcast_ref::<Error>()),
            Some(&Error::DtlsHandshakeOutputLimitExceeded)
        );
        let err = client.recv(&mut [0; 64]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            err.get_ref()
                .and_then(|source| source.downcast_ref::<Error>()),
            Some(&Error::AlertReceived(
                browntls_core::AlertDescription::InternalError
            ))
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
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_event_server_refuses_a_request_the_client_did_not_offer() {
    timeout(DEADLINE, async {
        let pki = Pki::new();
        let (mut server, mut client, peer) = connected(&pki, &pki, false).await;
        assert_eq!(
            server.request_client_auth(peer).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            server
                .connection(peer)
                .unwrap()
                .post_handshake_auth_status(),
            None
        );
        client.send(b"still here").await.unwrap();
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Received(addr, data) if addr == peer && data == b"still here"
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_refused_certificate_fails_the_event_servers_peer() {
    timeout(DEADLINE, async {
        let mut buf = [0; 64];
        // A certificate from another CA.
        let pki = Pki::new();
        let stranger = Pki::new();
        let (mut server, mut client, peer) = connected(&pki, &stranger, true).await;
        server.request_client_auth(peer).await.unwrap();
        let (received, event) = tokio::join!(client.recv(&mut buf), server.next_event());
        assert!(matches!(event.unwrap(), ServerEvent::Failed(addr, _) if addr == peer));
        assert_eq!(received.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(server.connection(peer).is_none());
        assert_eq!(
            server.request_client_auth(peer).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    })
    .await
    .unwrap();
}

async fn listener(pki: &Pki) -> (SocketAddr, UdpListener, SessionDriver) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (listener, driver) =
        UdpListener::new(server_config(pki), socket, SessionLimits::default()).unwrap();
    (address, listener, driver)
}

async fn accept(listener: &mut UdpListener, client: &mut UdpClient) -> UdpSession {
    let (handshake, accepted) = tokio::join!(client.complete_handshake(), listener.accept());
    handshake.unwrap();
    accepted.unwrap()
}

async fn drive(driver: SessionDriver, application: impl Future<Output = ()>) {
    let (result, ()) = timeout(DEADLINE, async { tokio::join!(driver.run(), application) })
        .await
        .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn a_session_requests_client_authentication_and_learns_the_outcome() {
    let pki = Pki::new();
    let (address, mut listener, driver) = listener(&pki).await;
    let mut offering = client(client_config(&pki, &pki, true), address).await;
    let mut silent = client(client_config(&pki, &pki, false), address).await;
    drive(driver, async move {
        let mut buf = [0; 64];
        let mut session = accept(&mut listener, &mut offering).await;
        let mut other = accept(&mut listener, &mut silent).await;
        drop(listener);
        assert_eq!(session.client_auth_status(), None);

        session.request_client_auth().await.unwrap();
        let (received, status) = tokio::join!(offering.recv(&mut buf), async {
            let status = session.client_auth_completed().await.unwrap();
            session.send(b"authenticated").await.unwrap();
            status
        });
        assert_eq!(received.unwrap(), Recv::Data(13));
        assert_eq!(status, PostHandshakeAuthStatus::Authenticated);
        assert_eq!(
            session.client_auth_status(),
            Some(PostHandshakeAuthStatus::Authenticated)
        );
        assert_eq!(offering.connection().post_handshake_auth_responses(), 1);

        // A client that did not offer: refused, and the session stays open.
        assert_eq!(
            other.request_client_auth().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        silent.send(b"still here").await.unwrap();
        assert_eq!(other.recv().await.unwrap(), Some(b"still here".to_vec()));
        assert_eq!(other.client_auth_status(), None);

        // The outcome waits for a second request; cancellation consumes
        // nothing.
        assert!(
            timeout(Duration::from_millis(10), session.client_auth_completed())
                .await
                .is_err()
        );
        session.request_client_auth().await.unwrap();
        let (received, status) = tokio::join!(offering.recv(&mut buf), async {
            let status = session.client_auth_completed().await.unwrap();
            session.send(b"again").await.unwrap();
            status
        });
        assert_eq!(received.unwrap(), Recv::Data(5));
        assert_eq!(status, PostHandshakeAuthStatus::Authenticated);

        session.close().await.unwrap();
        assert_eq!(
            session.client_auth_completed().await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            session.request_client_auth().await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        drop((session, other));
    })
    .await;
}

#[tokio::test]
async fn a_refused_certificate_ends_the_session() {
    let pki = Pki::new();
    let stranger = Pki::new();
    let (address, mut listener, driver) = listener(&pki).await;
    let mut client = client(client_config(&pki, &stranger, true), address).await;
    drive(driver, async move {
        let mut buf = [0; 64];
        let mut session = accept(&mut listener, &mut client).await;
        drop(listener);
        session.request_client_auth().await.unwrap();
        let (received, status) =
            tokio::join!(client.recv(&mut buf), session.client_auth_completed());
        assert_eq!(received.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(status.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(session.client_auth_status(), None);
        assert_eq!(
            session.recv().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(session);
    })
    .await;
}

/// Verifies with `pki`'s CA, then asks for a live OCSP lookup, which the
/// UDP adapters do not support.
#[derive(Debug)]
struct DeferringVerifier(Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for DeferringVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.0.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_client_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_client_cert(end_entity, intermediates, now)?;
        Ok(RevocationCheck::pending(
            [0; 32],
            vec![],
            vec![0x30, 0],
            |_| Ok(RevocationCheck::Complete(None)),
        ))
    }

    fn revocation_enabled(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[tokio::test]
async fn a_live_ocsp_lookup_fails_the_event_servers_peer() {
    timeout(DEADLINE, async {
        let pki = Pki::new();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
                .build()
                .unwrap();
        let config = server_config_with(&pki, Arc::new(DeferringVerifier(verifier)));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut server = UdpServer::new(config, socket).unwrap();
        server.set_read_timeout(Some(DEADLINE));
        let mut client = client(client_config(&pki, &pki, true), address).await;
        let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
        handshake.unwrap();
        let peer = client.socket().local_addr().unwrap();
        assert!(matches!(event.unwrap(), ServerEvent::Connected(addr) if addr == peer));

        server.request_client_auth(peer).await.unwrap();
        // The client answers; the server fails the peer instead of waiting.
        client.set_timeout(Some(Duration::from_millis(200)));
        let mut buf = [0; 64];
        let (received, event) = tokio::join!(client.recv(&mut buf), server.next_event());
        assert_eq!(received.unwrap_err().kind(), io::ErrorKind::TimedOut);
        match event.unwrap() {
            ServerEvent::Failed(addr, err) => {
                assert_eq!(addr, peer);
                assert!(err.to_string().contains("OCSP"), "{err}");
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert_eq!(client.connection().post_handshake_auth_responses(), 1);
        assert!(server.connection(peer).is_none());
    })
    .await
    .unwrap();
}
