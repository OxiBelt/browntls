//! A connection that skipped the cookie exchange and exhausted its
//! amplification allowance: the server neither sends nor spins on its
//! timers, and sends again once the client's address is validated.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::boxed::Box;
use alloc::vec;
use std::thread;

use super::*;
use crate::client::ResolvesClientCert;
use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use crate::crypto::native::ticketer::AeadTicketProducer;
use crate::dtls::{ClientConnection, Settings, UdpClient};
use crate::enums::{AlertDescription, HandshakeType, SignatureScheme};
use crate::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use crate::server::danger::{ClientCertVerified, ClientCertVerifier};
use crate::sign::CertifiedKey;
use crate::ticketer::TicketRotator;
use crate::verify::DigitallySignedStruct;
use crate::{ClientConfig, DistinguishedName, NamedGroup, ServerConfig};

/// Accepts any server: this test is about the amplification limit.
#[derive(Debug)]
struct AcceptAnything;

impl ServerCertVerifier for AcceptAnything {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Offers post-handshake authentication without a certificate.
#[derive(Debug)]
struct NoCertificate;

impl ResolvesClientCert for NoCertificate {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Asks for a certificate that no client here sends.
impl ClientCertVerifier for AcceptAnything {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Err(Error::General("unexpected certificate".into()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        ServerCertVerifier::verify_tls12_signature(self, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        ServerCertVerifier::verify_tls13_signature(self, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ServerCertVerifier::supported_verify_schemes(self)
    }
}

/// A client offering 0-RTT with an X25519 key share, and a server that
/// accepts it on single-use tickets.
fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut provider = crate::crypto::native::compat_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    let provider = Arc::new(provider);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(crate::versions::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    server.hello_retry_cookies = Some(Arc::new(
        TicketRotator::new(3600, || Ok(Box::new(AeadTicketProducer::new()?))).unwrap(),
    ));
    server.max_early_data_size = 1024;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(crate::versions::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnything))
        .with_no_client_auth();
    client.enable_early_data = true;
    (Arc::new(client), Arc::new(server))
}

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

/// Runs `server` in a thread, echoing, until a client closed; returns it.
fn serve_one(mut server: UdpServer) -> thread::JoinHandle<UdpServer> {
    thread::spawn(move || {
        loop {
            match server.next_event().unwrap() {
                ServerEvent::Received(peer, data) => server.send_to(&data, peer).unwrap(),
                ServerEvent::Closed(_) => return server,
                ServerEvent::Connected(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
    })
}

#[test]
fn an_exhausted_allowance_blocks_without_spinning_until_validation() {
    let (client_config, server_config) = configs();
    let settings = Settings::default().with_early_data_without_cookie();
    let mut server = UdpServer::new_with_settings(
        server_config,
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        settings,
    )
    .unwrap();
    server.set_read_timeout(Some(Duration::from_secs(10)));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .connect(server.socket().local_addr().unwrap())
        .unwrap();
    let addr = socket.local_addr().unwrap();

    // Tickets issued to this address.
    let thread = serve_one(server);
    let mut client = UdpClient::connect(client_config.clone(), localhost(), socket).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.send(b"tickets").unwrap();
    assert_eq!(client.recv(&mut [0; 16]).unwrap(), 7);
    assert!(client.connection().tls13_tickets_received() > 0);
    client.close().unwrap();
    let mut server = thread.join().unwrap();
    let socket = client.into_parts().1;

    // A resuming ClientHello with early data: the server answers it
    // without the cookie exchange.
    let mut conn = ClientConnection::new(client_config, localhost()).unwrap();
    let mut out = Vec::new();
    assert!(conn.write_datagram(&mut out, Duration::ZERO).unwrap());
    socket.send(&out).unwrap();
    out.clear();
    conn.send_early_data(b"zero", &mut out).unwrap();
    socket.send(&out).unwrap();
    match server.next_event().unwrap() {
        ServerEvent::EarlyData(peer, data) => assert_eq!((peer, &data[..]), (addr, &b"zero"[..])),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(server.handshakes(), 1);
    let entry = server.peers.get_mut(&addr).unwrap();
    assert!(entry.conn.skipped_cookie_exchange() && !entry.conn.is_address_validated());

    // The first flight went out; now the allowance is used up.
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buf = vec![0; MAX_DATAGRAM];
    let mut flight = Vec::new();
    while let Ok(len) = socket.recv(&mut buf) {
        flight.push(buf[..len].to_vec());
    }
    assert!(!flight.is_empty());
    entry.conn.inner.dtls_mut().note_sent_datagram(1 << 20);

    // Past two retransmission timeouts: nothing is sent, the timer backs
    // off rather than staying due, and the connection is kept.
    server.set_read_timeout(Some(Duration::from_millis(100)));
    let until = Instant::now() + Duration::from_millis(3500);
    let mut dues = Vec::new();
    while Instant::now() < until {
        let err = server.next_event().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let now = server.now();
        let entry = server.peers.get(&addr).expect("kept");
        assert!(!entry.conn.wants_write(now));
        let due = entry.scheduled.expect("a timer");
        // A timer that fell due during the last look is run next time.
        assert!(
            due + Duration::from_millis(50) > now,
            "the timer does not spin: {due:?} <= {now:?}"
        );
        if dues.last() != Some(&due) {
            dues.push(due);
        }
        assert!(socket.recv(&mut buf).is_err(), "nothing is sent");
    }
    // Rearmed after each retransmission timeout, always later.
    assert!((2..=4).contains(&dues.len()), "{dues:?}");
    assert!(dues.windows(2).all(|pair| pair[0] < pair[1]), "{dues:?}");

    // The client answers the first flight: its handshake keys validate
    // its address, and the server completes the handshake and sends.
    for datagram in &mut flight {
        conn.read_datagram(datagram, Duration::ZERO).unwrap();
    }
    assert!(!conn.is_handshaking() && conn.is_early_data_accepted());
    out.clear();
    while conn.write_datagram(&mut out, Duration::ZERO).unwrap() {
        socket.send(&out).unwrap();
        out.clear();
    }
    server.set_read_timeout(Some(Duration::from_secs(10)));
    match server.next_event().unwrap() {
        ServerEvent::Connected(peer) => assert_eq!(peer, addr),
        other => panic!("unexpected {other:?}"),
    }
    assert!(server.connection(addr).unwrap().is_address_validated());
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert!(socket.recv(&mut buf).unwrap() > 0, "sending resumes");
}

/// The retained-output limit trips while the server writes (as a KeyUpdate
/// for the confidentiality limit can): the fatal alert still reaches the
/// client.
#[test]
fn an_output_limit_met_while_writing_sends_the_alert() {
    let (client_config, server_config) = configs();
    let mut server =
        UdpServer::new(server_config, UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(10)));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .connect(server.socket().local_addr().unwrap())
        .unwrap();
    let client = thread::spawn(move || {
        let mut client = UdpClient::connect(client_config, localhost(), socket).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(10)));
        client.recv(&mut [0; 16]).unwrap_err()
    });
    let peer = match server.next_event().unwrap() {
        ServerEvent::Connected(peer) => peer,
        other => panic!("unexpected {other:?}"),
    };
    // Fill the retained output behind the connection's checks, as only a
    // message queued while writing does.
    let dtls = server.peers.get_mut(&peer).unwrap().conn.inner.dtls_mut();
    while !dtls.output_limit_exceeded {
        dtls.queue_handshake(&[u8::from(HandshakeType::Finished), 0, 0, 0]);
    }
    server.flush_peer(peer);
    match server.events.pop_front() {
        Some(ServerEvent::Failed(address, error)) => {
            assert_eq!(address, peer);
            assert_eq!(error, Error::DtlsHandshakeOutputLimitExceeded);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(server.connection(peer).is_none());
    let err = client.join().unwrap();
    assert_eq!(
        err.get_ref()
            .and_then(|source| source.downcast_ref::<Error>()),
        Some(&Error::AlertReceived(AlertDescription::InternalError)),
        "{err}"
    );
}

/// A post-handshake CertificateRequest that the retained output has no
/// room for ends the association, and is reported once.
#[test]
fn a_retained_output_failure_of_a_request_is_reported_once() {
    let (client_config, server_config) = configs();
    let mut client_config = Arc::unwrap_or_clone(client_config);
    client_config.client_auth_cert_resolver = Arc::new(NoCertificate);
    client_config.enable_post_handshake_auth = true;
    let mut server_config = Arc::unwrap_or_clone(server_config);
    server_config.verifier = Arc::new(AcceptAnything);
    server_config.request_client_auth_after_handshake = true;
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut server = UdpServer::new(Arc::new(server_config), socket).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(10)));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .connect(server.socket().local_addr().unwrap())
        .unwrap();
    let client = thread::spawn(move || {
        let mut client = UdpClient::connect(Arc::new(client_config), localhost(), socket).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(10)));
        client.recv(&mut [0; 16]).unwrap_err()
    });
    let peer = match server.next_event().unwrap() {
        ServerEvent::Connected(peer) => peer,
        other => panic!("unexpected {other:?}"),
    };
    // Retain as many messages as fit: tickets leave room for eight more.
    let dtls = server.peers.get_mut(&peer).unwrap().conn.inner.dtls_mut();
    let finished = [u8::from(HandshakeType::Finished), 0, 0, 0];
    while dtls.has_room_for_ticket(&finished, 0) {
        dtls.queue_handshake(&finished);
    }
    for _ in 0..8 {
        dtls.queue_handshake(&finished);
    }
    assert!(!dtls.output_limit_exceeded);
    let limit = |err: &io::Error| {
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        err.get_ref()
            .and_then(|source| source.downcast_ref::<Error>())
            .cloned()
    };
    let err = server.request_client_auth(peer).unwrap_err();
    assert_eq!(limit(&err), Some(Error::DtlsHandshakeOutputLimitExceeded));
    match server.next_event().unwrap() {
        ServerEvent::Failed(address, error) => {
            assert_eq!(address, peer);
            assert_eq!(error, Error::DtlsHandshakeOutputLimitExceeded);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(server.connection(peer).is_none());
    server.set_read_timeout(Some(Duration::ZERO));
    let err = server.next_event().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        limit(&client.join().unwrap()),
        Some(Error::AlertReceived(AlertDescription::InternalError))
    );
}

/// A query whose connection went before its event was read is not
/// reported, unlike the events behind it.
#[test]
fn a_query_nobody_waits_for_is_not_reported() {
    use crate::revocation::RevocationCheck;

    let (_, config) = configs();
    let mut server = UdpServer::new(config, UdpSocket::bind("127.0.0.1:0").unwrap()).unwrap();
    let check = RevocationCheck::pending([0; 32], vec![], vec![0x30, 0], |_| {
        Ok(RevocationCheck::Complete(None))
    });
    let RevocationCheck::Pending(pending) = check else {
        panic!("a pending check");
    };
    let peer = SocketAddr::from(([127, 0, 0, 1], 1));
    let query = pending.query().clone();
    server
        .events
        .push_back(ServerEvent::RevocationPending(peer, query));
    server.events.push_back(ServerEvent::Closed(peer));
    assert!(matches!(server.pop_event(), Some(ServerEvent::Closed(_))));
}
