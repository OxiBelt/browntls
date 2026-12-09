// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider) after `cases/dtls_udp.rs`,
// whose helpers they use.
//
// Post-handshake client authentication (RFC 9147 §5.8.4) through the
// blocking `dtls::UdpServer` and `dtls::UdpClient`.

use browntls_core::client::ResolvesClientCert;
use browntls_core::client::danger::HandshakeSignatureValid;
use browntls_core::pki_types::{CertificateDer, UnixTime};
use browntls_core::revocation::{PeerEvidence, RevocationCheck};
use browntls_core::server::PostHandshakeAuthStatus;
use browntls_core::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls_core::sign::CertifiedKey;
use browntls_core::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
};

/// A client that offers post-handshake authentication with `client`'s
/// credentials when `offer` is set.
fn pha_client(server: &Chain, client: &Chain, offer: bool) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(server))
        .with_client_auth_cert(client.cert_chain(), client.private_key())
        .unwrap();
    config.enable_post_handshake_auth = offer;
    Arc::new(config)
}

/// A server that authenticates clients with `verifier` after the
/// handshake.
fn pha_server(server: &Chain, verifier: Arc<dyn ClientCertVerifier>) -> UdpServer {
    pha_server_with(server, verifier, dtls::Settings::default(), |_| {})
}

/// Like [`pha_server`], with `settings` and a configuration changed by
/// `adjust`.
fn pha_server_with(
    server: &Chain,
    verifier: Arc<dyn ClientCertVerifier>,
    settings: dtls::Settings,
    adjust: impl FnOnce(&mut ServerConfig),
) -> UdpServer {
    let mut config = pha_server_config(server, verifier, 2);
    adjust(&mut config);
    let mut server = UdpServer::new_with_settings(Arc::new(config), loopback(), settings).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    server
}

/// The configuration of [`pha_server`], sending `tickets` tickets.
fn pha_server_config(
    server: &Chain,
    verifier: Arc<dyn ClientCertVerifier>,
    tickets: usize,
) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server.cert_chain(), server.private_key())
        .unwrap();
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    config.ticketer = prov::Ticketer::new().unwrap();
    config.request_client_auth_after_handshake = true;
    config.send_tls13_tickets = tickets;
    config
}

/// Waits for `peer`'s Connected event; the handshake did not
/// authenticate the client.
fn connected(server: &mut UdpServer) -> SocketAddr {
    let ServerEvent::Connected(peer) = server.next_event().unwrap() else {
        panic!("expected a handshake");
    };
    let conn = server.connection(peer).unwrap();
    assert!(
        conn.peer_certificates().is_none(),
        "authentication deferred"
    );
    peer
}

/// The server's next event, which must be the outcome for `peer`.
fn outcome(server: &mut UdpServer, peer: SocketAddr) -> PostHandshakeAuthStatus {
    match server.next_event().unwrap() {
        ServerEvent::ClientAuthCompleted(addr, status) => {
            assert_eq!(addr, peer);
            status
        }
        other => panic!("expected the outcome, got {other:?}"),
    }
}

#[test]
fn a_blocking_server_authenticates_a_client_after_the_handshake() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let mut server = pha_server(
        &server_chain,
        PinnedClientVerifier::new(&client_chain, true),
    );
    let addr = server.socket().local_addr().unwrap();
    // An address no client uses: the socket stays bound until the test
    // ends, so the client's socket cannot be given its port.
    let unknown_socket = loopback();
    let unknown = unknown_socket.local_addr().unwrap();
    let expected = client_chain.cert_chain();
    let task = thread::spawn(move || {
        let peer = connected(&mut server);
        let err = server.request_client_auth(unknown).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);

        server.request_client_auth(peer).unwrap();
        // One request at a time: a second one is refused, and the
        // connection carries on.
        let err = server.request_client_auth(peer).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            outcome(&mut server, peer),
            PostHandshakeAuthStatus::Authenticated
        );
        let conn = server.connection(peer).unwrap();
        assert_eq!(conn.peer_certificates().unwrap(), expected);
        server.send_to(b"authenticated", peer).unwrap();

        // A request made through the connection is reported too, once.
        server
            .connection_mut(peer)
            .unwrap()
            .request_client_auth()
            .unwrap();
        assert_eq!(
            outcome(&mut server, peer),
            PostHandshakeAuthStatus::Authenticated
        );
        server.send_to(b"again", peer).unwrap();
        match server.next_event().unwrap() {
            ServerEvent::Closed(addr) => assert_eq!(addr, peer),
            other => panic!("expected the close, got {other:?}"),
        }
    });

    let config = pha_client(&server_chain, &client_chain, true);
    let mut client = UdpClient::connect(config, server_name(), client_socket(addr)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20)));
    let mut buf = [0; 64];
    // Reading answers the request.
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"authenticated");
    assert_eq!(client.connection().post_handshake_auth_responses(), 1);
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"again");
    assert_eq!(client.connection().post_handshake_auth_responses(), 2);
    client.close().unwrap();
    task.join().unwrap();
}

#[test]
fn a_blocking_client_authenticates_with_the_minimum_output_budget() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let mut server = pha_server(
        &server_chain,
        PinnedClientVerifier::new(&client_chain, true),
    );
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let peer = connected(&mut server);
        for _ in 0..3 {
            server.request_client_auth(peer).unwrap();
            assert_eq!(
                outcome(&mut server, peer),
                PostHandshakeAuthStatus::Authenticated
            );
            server.send_to(b"authenticated", peer).unwrap();
        }
        assert!(matches!(
            server.next_event().unwrap(),
            ServerEvent::Closed(address) if address == peer
        ));
    });
    let settings = dtls::Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    let mut client = UdpClient::connect_with_settings(
        pha_client(&server_chain, &client_chain, true),
        server_name(),
        client_socket(addr),
        settings,
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20)));
    let mut buf = [0; 64];
    for round in 1..=3 {
        let len = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"authenticated");
        assert_eq!(client.connection().post_handshake_auth_responses(), round);
    }
    client.close().unwrap();
    task.join().unwrap();
}

#[test]
fn a_blocking_server_reports_a_retained_output_failure_once() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    // Two 40 kB tickets await their ACK when the server asks for a
    // certificate with 60 kB of CA hints: 128 KiB cannot retain all three.
    // The tickets leave room for the request the verifier would ask for
    // when they are issued; its hints grow only afterwards.
    let verifier = Arc::new(GrowingHints {
        inner: PinnedClientVerifier::new(&client_chain, true),
        hints: (0..60)
            .map(|i| DistinguishedName::in_sequence(&[i; 1000]))
            .collect(),
        grown: std::sync::atomic::AtomicBool::new(false),
    });
    let settings = dtls::Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    let mut server = pha_server_with(&server_chain, verifier.clone(), settings, |config| {
        config.ticketer = Arc::new(PaddedTickets {
            inner: config.ticketer.clone(),
            len: 40_000,
        });
    });
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let peer = connected(&mut server);
        verifier.grown.store(true, Ordering::Relaxed);
        let err = server.request_client_auth(peer).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            err.get_ref()
                .and_then(|source| source.downcast_ref::<Error>()),
            Some(&Error::DtlsHandshakeOutputLimitExceeded)
        );
        match server.next_event().unwrap() {
            ServerEvent::Failed(address, error) => {
                assert_eq!(address, peer);
                assert_eq!(error, Error::DtlsHandshakeOutputLimitExceeded);
            }
            event => panic!("expected one failed event, got {event:?}"),
        }
        assert!(server.connection(peer).is_none());
        server.set_read_timeout(Some(Duration::ZERO));
        assert_eq!(
            server.next_event().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    });
    let mut client = UdpClient::connect(
        pha_client(&server_chain, &client_chain, true),
        server_name(),
        client_socket(addr),
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10)));
    let err = client.recv(&mut [0; 64]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        err.get_ref()
            .and_then(|source| source.downcast_ref::<Error>()),
        Some(&Error::AlertReceived(
            browntls_core::AlertDescription::InternalError
        ))
    );
    task.join().unwrap();
}

/// The pinned client verifier, whose root hints are empty until `grown`
/// is set.
#[derive(Debug)]
struct GrowingHints {
    inner: Arc<PinnedClientVerifier>,
    hints: Vec<DistinguishedName>,
    grown: std::sync::atomic::AtomicBool,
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

/// Offers post-handshake authentication but never finds a certificate.
#[derive(Debug)]
struct DeclinesEveryRequest;

impl ResolvesClientCert for DeclinesEveryRequest {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[test]
fn a_blocking_server_reports_a_declined_request() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    // Optional authentication: a client without a suitable certificate
    // declines.
    let mut server = pha_server(
        &server_chain,
        PinnedClientVerifier::new(&client_chain, false),
    );
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let peer = connected(&mut server);
        server.request_client_auth(peer).unwrap();
        assert_eq!(
            outcome(&mut server, peer),
            PostHandshakeAuthStatus::Declined
        );
        assert!(
            server
                .connection(peer)
                .unwrap()
                .peer_certificates()
                .is_none()
        );
        server.send_to(b"declined", peer).unwrap();
    });
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&server_chain))
        .with_client_cert_resolver(Arc::new(DeclinesEveryRequest));
    config.enable_post_handshake_auth = true;
    let mut client =
        UdpClient::connect(Arc::new(config), server_name(), client_socket(addr)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20)));
    let mut buf = [0; 64];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"declined");
    assert_eq!(client.connection().post_handshake_auth_responses(), 1);
    task.join().unwrap();
}

#[test]
fn a_blocking_server_refuses_requests_the_client_cannot_answer() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    // A client that does not offer post-handshake authentication is asked
    // during the handshake, where it declines.
    let mut server = pha_server(
        &server_chain,
        PinnedClientVerifier::new(&client_chain, false),
    );

    // A handshake under way is not a connected client.
    let socket = client_socket(server.socket().local_addr().unwrap());
    let peer = socket.local_addr().unwrap();
    let mut client = client_before_finished(&mut server, &server_chain, &socket);
    assert_eq!(
        server.request_client_auth(peer).unwrap_err().kind(),
        std::io::ErrorKind::NotConnected
    );

    // A client that did not offer post-handshake authentication.
    send_all(&mut client, &socket);
    server.set_read_timeout(Some(Duration::from_secs(20)));
    assert!(matches!(
        server.next_event().unwrap(),
        ServerEvent::Connected(addr) if addr == peer
    ));
    assert!(
        !server
            .connection(peer)
            .unwrap()
            .post_handshake_auth_offered()
    );
    assert_eq!(
        server.request_client_auth(peer).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        server
            .connection(peer)
            .unwrap()
            .post_handshake_auth_status(),
        None
    );
    // The connection carries on.
    let mut datagram = Vec::new();
    client.send(b"still here", &mut datagram).unwrap();
    socket.send(&datagram).unwrap();
    assert!(matches!(
        server.next_event().unwrap(),
        ServerEvent::Received(addr, data) if addr == peer && data == b"still here"
    ));
}

#[test]
fn a_refused_client_certificate_fails_the_peer() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let other_chain = client_chain_for_another_client();
    let mut server = pha_server(&server_chain, PinnedClientVerifier::new(&other_chain, true));
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let peer = connected(&mut server);
        server.request_client_auth(peer).unwrap();
        match server.next_event().unwrap() {
            ServerEvent::Failed(addr, _) => assert_eq!(addr, peer),
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(server.connection(peer).is_none());
        assert_eq!(server.peers().count(), 0);
    });
    let config = pha_client(&server_chain, &client_chain, true);
    let mut client = UdpClient::connect(config, server_name(), client_socket(addr)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20)));
    // The server's alert ends the client's connection.
    let err = client.recv(&mut [0; 64]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    task.join().unwrap();
}

fn client_chain_for_another_client() -> Chain {
    gen_chain(
        KeyType::EcdsaP256,
        &["other.example"],
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    )
}

/// Accepts the pinned client certificate, then asks for a live OCSP
/// lookup, which `UdpServer` does not support.
#[derive(Debug)]
struct DeferringClientVerifier(Arc<PinnedClientVerifier>);

impl ClientCertVerifier for DeferringClientVerifier {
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

#[test]
fn a_live_ocsp_lookup_fails_the_peer_instead_of_waiting() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let verifier = DeferringClientVerifier(PinnedClientVerifier::new(&client_chain, true));
    let mut server = pha_server(&server_chain, Arc::new(verifier));
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let peer = connected(&mut server);
        server.request_client_auth(peer).unwrap();
        match server.next_event().unwrap() {
            ServerEvent::Failed(addr, err) => {
                assert_eq!(addr, peer);
                assert!(err.to_string().contains("OCSP"), "{err}");
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(server.connection(peer).is_none());
    });
    let config = pha_client(&server_chain, &client_chain, true);
    let mut client = UdpClient::connect(config, server_name(), client_socket(addr)).unwrap();
    // The server forgets the client without an alert: the client's read
    // times out.
    client.set_read_timeout(Some(Duration::from_millis(500)));
    let err = client.recv(&mut [0; 64]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
    assert_eq!(client.connection().post_handshake_auth_responses(), 1);
    task.join().unwrap();
}

/// After the client moves to another address (RFC 9853 return routability
/// checks with connection IDs) and the server validates the new path, the
/// server still names the client by the address its cookie exchange
/// admitted, not by its current one, and the request reaches the client
/// on the new path.
#[test]
fn a_blocking_server_authenticates_a_client_after_it_moved() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let config = pha_server_config(
        &server_chain,
        PinnedClientVerifier::new(&client_chain, true),
        2,
    );
    let settings = || migration_settings(dtls::Versions::V1_3, 8);
    let mut server =
        UdpServer::new_with_settings(Arc::new(config), loopback(), settings()).unwrap();
    server.set_read_timeout(Some(Duration::from_millis(100)));
    let remote = server.socket().local_addr().unwrap();
    let socket = client_socket(remote);
    let admitted = socket.local_addr().unwrap();
    let replacement = client_socket(remote);
    let migrated = replacement.local_addr().unwrap();
    let expected = client_chain.cert_chain();
    let serving = thread::spawn(move || {
        let stop = Instant::now() + Duration::from_secs(20);
        let mut requested = false;
        loop {
            assert!(Instant::now() < stop, "the authentication did not finish");
            match server.next_event() {
                Ok(ServerEvent::Connected(peer)) => assert_eq!(peer, admitted),
                // Input on a path under validation may be dropped.
                Ok(ServerEvent::Received(peer, data)) => {
                    assert_eq!((peer, data.as_slice()), (admitted, &b"moved"[..]));
                }
                Ok(ServerEvent::ClientAuthCompleted(peer, status)) => {
                    assert_eq!(peer, admitted);
                    assert_eq!(status, PostHandshakeAuthStatus::Authenticated);
                    let conn = server.connection(admitted).unwrap();
                    assert_eq!(conn.peer_certificates().unwrap(), expected);
                    assert_eq!(server.peer_addr(admitted), Some(migrated));
                    server.send_to(b"authenticated", admitted).unwrap();
                }
                Ok(ServerEvent::Closed(peer)) => {
                    assert_eq!(peer, admitted);
                    return requested;
                }
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {}
                other => panic!("{other:?}"),
            }
            if !requested && server.peer_addr(admitted) == Some(migrated) {
                // The current address is no handle.
                let err = server.request_client_auth(migrated).unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
                server.request_client_auth(admitted).unwrap();
                requested = true;
            }
        }
    });

    let conn = dtls::ClientConnection::new_with_settings(
        pha_client(&server_chain, &client_chain, true),
        server_name(),
        settings(),
    )
    .unwrap();
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.complete_handshake().unwrap();
    assert!(client.connection().return_routability_checks_negotiated());
    drop(client.replace_socket(replacement).unwrap());
    // A record from the new address starts the server's path validation;
    // reading answers its probes, then the request.
    client.send(b"moved").unwrap();
    let mut buf = [0; 32];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"authenticated");
    assert_eq!(client.connection().post_handshake_auth_responses(), 1);
    client.close().unwrap();
    assert!(serving.join().unwrap(), "no request was made");
}
