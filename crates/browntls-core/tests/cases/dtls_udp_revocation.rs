// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider) after
// `cases/dtls_udp_pha.rs`, whose verifier and helpers they use.
//
// Live OCSP lookups through the blocking `dtls::UdpClient`
// (`set_revocation_handler`) and `dtls::UdpServer`
// (`ServerEvent::RevocationPending`, `resolve_peer_revocation`).

mod revocation_cases {
    use super::*;
    use browntls_core::client::danger::{
        CertificateIdentity, ServerCertVerified, ServerCertVerifier, ServerCertificateVerification,
    };
    use browntls_core::pki_types::ServerName;
    use std::io::ErrorKind;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    /// Accepts the pinned server certificate, then asks for a lookup.
    #[derive(Debug)]
    struct DeferringServerVerifier(Arc<PinnedServerVerifier>);

    impl ServerCertVerifier for DeferringServerVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            name: &ServerName<'_>,
            ocsp: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.0
                .verify_server_cert(end_entity, intermediates, name, ocsp, now)
        }

        fn verify_server_cert_with_identity(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            identity: CertificateIdentity<'_>,
            _evidence: PeerEvidence<'_>,
            now: UnixTime,
            allow_live: bool,
        ) -> Result<ServerCertificateVerification, Error> {
            assert!(allow_live);
            let CertificateIdentity::Name(name) = identity else {
                panic!("a server name is expected");
            };
            self.verify_server_cert(end_entity, intermediates, name, &[], now)?;
            Ok(ServerCertificateVerification {
                revocation: lookup(),
                transparency: None,
                matched_reference: None,
            })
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

    fn versions() -> Vec<dtls::Versions> {
        vec![
            dtls::Versions::V1_3,
            #[cfg(feature = "tls12")]
            dtls::Versions::V1_2,
        ]
    }

    /// A server whose clients need a lookup in the handshake, reported as
    /// events.
    fn checking_server(
        client_chain: &Chain,
        settings: dtls::Settings,
    ) -> (UdpServer, Arc<ClientConfig>) {
        let server_chain = server_chain(KeyType::EcdsaP256);
        let verifier = DeferringClientVerifier(PinnedClientVerifier::new(client_chain, true));
        let mut server = pha_server_with(&server_chain, Arc::new(verifier), settings, |config| {
            config.request_client_auth_after_handshake = false;
            config.send_tls13_tickets = 0;
        });
        server.set_revocation_events(true);
        (server, pha_client(&server_chain, client_chain, false))
    }

    /// The server's next event, which must be a query.
    fn query(server: &mut UdpServer) -> (SocketAddr, u64) {
        match server.next_event().unwrap() {
            ServerEvent::RevocationPending(peer, query) => {
                assert_eq!(query.request_der(), [0x30, 0]);
                assert_eq!(query.responder_urls(), ["http://ocsp.invalid/"]);
                (peer, query.id())
            }
            other => panic!("expected a query, got {other:?}"),
        }
    }

    fn good() -> RevocationResponse {
        RevocationResponse::Der(vec![1])
    }

    fn unknown_query(result: std::io::Result<()>) {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::NotFound);
    }

    /// A client thread that handshakes, waits for the server's "ready",
    /// sends `data` and returns the answer. What it sent before the lookup
    /// completed its handshake at the server could be lost.
    fn echo_client(
        config: &Arc<ClientConfig>,
        settings: dtls::Settings,
        socket: UdpSocket,
        data: &'static [u8],
    ) -> thread::JoinHandle<std::io::Result<Vec<u8>>> {
        let config = config.clone();
        thread::spawn(move || {
            let conn =
                dtls::ClientConnection::new_with_settings(config, server_name(), settings).unwrap();
            let mut client = UdpClient::from_connection(conn, socket);
            client.set_read_timeout(Some(Duration::from_secs(20)));
            let mut buf = [0; 32];
            assert_eq!(client.recv(&mut buf)?, 5);
            client.send(data)?;
            let len = client.recv(&mut buf)?;
            Ok(buf[..len].to_vec())
        })
    }

    #[test]
    fn a_blocking_client_asks_its_handler() {
        for version in versions() {
            let chain = server_chain(KeyType::EcdsaP256);
            let settings = dtls::Settings::default().with_versions(version);
            let mut server = UdpServer::new_with_settings(
                Arc::new(dtls_server_config(&chain)),
                loopback(),
                settings.clone(),
            )
            .unwrap();
            server.set_read_timeout(Some(Duration::from_millis(50)));
            let addr = server.socket().local_addr().unwrap();
            let done = Arc::new(AtomicBool::new(false));
            let serving = thread::spawn({
                let done = done.clone();
                move || {
                    while !done.load(Ordering::SeqCst) {
                        match server.next_event() {
                            Ok(ServerEvent::Connected(peer)) => {
                                server.send_to(b"hello", peer).unwrap();
                            }
                            Ok(_) => {}
                            Err(err) => assert_eq!(err.kind(), ErrorKind::TimedOut),
                        }
                    }
                }
            });
            let config = ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(browntls_core::ALL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DeferringServerVerifier(
                    PinnedServerVerifier::new(&chain),
                )))
                .with_no_client_auth();
            let config = Arc::new(config);
            let client = || {
                let conn = dtls::ClientConnection::new_with_settings(
                    config.clone(),
                    server_name(),
                    settings.clone(),
                )
                .unwrap();
                let mut client = UdpClient::from_connection(conn, client_socket(addr));
                client.set_read_timeout(Some(Duration::from_secs(20)));
                client
            };

            // The first answer leads to a second query.
            let mut accepted = client();
            let seen = Arc::new(Mutex::new(Vec::new()));
            accepted.set_revocation_handler({
                let seen = seen.clone();
                move |query| {
                    let mut seen = seen.lock().unwrap();
                    assert!(!seen.contains(&query.id()));
                    seen.push(query.id());
                    RevocationResponse::Der(vec![3 - seen.len() as u8])
                }
            });
            accepted.complete_handshake().unwrap();
            assert_eq!(seen.lock().unwrap().len(), 2);
            assert_eq!(
                accepted.connection().peer_revocation_status(),
                Some(RevocationStatus::Good)
            );
            let mut buf = [0; 16];
            assert_eq!(accepted.recv(&mut buf).unwrap(), 5);

            let mut refused = client();
            refused.set_revocation_handler(|_| RevocationResponse::Unavailable);
            let err = refused.complete_handshake().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
            assert!(refused.connection().peer_certificates().is_none());

            let err = client().complete_handshake().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Unsupported, "{err}");
            done.store(true, Ordering::SeqCst);
            serving.join().unwrap();
        }
    }

    #[test]
    fn a_blocking_server_serves_others_while_a_lookup_is_pending() {
        let chain = client_chain(KeyType::EcdsaP256);
        for version in versions() {
            let settings = dtls::Settings::default().with_versions(version);
            let (mut server, config) = checking_server(&chain, settings.clone());
            let addr = server.socket().local_addr().unwrap();
            let first = echo_client(&config, settings.clone(), client_socket(addr), b"first");
            let (slow, slow_id) = query(&mut server);
            let second = echo_client(&config, settings, client_socket(addr), b"second");
            let (quick, id) = query(&mut server);
            assert_eq!(server.handshakes(), 2);

            // A query belongs to one client, and is answered once.
            unknown_query(server.resolve_peer_revocation(slow, id, good()));
            server
                .resolve_peer_revocation(quick, id, RevocationResponse::Der(vec![2]))
                .unwrap();
            unknown_query(server.resolve_peer_revocation(quick, id, good()));
            let (peer, id) = query(&mut server);
            assert_eq!(peer, quick);
            server.resolve_peer_revocation(quick, id, good()).unwrap();

            for (peer, data, task) in [
                (quick, b"second".to_vec(), second),
                (slow, b"first".to_vec(), first),
            ] {
                if peer == slow {
                    server
                        .resolve_peer_revocation(slow, slow_id, good())
                        .unwrap();
                }
                // A client repeats its flight while it waits: nothing is
                // reported again.
                let ServerEvent::Connected(addr) = server.next_event().unwrap() else {
                    panic!("expected a handshake");
                };
                assert_eq!(addr, peer);
                let conn = server.connection(peer).unwrap();
                assert_eq!(conn.peer_certificates().unwrap(), chain.cert_chain());
                server.send_to(b"ready", peer).unwrap();
                let ServerEvent::Received(addr, received) = server.next_event().unwrap() else {
                    panic!("expected data");
                };
                assert_eq!((addr, &received), (peer, &data));
                server.send_to(&received, peer).unwrap();
                assert_eq!(task.join().unwrap().unwrap(), data);
            }
        }
    }

    /// The configuration that the resolver returns decides on the lookup.
    /// The default one asks for no certificate.
    #[test]
    fn a_resolved_configuration_asks_for_the_lookup() {
        let chain = client_chain(KeyType::EcdsaP256);
        for version in versions() {
            let server_chain = server_chain(KeyType::EcdsaP256);
            let default = dtls_server_config(&server_chain);
            let verifier = DeferringClientVerifier(PinnedClientVerifier::new(&chain, true));
            let mut resolved = pha_server_config(&server_chain, Arc::new(verifier), 1);
            resolved.request_client_auth_after_handshake = false;
            resolved.hello_retry_cookies = default.hello_retry_cookies.clone();
            let versions = dtls::Settings::default().with_versions(version);
            let settings = versions.clone().with_config_resolver(Arc::new(ByName {
                configs: vec![("localhost", Arc::new(resolved))],
                not_ready: AtomicUsize::new(0),
            }));
            let mut server =
                UdpServer::new_with_settings(Arc::new(default), loopback(), settings).unwrap();
            server.set_read_timeout(Some(Duration::from_secs(20)));
            server.set_revocation_events(true);
            let addr = server.socket().local_addr().unwrap();
            let config = pha_client(&server_chain, &chain, false);
            let client = echo_client(&config, versions, client_socket(addr), b"data");
            let (peer, id) = query(&mut server);
            server.resolve_peer_revocation(peer, id, good()).unwrap();
            assert!(matches!(server.next_event().unwrap(), ServerEvent::Connected(p) if p == peer));
            let conn = server.connection(peer).unwrap();
            assert_eq!(conn.peer_certificates().unwrap(), chain.cert_chain());
            server.send_to(b"ready", peer).unwrap();
            assert!(matches!(
                server.next_event().unwrap(),
                ServerEvent::Received(p, data) if p == peer && data == b"data"
            ));
            server.send_to(b"data", peer).unwrap();
            assert_eq!(client.join().unwrap().unwrap(), b"data");
        }
    }

    #[test]
    fn a_blocking_server_refuses_a_revoked_client() {
        let chain = client_chain(KeyType::EcdsaP256);
        for version in versions() {
            let settings = dtls::Settings::default().with_versions(version);
            let (mut server, config) = checking_server(&chain, settings.clone());
            let addr = server.socket().local_addr().unwrap();
            let client = echo_client(&config, settings, client_socket(addr), b"revoked");
            let (peer, id) = query(&mut server);
            let err = server
                .resolve_peer_revocation(peer, id, RevocationResponse::Der(vec![0]))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert_eq!(
                err.get_ref().unwrap().downcast_ref::<Error>(),
                Some(&Error::InvalidCertificate(CertificateError::Revoked))
            );
            assert_eq!(server.handshakes(), 0);
            assert!(server.connection(peer).is_none());
            // The alert tells the client.
            let err = client.join().unwrap().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
            server.set_read_timeout(Some(Duration::ZERO));
            let err = server.next_event().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::TimedOut);
        }
    }

    #[test]
    fn a_pending_lookup_does_not_outlive_the_handshake_timeout() {
        // Also when nothing drives the server until the answer comes.
        for driven in [true, false] {
            let chain = client_chain(KeyType::EcdsaP256);
            let settings = dtls::Settings::default();
            let (mut server, config) = checking_server(&chain, settings.clone());
            server.set_handshake_timeout(Duration::from_millis(500));
            let addr = server.socket().local_addr().unwrap();
            let conn =
                dtls::ClientConnection::new_with_settings(config, server_name(), settings).unwrap();
            let socket = client_socket(addr);
            let task = thread::spawn(move || {
                let mut client = UdpClient::from_connection(conn, socket);
                client.set_read_timeout(Some(Duration::from_secs(20)));
                client.complete_handshake().unwrap();
            });
            let (peer, id) = query(&mut server);
            if driven {
                server.set_read_timeout(Some(Duration::from_millis(700)));
                let err = server.next_event().unwrap_err();
                assert_eq!(err.kind(), ErrorKind::TimedOut);
            } else {
                thread::sleep(Duration::from_millis(700));
            }
            unknown_query(server.resolve_peer_revocation(peer, id, good()));
            assert_eq!(server.handshakes(), 0);
            task.join().unwrap();
        }
    }

    /// Path validation starts with a handshake that a lookup completes: no
    /// datagram from the admission address follows it here.
    #[test]
    fn a_client_checked_by_a_lookup_can_move_at_once() {
        let chain = client_chain(KeyType::EcdsaP256);
        let settings = migration_settings(dtls::Versions::V1_3, 8);
        let (mut server, config) = checking_server(&chain, settings.clone());
        let addr = server.socket().local_addr().unwrap();
        let task = thread::spawn(move || {
            let conn =
                dtls::ClientConnection::new_with_settings(config, server_name(), settings).unwrap();
            let mut client = UdpClient::from_connection(conn, client_socket(addr));
            client.set_read_timeout(Some(Duration::from_secs(20)));
            client.complete_handshake().unwrap();
            let mut buf = [0; 16];
            assert_eq!(client.recv(&mut buf).unwrap(), 5);
            let replacement = client_socket(addr);
            let moved = replacement.local_addr().unwrap();
            drop(client.replace_socket(replacement).unwrap());
            client.send(b"moved").unwrap();
            assert_eq!(client.recv(&mut buf).unwrap(), 5);
            moved
        });
        let (peer, id) = query(&mut server);
        server.resolve_peer_revocation(peer, id, good()).unwrap();
        let ServerEvent::Connected(_) = server.next_event().unwrap() else {
            panic!("expected a handshake");
        };
        server.send_to(b"hello", peer).unwrap();
        server.set_read_timeout(Some(Duration::from_millis(50)));
        let stop = Instant::now() + Duration::from_secs(10);
        while server.peer_addr(peer) == Some(peer) {
            assert!(Instant::now() < stop, "the client did not move");
            let _ = server.next_event();
        }
        let moved = server.peer_addr(peer).unwrap();
        server.send_to(b"there", peer).unwrap();
        assert_eq!(task.join().unwrap(), moved);
    }

    #[test]
    fn a_post_handshake_authentication_waits_for_a_lookup() {
        for revoked in [false, true] {
            let server_chain = server_chain(KeyType::EcdsaP256);
            let chain = client_chain(KeyType::EcdsaP256);
            let verifier = DeferringClientVerifier(PinnedClientVerifier::new(&chain, true));
            let mut server = pha_server(&server_chain, Arc::new(verifier));
            server.set_revocation_events(true);
            let addr = server.socket().local_addr().unwrap();
            let config = pha_client(&server_chain, &chain, true);
            let settings = dtls::Settings::default();
            let client = echo_client(&config, settings, client_socket(addr), b"before");
            let peer = connected(&mut server);
            server.send_to(b"ready", peer).unwrap();
            server.request_client_auth(peer).unwrap();
            // The association works on while the lookup is pending.
            let mut id = None;
            let mut received = false;
            while id.is_none() || !received {
                match server.next_event().unwrap() {
                    ServerEvent::RevocationPending(addr, query) => {
                        assert_eq!(addr, peer);
                        assert!(id.replace(query.id()).is_none());
                        // The client reads until it gets data.
                        assert!(received);
                    }
                    ServerEvent::Received(_, data) => received = data == b"before",
                    other => panic!("{other:?}"),
                }
            }
            let conn = server.connection(peer).unwrap();
            assert!(conn.peer_certificates().is_none());
            let id = id.unwrap();
            if revoked {
                let result =
                    server.resolve_peer_revocation(peer, id, RevocationResponse::Unavailable);
                assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
                assert!(matches!(
                    server.next_event().unwrap(),
                    ServerEvent::Failed(
                        addr,
                        Error::InvalidCertificate(CertificateError::UnknownRevocationStatus)
                    ) if addr == peer
                ));
                assert!(client.join().unwrap().is_err());
            } else {
                server.resolve_peer_revocation(peer, id, good()).unwrap();
                assert_eq!(
                    outcome(&mut server, peer),
                    PostHandshakeAuthStatus::Authenticated
                );
                server.send_to(b"after", peer).unwrap();
                assert_eq!(client.join().unwrap().unwrap(), b"after");
            }
        }
    }

    /// A client restarted on a connected client's address is looked up
    /// beside the association it replaces, also once that one is gone.
    #[test]
    fn a_restarted_client_waits_for_its_lookup() {
        let chain = client_chain(KeyType::EcdsaP256);
        for forgotten in [false, true] {
            let (mut server, config) = checking_server(&chain, dtls::Settings::default());
            let addr = server.socket().local_addr().unwrap();
            let socket = client_socket(addr);
            let echo = |server: &mut UdpServer, data: &'static [u8], restarted: bool| {
                let own = socket.try_clone().unwrap();
                let client = echo_client(&config, dtls::Settings::default(), own, data);
                let (peer, id) = query(server);
                if restarted {
                    assert!(server.connection(peer).is_some());
                    if forgotten {
                        server.remove(peer);
                        assert_eq!(server.handshakes(), 1);
                        // Something else arrives from the client:
                        // the query is not reported again.
                        socket.send(&[22, 254, 253, 0]).unwrap();
                        server.set_read_timeout(Some(Duration::from_millis(200)));
                        let err = server.next_event().unwrap_err();
                        assert_eq!(err.kind(), ErrorKind::TimedOut);
                        server.set_read_timeout(Some(Duration::from_secs(20)));
                    }
                }
                server.resolve_peer_revocation(peer, id, good()).unwrap();
                if restarted && !forgotten {
                    let ServerEvent::Failed(_, err) = server.next_event().unwrap() else {
                        panic!("the old association was not replaced");
                    };
                    assert!(err.to_string().contains("replaced"), "{err}");
                }
                assert!(
                    matches!(server.next_event().unwrap(), ServerEvent::Connected(p) if p == peer)
                );
                server.send_to(b"ready", peer).unwrap();
                assert!(
                    matches!(server.next_event().unwrap(), ServerEvent::Received(_, d) if d == data)
                );
                server.send_to(data, peer).unwrap();
                assert_eq!(client.join().unwrap().unwrap(), data);
            };
            echo(&mut server, b"first", false);
            echo(&mut server, b"second", true);
        }
    }

    /// A restarted client's lookup ends with its handshake too, also when
    /// nothing drives the server meanwhile.
    #[test]
    fn a_late_answer_does_not_complete_a_restart() {
        let chain = client_chain(KeyType::EcdsaP256);
        let settings = dtls::Settings::default();
        let (mut server, config) = checking_server(&chain, settings.clone());
        let socket = client_socket(server.socket().local_addr().unwrap());
        let connect = || {
            let conn = dtls::ClientConnection::new_with_settings(
                config.clone(),
                server_name(),
                settings.clone(),
            )
            .unwrap();
            let mut client = UdpClient::from_connection(conn, socket.try_clone().unwrap());
            client.set_read_timeout(Some(Duration::from_secs(20)));
            thread::spawn(move || client.complete_handshake().unwrap())
        };
        let first = connect();
        let (peer, id) = query(&mut server);
        server.resolve_peer_revocation(peer, id, good()).unwrap();
        assert!(matches!(server.next_event().unwrap(), ServerEvent::Connected(p) if p == peer));
        first.join().unwrap();

        server.set_handshake_timeout(Duration::from_millis(500));
        let second = connect();
        let (_, id) = query(&mut server);
        second.join().unwrap();
        thread::sleep(Duration::from_millis(700));
        unknown_query(server.resolve_peer_revocation(peer, id, good()));
        // The association it would have replaced is still there, alone.
        assert!(server.connection(peer).is_some());
        server.remove(peer);
        assert_eq!(server.handshakes(), 0);
    }

    /// Without the events, a restarted client that needs a lookup is refused
    /// at once, and the association it would have replaced stays.
    #[test]
    fn a_restarted_client_is_refused_without_the_events() {
        let chain = client_chain(KeyType::EcdsaP256);
        let settings = dtls::Settings::default();
        let (mut server, config) = checking_server(&chain, settings.clone());
        let socket = client_socket(server.socket().local_addr().unwrap());
        let connect = |timeout| {
            let conn = dtls::ClientConnection::new_with_settings(
                config.clone(),
                server_name(),
                settings.clone(),
            )
            .unwrap();
            let mut client = UdpClient::from_connection(conn, socket.try_clone().unwrap());
            client.set_read_timeout(Some(timeout));
            thread::spawn(move || {
                client.complete_handshake().unwrap();
                client.recv(&mut [0; 16]).map_err(|err| err.kind())
            })
        };
        let first = connect(Duration::from_secs(20));
        let (peer, id) = query(&mut server);
        server.resolve_peer_revocation(peer, id, good()).unwrap();
        assert!(matches!(server.next_event().unwrap(), ServerEvent::Connected(p) if p == peer));
        server.send_to(b"ready", peer).unwrap();
        assert_eq!(first.join().unwrap(), Ok(5));

        server.set_revocation_events(false);
        server.set_read_timeout(Some(Duration::from_millis(600)));
        let second = connect(Duration::from_millis(300));
        let err = server.next_event().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(second.join().unwrap().is_err());
        assert!(server.connection(peer).is_some());
        // No handshake was left to take the place of the association.
        server.remove(peer);
        assert_eq!(server.handshakes(), 0);
    }
}
