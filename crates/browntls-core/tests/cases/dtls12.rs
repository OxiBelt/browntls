// Deterministic DTLS 1.2 cases using the same public datagram APIs and
// virtual clock as the DTLS 1.3 regression suite. No raw peer messages.

#[cfg(feature = "tls12")]
mod dtls12_cases {
    use super::*;
    use browntls_core::version;

    fn make_pair(
        client: &Arc<ClientConfig>,
        server: &Arc<ServerConfig>,
        client_versions: dtls::Versions,
        server_versions: dtls::Versions,
    ) -> Pair {
        Pair {
            client: dtls::ClientConnection::new_with_versions(
                client.clone(),
                server_name(),
                client_versions,
            )
            .unwrap(),
            server: dtls::ServerConnection::new_with_versions(
                server.clone(),
                PEER,
                server_versions,
            )
            .unwrap(),
        }
    }

    fn assert_v12(pair: &Pair) {
        for common in [
            &**pair.client as &browntls_core::CommonState,
            &**pair.server,
        ] {
            assert_eq!(common.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
            assert_eq!(common.handshake_kind(), Some(HandshakeKind::Full));
            assert!(!common.is_handshaking());
        }
        assert_eq!(pair.client.tls13_tickets_received(), 0);
    }

    #[cfg(feature = "key-log")]
    #[test]
    fn dtls12_client_and_server_emit_the_master_secret_label() {
        #[derive(Debug, Default)]
        struct Labels(std::sync::Mutex<Vec<String>>);

        impl browntls_core::KeyLog for Labels {
            fn log(&self, label: &str, _: &[u8], _: &[u8]) {
                self.0.lock().unwrap().push(label.to_owned());
            }
        }

        fn assert_logged(log: &Labels) {
            assert!(
                log.0
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|label| label == "CLIENT_RANDOM")
            );
        }

        let chain = server_chain(KeyType::EcdsaP256);
        let client_log = Arc::new(Labels::default());
        let server_log = Arc::new(Labels::default());
        let mut client_config = client_config(&chain);
        client_config.key_log = client_log.clone();
        let mut server_config = dtls_server_config(&chain);
        server_config.key_log = server_log.clone();
        let client_config = Arc::new(client_config);
        let server_config = Arc::new(server_config);
        let mut pair = make_pair(
            &client_config,
            &server_config,
            dtls::Versions::V1_2,
            dtls::Versions::V1_2,
        );

        pair.handshake(&mut Sim::perfect()).unwrap();

        assert_v12(&pair);
        assert_logged(&client_log);
        assert_logged(&server_log);
    }

    #[test]
    fn stateless_acceptor_challenges_a_fragmented_initial_dtls12_hello() {
        let chain = server_chain(KeyType::EcdsaP256);
        let mut config = client_config(&chain);
        config.alpn_protocols = vec![vec![b'x'; 230], vec![b'y'; 230]];
        let mut client = dtls::ClientConnection::new_with_versions(
            Arc::new(config),
            server_name(),
            dtls::Versions::V1_2,
        )
        .unwrap();
        client.set_mtu(256).unwrap();
        let acceptor = dtls::Acceptor::new_with_versions(
            Arc::new(dtls_server_config(&chain)),
            dtls::Versions::V1_2,
        )
        .unwrap();
        let now = Duration::from_secs(1);
        let mut first = Vec::new();
        assert!(client.write_datagram(&mut first, now).unwrap());
        let first_len = first.len();
        let mut second = Vec::new();
        assert!(client.write_datagram(&mut second, now).unwrap());
        let mut challenge = Vec::new();
        assert!(matches!(
            acceptor
                .accept(&mut second, PEER, &mut challenge, now)
                .unwrap(),
            dtls::Accepted::Ignored
        ));
        assert!(challenge.is_empty());
        assert!(matches!(
            acceptor
                .accept(&mut first, PEER, &mut challenge, now)
                .unwrap(),
            dtls::Accepted::Retry
        ));
        assert!(challenge.len() <= first_len);
        // A retransmission has the same handshake sequence but a new
        // record sequence. The stateless answer must mirror it.
        first[5..11].copy_from_slice(&[0, 0, 0, 0, 0, 7]);
        challenge.clear();
        assert!(matches!(
            acceptor
                .accept(&mut first, PEER, &mut challenge, now)
                .unwrap(),
            dtls::Accepted::Retry
        ));
        assert_eq!(&challenge[5..11], &[0, 0, 0, 0, 0, 7]);
        client.read_datagram(&mut challenge, now).unwrap();
        let mut answer = Vec::new();
        assert!(client.write_datagram(&mut answer, now).unwrap());
        let dtls::Accepted::Connection(server) = acceptor
            .accept(&mut answer, PEER, &mut Vec::new(), now)
            .unwrap()
        else {
            panic!("the retry cookie must allow allocation before the final fragment");
        };
        let mut server = *server;
        assert!(
            !server
                .write_datagram(&mut Vec::new(), now + Duration::from_millis(500))
                .unwrap()
        );
        let mut pair = Pair { client, server };
        pair.handshake(&mut Sim::perfect()).unwrap();
        assert_v12(&pair);
    }

    #[test]
    fn endpoint_policy_negotiates_highest_mutual_version() {
        use dtls::Versions::{V1_2, V1_2And1_3, V1_3};
        let chain = server_chain(KeyType::EcdsaP256);
        let client = Arc::new(client_config(&chain));
        let server = Arc::new(dtls_server_config(&chain));
        for (c, s) in [
            (V1_2, V1_2),
            (V1_2And1_3, V1_2),
            (V1_2, V1_2And1_3),
            (V1_3, V1_2And1_3),
            (V1_2And1_3, V1_3),
            (V1_2And1_3, V1_2And1_3),
        ] {
            let mut pair = make_pair(&client, &server, c, s);
            let mut sim = Sim::perfect();
            pair.handshake(&mut sim).unwrap();
            if c == V1_2 || s == V1_2 {
                assert_v12(&pair);
            } else {
                assert_dtls13(&pair);
            }
            pair.exchange(&mut sim, "negotiated endpoint policy");
        }
    }

    #[test]
    fn every_existing_ecdhe_aead_suite_with_mutual_certificates() {
        for suite in provider()
            .cipher_suites
            .iter()
            .copied()
            .filter(|s| s.version() == &version::TLS12 && !s.is_tls12_block_cipher())
        {
            let key_type =
                if suite.usable_for_signature_algorithm(browntls_core::SignatureAlgorithm::ECDSA) {
                    KeyType::EcdsaP256
                } else if prov::SIGNS_RSA {
                    KeyType::Rsa2048
                } else {
                    continue;
                };
            let server_chain = server_chain(key_type);
            let client_chain = client_chain(KeyType::EcdsaP256);
            let mut provider = (*provider()).clone();
            provider.cipher_suites = vec![suite];
            let client = Arc::new(
                ClientConfig::builder_with_provider(Arc::new(provider.clone()))
                    .with_protocol_versions(&[&version::TLS12])
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(PinnedServerVerifier::new(&server_chain))
                    .with_client_auth_cert(client_chain.cert_chain(), client_chain.private_key())
                    .unwrap(),
            );
            let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&version::TLS12])
                .unwrap()
                .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, true))
                .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
                .unwrap();
            server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
            let server = Arc::new(server);
            let mut pair = make_pair(&client, &server, dtls::Versions::V1_2, dtls::Versions::V1_2);
            pair.client.set_mtu(300).unwrap();
            pair.server.set_mtu(300).unwrap();
            let mut sim = Sim::perfect();
            pair.handshake(&mut sim)
                .unwrap_or_else(|e| panic!("{suite:?}: {e:?}"));
            assert_v12(&pair);
            assert_eq!(
                pair.server.peer_certificates().unwrap(),
                client_chain.cert_chain()
            );
            assert_eq!(
                pair.client.peer_certificates().unwrap(),
                server_chain.cert_chain()
            );
            let mut client_export = [0; 32];
            let mut server_export = [0; 32];
            pair.client
                .export_keying_material(&mut client_export, b"dtls12 test", None)
                .unwrap();
            pair.server
                .export_keying_material(&mut server_export, b"dtls12 test", None)
                .unwrap();
            assert_eq!(client_export, server_export);
            pair.exchange(&mut sim, "mutually authenticated");
        }
    }

    #[test]
    fn lost_reordered_and_duplicated_flights_recover() {
        let chain = server_chain(KeyType::EcdsaP256);
        let client = Arc::new(client_config(&chain));
        let server = Arc::new(dtls_server_config(&chain));
        for lost in 0..8 {
            let mut pair = make_pair(&client, &server, dtls::Versions::V1_2, dtls::Versions::V1_2);
            pair.client.set_mtu(300).unwrap();
            pair.server.set_mtu(300).unwrap();
            let policy = move |n: usize, _: &[u8]| {
                if n == lost {
                    Fate::Drop
                } else if n % 4 == 1 {
                    Fate::Hold
                } else if n % 4 == 2 {
                    Fate::Duplicate
                } else {
                    Fate::Deliver
                }
            };
            let mut sim = Sim::new(Link::new(policy), Link::new(policy));
            pair.handshake(&mut sim)
                .unwrap_or_else(|e| panic!("loss {lost}: {e:?}"));
            assert_v12(&pair);
            pair.exchange(&mut sim, "after flight recovery");
        }
    }

    #[test]
    fn resumption_is_opt_in_and_application_replays_are_dropped() {
        let chain = server_chain(KeyType::EcdsaP256);
        let client = Arc::new(client_config(&chain));
        let server = Arc::new(dtls_server_config(&chain));
        for _ in 0..2 {
            let mut pair = make_pair(&client, &server, dtls::Versions::V1_2, dtls::Versions::V1_2);
            let mut sim = Sim::perfect();
            pair.handshake(&mut sim).unwrap();
            assert_v12(&pair);
            let mut data = Vec::new();
            pair.client.send(b"once", &mut data).unwrap();
            let mut duplicate = data.clone();
            assert_eq!(
                pair.server
                    .read_datagram(&mut data, sim.now)
                    .unwrap()
                    .app_data()
                    .len(),
                1
            );
            assert!(
                pair.server
                    .read_datagram(&mut duplicate, sim.now)
                    .unwrap()
                    .app_data()
                    .is_empty()
            );
        }
    }

    #[test]
    fn dtls12_application_data_gives_no_round_trip_time_sample() {
        let chain = server_chain(KeyType::EcdsaP256);
        let client = Arc::new(client_config(&chain));
        let server = Arc::new(dtls_server_config(&chain));
        let mut pair = make_pair(&client, &server, dtls::Versions::V1_2, dtls::Versions::V1_2);
        let mut sim = Sim::perfect();
        pair.run(&mut sim, |client, server| {
            !client.handshaking() && !server.handshaking()
        })
        .unwrap();
        assert_v12(&pair);
        // The server's last flight is kept until the client's application
        // data acknowledges it, which comes whenever the application sends.
        assert!(pair.server.next_timeout().is_some());
        let before = pair.server.rtt_estimate();
        let later = sim.now + Duration::from_millis(500);
        let mut data = Vec::new();
        pair.client.send(b"late", &mut data).unwrap();
        pair.server.read_datagram(&mut data, later).unwrap();
        assert_eq!(pair.server.next_timeout(), None);
        assert_eq!(pair.server.rtt_estimate(), before);
    }

    #[test]
    fn stateless_acceptor_binds_the_cookie_to_the_address() {
        let chain = server_chain(KeyType::EcdsaP256);
        let config = Arc::new(dtls_server_config(&chain));
        let acceptor = dtls::Acceptor::new_with_versions(config, dtls::Versions::V1_2).unwrap();
        let mut client = dtls::ClientConnection::new_with_versions(
            Arc::new(client_config(&chain)),
            server_name(),
            dtls::Versions::V1_2,
        )
        .unwrap();
        let now = Duration::from_secs(1000);
        let mut first = Vec::new();
        client.write_datagram(&mut first, now).unwrap();
        let mut reply = Vec::new();
        assert!(matches!(
            acceptor.accept(&mut first, PEER, &mut reply, now).unwrap(),
            dtls::Accepted::Retry
        ));
        client.read_datagram(&mut reply, now).unwrap();
        let mut second = Vec::new();
        client.write_datagram(&mut second, now).unwrap();
        // Elsewhere the cookie is invalid: a fresh challenge for that
        // address (RFC 6347 §4.2.1), nothing kept.
        let mut challenge = Vec::new();
        assert!(matches!(
            acceptor
                .accept(&mut second.clone(), b"other address", &mut challenge, now)
                .unwrap(),
            dtls::Accepted::Retry
        ));
        assert!(!challenge.is_empty() && challenge.len() <= second.len());
        let dtls::Accepted::Connection(server) = acceptor
            .accept(&mut second, PEER, &mut Vec::new(), now)
            .unwrap()
        else {
            panic!("valid cookie refused")
        };
        let mut pair = Pair {
            client,
            server: *server,
        };
        let mut sim = Sim::perfect();
        pair.handshake(&mut sim).unwrap();
        assert_v12(&pair);
    }

    #[test]
    fn stateless_acceptor_cookie_binds_scoped_ipv6_peer_identity() {
        let chain = server_chain(KeyType::EcdsaP256);
        let config = Arc::new(dtls_server_config(&chain));
        let acceptor = dtls::Acceptor::new_with_versions(config, dtls::Versions::V1_2).unwrap();
        let mut client = dtls::ClientConnection::new_with_versions(
            Arc::new(client_config(&chain)),
            server_name(),
            dtls::Versions::V1_2,
        )
        .unwrap();
        let now = Duration::from_secs(1000);
        let mut first = Vec::new();
        assert!(client.write_datagram(&mut first, now).unwrap());

        let scope_two = scoped_ipv6_peer(2);
        let scope_three = scoped_ipv6_peer(3);
        let mut retry = Vec::new();
        assert!(matches!(
            acceptor
                .accept(&mut first, &scope_two, &mut retry, now)
                .unwrap(),
            dtls::Accepted::Retry
        ));
        client.read_datagram(&mut retry, now).unwrap();

        let mut second = Vec::new();
        assert!(client.write_datagram(&mut second, now).unwrap());
        let mut wrong_scope_output = Vec::new();
        assert!(matches!(
            acceptor
                .accept(
                    &mut second.clone(),
                    &scope_three,
                    &mut wrong_scope_output,
                    now
                )
                .unwrap(),
            dtls::Accepted::Retry
        ));
        assert!(!wrong_scope_output.is_empty() && wrong_scope_output.len() <= second.len());

        let dtls::Accepted::Connection(server) = acceptor
            .accept(&mut second, &scope_two, &mut Vec::new(), now)
            .unwrap()
        else {
            panic!("the cookie must admit the original scoped IPv6 peer");
        };
        let mut pair = Pair {
            client,
            server: *server,
        };
        let mut sim = Sim::perfect();
        sim.now = now;
        pair.handshake(&mut sim).unwrap();
        assert_v12(&pair);
    }

    #[test]
    fn required_client_certificate_and_server_verification_are_preserved() {
        let chain = server_chain(KeyType::EcdsaP256);
        let expected_client = client_chain(KeyType::EcdsaP256);
        let client = Arc::new(client_config(&chain));
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&expected_client, true))
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        let mut pair = make_pair(
            &client,
            &Arc::new(server),
            dtls::Versions::V1_2,
            dtls::Versions::V1_2,
        );
        assert!(matches!(
            pair.handshake(&mut Sim::perfect()),
            Err(Failure::Server(_))
        ));
        assert!(pair.server.is_handshaking());

        let untrusted = server_chain(KeyType::EcdsaP384);
        let server = Arc::new(dtls_server_config(&untrusted));
        let mut pair = make_pair(&client, &server, dtls::Versions::V1_2, dtls::Versions::V1_2);
        assert!(matches!(
            pair.handshake(&mut Sim::perfect()),
            Err(Failure::Client(_))
        ));
        assert!(pair.client.is_handshaking());
    }

    #[test]
    fn default_policy_and_timeouts_do_not_downgrade() {
        let chain = server_chain(KeyType::EcdsaP256);
        let config = Arc::new(client_config(&chain));
        let server = Arc::new(dtls_server_config(&chain));
        let mut pair = Pair {
            client: dtls::ClientConnection::new(config.clone(), server_name()).unwrap(),
            server: dtls::ServerConnection::new_with_versions(
                server.clone(),
                PEER,
                dtls::Versions::V1_2,
            )
            .unwrap(),
        };
        assert!(pair.handshake(&mut Sim::perfect()).is_err());
        let mut pair = make_pair(
            &config,
            &server,
            dtls::Versions::V1_2And1_3,
            dtls::Versions::V1_2And1_3,
        );
        let mut sim = Sim::new(Link::new(|_, _| Fate::Drop), Link::perfect());
        assert!(pair.handshake(&mut sim).is_err());
        assert_eq!(pair.client.protocol_version(), None);
    }

    #[test]
    fn the_version_list_of_a_configuration_bounds_the_endpoint_policy() {
        use dtls::Versions::{V1_2, V1_2And1_3, V1_3};
        // RFC 9852 and RFC 9851 leave DTLS alone. This is the library's own
        // rule: an endpoint speaks a DTLS version only when its policy and
        // the configuration's list both have the matching TLS version, so
        // a configuration with TLS 1.3 only never speaks DTLS 1.2.
        let chain = server_chain(KeyType::EcdsaP256);
        let tls13_only: &[&'static browntls_core::SupportedProtocolVersion] = &[&version::TLS13];
        let client = Arc::new(
            ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(tls13_only)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
                .with_no_client_auth(),
        );
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(tls13_only)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        server.ticketer = prov::Ticketer::new().unwrap();
        let server = Arc::new(server);

        // A DTLS 1.2-only endpoint cannot be made from it.
        let refused =
            Error::General("no configured version matches the DTLS endpoint policy".into());
        assert_eq!(
            dtls::ClientConnection::new_with_versions(client.clone(), server_name(), V1_2).err(),
            Some(refused.clone())
        );
        assert_eq!(
            dtls::ServerConnection::new_with_versions(server.clone(), PEER, V1_2).err(),
            Some(refused)
        );

        // An endpoint whose policy has both versions speaks DTLS 1.3...
        let mut pair = make_pair(&client, &server, V1_2And1_3, V1_2And1_3);
        pair.handshake(&mut Sim::perfect()).unwrap();
        assert_dtls13(&pair);
        let mut pair = make_pair(&client, &server, V1_3, V1_2And1_3);
        pair.handshake(&mut Sim::perfect()).unwrap();
        assert_dtls13(&pair);

        // ...and has no DTLS 1.2 for a peer that speaks nothing else, in
        // either role.
        let both = Arc::new(client_config(&chain));
        let mut pair = make_pair(&both, &server, V1_2, V1_2And1_3);
        assert!(pair.handshake(&mut Sim::perfect()).is_err());
        assert_eq!(pair.server.protocol_version(), None);
        let dtls12_server = Arc::new(dtls_server_config(&chain));
        let mut pair = make_pair(&client, &dtls12_server, V1_2And1_3, V1_2);
        assert!(pair.handshake(&mut Sim::perfect()).is_err());
        assert_eq!(pair.client.protocol_version(), None);
    }
    #[test]
    fn a_dtls13_capable_client_refuses_the_downgrade_sentinel() {
        let chain = server_chain(KeyType::EcdsaP256);
        let client = Arc::new(client_config(&chain));
        let server = Arc::new(dtls_server_config(&chain));
        let now = Duration::ZERO;
        // A server that could do DTLS 1.3 answers a DTLS 1.2-only client:
        // its ServerHello random ends with the RFC 8446 §4.1.3 sentinel.
        let mut legacy = dtls::ClientConnection::new_with_versions(
            client.clone(),
            server_name(),
            dtls::Versions::V1_2,
        )
        .unwrap();
        let mut server = dtls::ServerConnection::new_without_cookie_exchange_with_settings(
            server,
            PEER,
            dtls::Settings::default().with_versions(dtls::Versions::V1_2And1_3),
        )
        .unwrap();
        let mut hello = Vec::new();
        assert!(legacy.write_datagram(&mut hello, now).unwrap());
        server.read_datagram(&mut hello, now).unwrap();
        let mut flight = Vec::new();
        assert!(server.write_datagram(&mut flight, now).unwrap());
        // Record header, handshake header, server_version, then the random.
        assert_eq!(flight[0], 22);
        assert_eq!(flight[13], 2);
        assert_eq!(&flight[51..59], b"DOWNGRD\x01");

        // A client that offered DTLS 1.3 as well refuses it, before it
        // looks any further.
        let mut capable = dtls::ClientConnection::new_with_versions(
            client,
            server_name(),
            dtls::Versions::V1_2And1_3,
        )
        .unwrap();
        assert!(capable.write_datagram(&mut Vec::new(), now).unwrap());
        assert_eq!(
            capable.read_datagram(&mut flight.clone(), now).unwrap_err(),
            Error::PeerMisbehaved(
                browntls_core::PeerMisbehaved::AttemptedDowngradeToTls12WhenTls13IsSupported
            )
        );
        let mut alert = Vec::new();
        assert!(capable.write_datagram(&mut alert, now).unwrap());
        assert_eq!(alert[0], 21);
        assert_eq!(
            &alert[alert.len() - 2..],
            [2, 47],
            "fatal illegal_parameter"
        );
        // The DTLS 1.2-only client takes it.
        legacy.read_datagram(&mut flight, now).unwrap();
        assert_eq!(legacy.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
    }

    include!("dtls12_resumption.rs");
    include!("dtls12_combos.rs");
    include!("dtls12_cbc.rs");
}
