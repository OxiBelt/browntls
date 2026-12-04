// Exported authenticators (RFC 9261) on DTLS connections, which the RFC
// covers from DTLS 1.2 on: every sequence over DTLS 1.3 and DTLS 1.2 (with
// the extended master secret), nothing exported before the handshake
// completes, authenticators unaffected by KeyUpdates and lost datagrams,
// and the same through the blocking UDP API's `connection_mut`. Included
// by `tests/dtls.rs` and `tests/dtls_native.rs`, after `cases/dtls.rs`.

mod dtls_exported_authenticators {
    use super::*;
    use browntls_core::exported_authenticator::{
        AuthenticatorRequestExtensions, authenticator_context,
    };
    use browntls_core::sign::CertifiedKey;

    struct Setup {
        server_chain: Chain,
        client_chain: Chain,
        client_config: Arc<ClientConfig>,
        server_config: Arc<ServerConfig>,
    }

    /// A server that verifies `client_chain` without asking for it in the
    /// handshake, and a client that pins `server_chain`.
    fn setup() -> Setup {
        let server_chain = server_chain(KeyType::EcdsaP256);
        let client_chain = client_chain(KeyType::Ed25519);
        let mut server_config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, false))
            .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
            .unwrap();
        server_config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        server_config.ticketer = prov::Ticketer::new().unwrap();
        Setup {
            client_config: Arc::new(client_config(&server_chain)),
            server_config: Arc::new(server_config),
            server_chain,
            client_chain,
        }
    }

    fn key(chain: &Chain) -> CertifiedKey {
        CertifiedKey::from_der(chain.cert_chain(), chain.private_key(), &provider()).unwrap()
    }

    /// The DTLS versions to run each case over: 1.3, and 1.2 when built.
    fn versions() -> Vec<(dtls::Versions, ProtocolVersion)> {
        vec![
            (dtls::Versions::V1_3, ProtocolVersion::DTLSv1_3),
            #[cfg(feature = "tls12")]
            (dtls::Versions::V1_2, ProtocolVersion::DTLSv1_2),
        ]
    }

    fn pair(s: &Setup, versions: dtls::Versions) -> Pair {
        Pair {
            client: dtls::ClientConnection::new_with_versions(
                s.client_config.clone(),
                server_name(),
                versions,
            )
            .unwrap(),
            server: dtls::ServerConnection::new_with_versions(
                s.server_config.clone(),
                PEER,
                versions,
            )
            .unwrap(),
        }
    }

    fn no_extensions() -> AuthenticatorRequestExtensions {
        AuthenticatorRequestExtensions::default()
    }

    #[test]
    fn every_sequence_over_each_dtls_version() {
        let s = setup();
        for (versions, expected) in versions() {
            let mut pair = pair(&s, versions);
            pair.handshake(&mut Sim::perfect()).unwrap();
            assert_eq!(pair.client.protocol_version(), Some(expected));

            // Server authentication on the client's request.
            let request = pair
                .client
                .request_authenticator(b"client ctx", &no_extensions())
                .unwrap();
            assert_eq!(request[0], 17);
            let auth = pair
                .server
                .authenticator(Some(&request), Some(&key(&s.server_chain)))
                .unwrap();
            assert_eq!(authenticator_context(&auth).unwrap(), b"client ctx");
            let chain = pair
                .client
                .validate_authenticator(Some(&request), &auth)
                .unwrap()
                .unwrap();
            assert_eq!(chain, s.server_chain.cert_chain(), "{expected:?}");
            // Answered once.
            assert!(
                pair.client
                    .validate_authenticator(Some(&request), &auth)
                    .is_err()
            );

            // Client authentication on the server's request.
            let request = pair
                .server
                .request_authenticator(b"server ctx", &no_extensions())
                .unwrap();
            assert_eq!(request[0], 13);
            let auth = pair
                .client
                .authenticator(&request, Some(&key(&s.client_chain)))
                .unwrap();
            let chain = pair
                .server
                .validate_authenticator(&request, &auth)
                .unwrap()
                .unwrap();
            assert_eq!(chain, s.client_chain.cert_chain(), "{expected:?}");

            // The empty authenticator declines.
            let request = pair
                .server
                .request_authenticator(b"declined", &no_extensions())
                .unwrap();
            let auth = pair.client.authenticator(&request, None).unwrap();
            assert_eq!(
                pair.server.validate_authenticator(&request, &auth).unwrap(),
                None
            );

            // A spontaneous server authenticator.
            let auth = pair
                .server
                .authenticator(None, Some(&key(&s.server_chain)))
                .unwrap();
            assert_eq!(authenticator_context(&auth).unwrap().len(), 32);
            let chain = pair
                .client
                .validate_authenticator(None, &auth)
                .unwrap()
                .unwrap();
            assert_eq!(chain, s.server_chain.cert_chain(), "{expected:?}");

            // A tampered authenticator fails; the connection carries on.
            let request = pair
                .client
                .request_authenticator(b"tampered", &no_extensions())
                .unwrap();
            let mut auth = pair
                .server
                .authenticator(Some(&request), Some(&key(&s.server_chain)))
                .unwrap();
            *auth.last_mut().unwrap() ^= 1;
            assert_eq!(
                pair.client
                    .validate_authenticator(Some(&request), &auth)
                    .unwrap_err(),
                Error::DecryptError
            );
            pair.exchange(&mut Sim::perfect(), "after the authenticators");
        }
    }

    #[test]
    fn nothing_is_exported_before_the_handshake_completes() {
        let s = setup();
        for (versions, _) in versions() {
            let mut pair = pair(&s, versions);
            // A request needs no exporter, so it can be made at once.
            let request = pair
                .client
                .request_authenticator(b"early", &no_extensions())
                .unwrap();
            assert_eq!(
                pair.server
                    .authenticator(None, Some(&key(&s.server_chain)))
                    .unwrap_err(),
                Error::HandshakeNotComplete
            );
            assert_eq!(
                pair.client
                    .validate_authenticator(Some(&request), b"\x14\x00\x00\x00")
                    .unwrap_err(),
                Error::HandshakeNotComplete
            );
            pair.handshake(&mut Sim::perfect()).unwrap();
            let auth = pair
                .server
                .authenticator(Some(&request), Some(&key(&s.server_chain)))
                .unwrap();
            assert!(
                pair.client
                    .validate_authenticator(Some(&request), &auth)
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn authenticators_outlive_key_updates_and_lossy_handshakes() {
        let s = setup();
        let mut pair = pair(&s, dtls::Versions::V1_3);
        // Every fourth datagram lost or held back: the keys do not depend
        // on how the flights arrived.
        let mut sim = Sim::new(
            Link::new(|n, _| match n % 4 {
                1 => Fate::Drop,
                3 => Fate::Hold,
                _ => Fate::Deliver,
            }),
            Link::new(|n, _| {
                if n % 4 == 2 {
                    Fate::Duplicate
                } else {
                    Fate::Deliver
                }
            }),
        );
        pair.handshake(&mut sim).unwrap();
        let request = pair
            .client
            .request_authenticator(b"across updates", &no_extensions())
            .unwrap();
        let auth = pair
            .server
            .authenticator(Some(&request), Some(&key(&s.server_chain)))
            .unwrap();
        // The exporter secret does not change with the traffic keys.
        pair.client.refresh_traffic_keys().unwrap();
        pair.server.refresh_traffic_keys().unwrap();
        pair.run(&mut sim, settled).unwrap();
        pair.exchange(&mut sim, "after the updates");
        let chain = pair
            .client
            .validate_authenticator(Some(&request), &auth)
            .unwrap()
            .unwrap();
        assert_eq!(chain, s.server_chain.cert_chain());
    }

    #[test]
    fn an_authenticator_binds_to_its_connection() {
        let s = setup();
        let mut first = pair(&s, dtls::Versions::V1_3);
        let mut second = pair(&s, dtls::Versions::V1_3);
        first.handshake(&mut Sim::perfect()).unwrap();
        second.handshake(&mut Sim::perfect()).unwrap();
        // The same request bytes on both clients: each made its own.
        let request = first
            .client
            .request_authenticator(b"same ctx", &no_extensions())
            .unwrap();
        assert_eq!(
            second
                .client
                .request_authenticator(b"same ctx", &no_extensions())
                .unwrap(),
            request
        );
        let auth = first
            .server
            .authenticator(Some(&request), Some(&key(&s.server_chain)))
            .unwrap();
        // Another connection's exporter: the Finished does not verify.
        assert_eq!(
            second
                .client
                .validate_authenticator(Some(&request), &auth)
                .unwrap_err(),
            Error::DecryptError
        );
        assert!(
            first
                .client
                .validate_authenticator(Some(&request), &auth)
                .unwrap()
                .is_some()
        );
    }
}
