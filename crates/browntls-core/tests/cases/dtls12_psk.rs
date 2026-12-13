// DTLS 1.2 with the PSK cipher suites (RFC 4279, RFC 5489; RFC 6655, RFC
// 7905 §2 and RFC 8442 §3 name DTLS 1.2 alongside TLS 1.2), over the
// simulated datagram network of `dtls.rs`.

#[cfg(feature = "tls12")]
mod dtls12_psk_cases {
    use super::*;
    use browntls_core::psk::Tls12Psk;
    use browntls_core::version;

    const IDENTITY: &[u8] = b"datagram-client";

    fn key() -> Arc<Tls12Psk> {
        Arc::new(Tls12Psk::new(IDENTITY.to_vec(), vec![0x3c; 32]).unwrap())
    }

    fn configs(
        suite: browntls_core::SupportedCipherSuite,
    ) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        configs_with(suite, key(), false)
    }

    fn configs_with(
        suite: browntls_core::SupportedCipherSuite,
        client_key: Arc<Tls12Psk>,
        reveal_unknown_psk_identities: bool,
    ) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let chain = server_chain(KeyType::EcdsaP256);
        let mut provider = prov::default_provider();
        provider.cipher_suites = vec![suite];
        let provider = Arc::new(provider);
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
            .with_no_client_auth();
        client.tls12_psks = vec![client_key];
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_tls12_psks_only(Arc::new(vec![key()]));
        server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        server.reveal_unknown_psk_identities = reveal_unknown_psk_identities;
        (Arc::new(client), Arc::new(server))
    }

    /// Every PSK suite, with the cookie exchange, over a perfect network
    /// and over one that drops every third datagram.
    #[test]
    fn dtls12_every_psk_suite() {
        for suite in prov::TLS12_PSK_CIPHER_SUITES {
            for lossy in [false, true] {
                let (client, server) = configs(*suite);
                let mut pair = Pair {
                    client: dtls::ClientConnection::new_with_versions(
                        client,
                        server_name(),
                        dtls::Versions::V1_2,
                    )
                    .unwrap(),
                    server: dtls::ServerConnection::new_with_versions(
                        server,
                        PEER,
                        dtls::Versions::V1_2,
                    )
                    .unwrap(),
                };
                let mut sim = match lossy {
                    false => Sim::perfect(),
                    true => Sim::new(
                        Link::new(|n, _| match n % 3 {
                            1 => Fate::Drop,
                            _ => Fate::Deliver,
                        }),
                        Link::new(|n, _| match n % 3 {
                            2 => Fate::Drop,
                            _ => Fate::Deliver,
                        }),
                    ),
                };
                pair.handshake(&mut sim)
                    .unwrap_or_else(|e| panic!("{suite:?} lossy={lossy}: {e:?}"));
                for common in [
                    &**pair.client as &browntls_core::CommonState,
                    &**pair.server,
                ] {
                    assert_eq!(common.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
                    assert_eq!(common.negotiated_cipher_suite(), Some(*suite));
                    assert_eq!(common.external_psk_identity(), Some(IDENTITY));
                    assert!(common.peer_certificates().is_none());
                }
                pair.exchange(&mut sim, "psk");
            }
        }
    }

    #[test]
    fn explicit_identity_refuses_psk_before_dtls_output() {
        use browntls_core::pki_types::DnsName;
        use browntls_core::{ClientServerIdentity, ReferenceIdentifier, ServiceIdentity};

        let (client, _) = configs(prov::TLS12_PSK_CIPHER_SUITES[0]);
        let identity = ClientServerIdentity::new(
            server_name(),
            ServiceIdentity::new(vec![ReferenceIdentifier::Dns(
                DnsName::try_from("localhost").unwrap(),
            )])
            .unwrap(),
        );
        assert!(matches!(
            dtls::ClientConnection::new_with_identity_and_settings(
                client,
                identity,
                dtls::Settings::default().with_versions(dtls::Versions::V1_2),
            ),
            Err(Error::NoCertificateAuthenticatedCipherSuites)
        ));
    }

    /// How a handshake with `client_key` ends.
    fn outcome(
        suite: browntls_core::SupportedCipherSuite,
        client_key: Arc<Tls12Psk>,
        reveal: bool,
    ) -> String {
        let (client, server) = configs_with(suite, client_key, reveal);
        let mut pair = Pair {
            client: dtls::ClientConnection::new_with_versions(
                client,
                server_name(),
                dtls::Versions::V1_2,
            )
            .unwrap(),
            server: dtls::ServerConnection::new_with_versions(server, PEER, dtls::Versions::V1_2)
                .unwrap(),
        };
        let result = pair.handshake(&mut Sim::perfect());
        assert!(pair.server.external_psk_identity().is_none());
        format!("{:?}", result.unwrap_err())
    }

    /// An unknown identity ends the handshake as a wrong key does (RFC 4279
    /// §2), unless the server reveals it with `unknown_psk_identity`.
    #[test]
    fn dtls12_unknown_identity_is_hidden() {
        let suite = prov::TLS12_PSK_CIPHER_SUITES[0];
        let stranger = || Arc::new(Tls12Psk::new(b"stranger".to_vec(), vec![0x3c; 32]).unwrap());
        let wrong_key = Arc::new(Tls12Psk::new(IDENTITY.to_vec(), vec![0x11; 32]).unwrap());
        assert_eq!(
            outcome(suite, stranger(), false),
            outcome(suite, wrong_key, false)
        );
        // Over DTLS the server drops the client's Finished, which does not
        // authenticate, so the client gives up retransmitting.
        assert!(outcome(suite, stranger(), false).contains("retransmissions"));
        assert_eq!(
            outcome(suite, stranger(), true),
            "Server(PeerIncompatible(UnknownPskIdentity))"
        );
    }
}
