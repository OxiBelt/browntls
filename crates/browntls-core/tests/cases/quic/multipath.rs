mod multipath {
    use super::*;
    use bq::{Algorithm, PacketKey, Tag};
    use browntls_core::crypto::cipher::{AeadKey, Iv};

    // A downstream provider implementing only the original required methods.
    struct Legacy;

    impl Algorithm for Legacy {
        fn packet_key(&self, _: AeadKey, _: Iv) -> Box<dyn PacketKey> {
            Box::new(Legacy)
        }
        fn header_protection_key(&self, key: AeadKey) -> Box<dyn bq::HeaderProtectionKey> {
            quic_suite(&prov::cipher_suite::TLS13_AES_128_GCM_SHA256)
                .quic
                .header_protection_key(key)
        }
        fn aead_key_len(&self) -> usize {
            16
        }
    }

    impl PacketKey for Legacy {
        fn encrypt_in_place(&self, _: u64, _: &[u8], body: &mut [u8]) -> Result<Tag, Error> {
            body[0] = 7;
            Ok(Tag::from([0; 16]))
        }
        fn decrypt_in_place<'a>(
            &self,
            _: u64,
            _: &[u8],
            body: &'a mut [u8],
        ) -> Result<&'a [u8], Error> {
            body[0] = 8;
            Ok(body)
        }
        fn tag_len(&self) -> usize {
            16
        }
        fn confidentiality_limit(&self) -> u64 {
            1
        }
        fn integrity_limit(&self) -> u64 {
            1
        }
    }

    #[test]
    fn capability_requires_a_nonempty_universal_set() {
        let mut provider = prov::default_provider();
        assert!(provider.supports_quic_multipath());
        let chain = server_chain(KeyType::EcdsaP256);
        assert!(b_client_config(&chain).supports_quic_multipath());
        assert!(b_server_config(&chain).supports_quic_multipath());
        let suite = quic_suite(&prov::cipher_suite::TLS13_AES_128_GCM_SHA256).suite;
        let legacy = Box::leak(Box::new(browntls_core::Tls13CipherSuite {
            common: browntls_core::CipherSuiteCommon {
                suite: suite.common.suite,
                hash_provider: suite.common.hash_provider,
                confidentiality_limit: suite.common.confidentiality_limit,
            },
            hkdf_provider: suite.hkdf_provider,
            aead_alg: suite.aead_alg,
            quic: Some(&Legacy),
        }));
        provider
            .cipher_suites
            .push(browntls_core::SupportedCipherSuite::Tls13(legacy));
        assert!(!provider.supports_quic_multipath());
        assert!(!b_client_config_with(&chain, provider.clone()).supports_quic_multipath());
        // The standard constructor remains available to a single-path
        // transport. Its selected suite must report the actual algorithm.
        let mut only_legacy = provider.clone();
        only_legacy.cipher_suites = vec![browntls_core::SupportedCipherSuite::Tls13(legacy)];
        let mut client = bq::ClientConnection::new(
            Arc::new(b_client_config_with(&chain, only_legacy)),
            bq::Version::V1,
            server_name(),
            CLIENT_PARAMS.to_vec(),
        )
        .unwrap();
        let mut server = bq::ServerConnection::new(
            Arc::new(b_server_config(&chain)),
            bq::Version::V1,
            SERVER_PARAMS.to_vec(),
        )
        .unwrap();
        let mut hello = Vec::new();
        client.write_hs(&mut hello);
        server.read_hs(&hello).unwrap();
        let mut flight = Vec::new();
        server.write_hs(&mut flight);
        client.read_hs(&flight).unwrap();
        assert_eq!(client.selected_suite_supports_multipath(), Some(false));
        assert_eq!(server.selected_suite_supports_multipath(), Some(true));

        provider.cipher_suites.retain(|s| !s.usable_for_quic());
        assert!(!provider.supports_quic_multipath());
        provider.cipher_suites.clear();
        assert!(!provider.supports_quic_multipath());
    }

    #[test]
    fn legacy_provider_defaults_are_path_zero_only() {
        assert!(!Legacy.supports_multipath());
        let mut body = [0];
        for (path, pn) in [(1, 0), (u32::MAX, 9), (0, 1 << 62)] {
            assert!(matches!(
                Legacy.encrypt_in_place_for_path(path, pn, &[], &mut body),
                Err(Error::General(_))
            ));
            assert!(matches!(
                Legacy.decrypt_in_place_for_path(path, pn, &[], &mut body),
                Err(Error::General(_))
            ));
            assert_eq!(body, [0]);
        }
        Legacy
            .encrypt_in_place_for_path(0, 0, &[], &mut body)
            .unwrap();
        assert_eq!(body, [7]);
        assert_eq!(
            Legacy
                .decrypt_in_place_for_path(0, 0, &[], &mut body)
                .unwrap(),
            &[8]
        );
    }

    #[test]
    fn rustls_packet_protection_agrees_in_both_directions() {
        let chain = server_chain(KeyType::EcdsaP256);
        for suite in [
            &prov::cipher_suite::TLS13_AES_128_GCM_SHA256,
            &prov::cipher_suite::TLS13_AES_256_GCM_SHA384,
            &prov::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let mut provider = prov::default_provider();
            provider
                .cipher_suites
                .retain(|s| s.suite() == suite.suite());
            let mut client = b_client(&Arc::new(b_client_config_with(&chain, provider)));
            let mut server = r_server(&r_server_config(&chain));
            handshake(&mut client, &mut server).unwrap();
            let c = client.keys[ONE_RTT].as_ref().unwrap();
            let s = server.keys[ONE_RTT].as_ref().unwrap();
            for (send, recv) in [(&c.local, &s.remote), (&s.local, &c.remote)] {
                for path in [0, 1, 0x12345678, u32::MAX] {
                    let packet = send.packet.path_packet(path);
                    assert_eq!(packet, recv.packet.path_packet(path));
                    assert!(recv.packet.opens_on(path, &packet));
                    assert!(!recv.packet.opens_on(path ^ 1, &packet));
                }
            }
        }
    }
}
