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
