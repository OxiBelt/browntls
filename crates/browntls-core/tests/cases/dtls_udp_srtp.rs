// DTLS-SRTP (RFC 5764) through the blocking `UdpClient` and `UdpServer`,
// DTLS 1.3 and DTLS 1.2: both ends report the same profile, MKI and SRTP
// keys. Included after `cases/dtls_udp.rs`.

mod udp_srtp_cases {
    use super::*;
    use browntls_core::dtls::{SrtpProtectionProfile as P, SrtpSettings};

    #[test]
    fn blocking_udp_adapters_negotiate_srtp() {
        // A `Vec`: without `tls12` the list has one element.
        let versions = vec![
            (dtls::Versions::V1_3, ProtocolVersion::DTLSv1_3),
            #[cfg(feature = "tls12")]
            (dtls::Versions::V1_2, ProtocolVersion::DTLSv1_2),
        ];
        for (versions, version) in versions {
            let chain = server_chain(KeyType::EcdsaP256);
            let server_settings = dtls::Settings::default().with_versions(versions).with_srtp(
                SrtpSettings::new(&[P::SRTP_AES128_CM_HMAC_SHA1_80, P::SRTP_AEAD_AES_128_GCM])
                    .unwrap()
                    .with_mki_accepted(true),
            );
            let mut server = UdpServer::new_with_settings(
                Arc::new(dtls_server_config(&chain)),
                loopback(),
                server_settings,
            )
            .unwrap();
            server.set_read_timeout(Some(Duration::from_secs(10)));
            let addr = server.socket().local_addr().unwrap();
            let server_task = thread::spawn(move || {
                let ServerEvent::Connected(peer) = server.next_event().unwrap() else {
                    panic!("unexpected handshake event");
                };
                let conn = server.connection(peer).unwrap();
                let agreed = (
                    conn.srtp_protection_profile(),
                    conn.srtp_mki().map(<[u8]>::to_vec),
                    conn.srtp_keying_material().unwrap().as_bytes().to_vec(),
                );
                let ServerEvent::Received(peer, data) = server.next_event().unwrap() else {
                    panic!("expected an authenticated datagram");
                };
                server.send_to(&data, peer).unwrap();
                agreed
            });
            let client_settings = dtls::Settings::default().with_versions(versions).with_srtp(
                SrtpSettings::new(&[P::SRTP_AEAD_AES_128_GCM, P::SRTP_AES128_CM_HMAC_SHA1_80])
                    .unwrap()
                    .with_mki(b"mki")
                    .unwrap(),
            );
            let mut client = UdpClient::connect_with_settings(
                Arc::new(client_config(&chain)),
                server_name(),
                client_socket(addr),
                client_settings,
            )
            .unwrap();
            client.set_read_timeout(Some(Duration::from_secs(10)));
            let conn = client.connection();
            assert_eq!(conn.protocol_version(), Some(version));
            assert_eq!(
                conn.srtp_protection_profile(),
                Some(P::SRTP_AEAD_AES_128_GCM)
            );
            assert_eq!(conn.srtp_mki(), Some(&b"mki"[..]));
            let keys = conn.srtp_keying_material().unwrap();
            assert_eq!(keys.as_bytes().len(), 2 * (16 + 12));
            let keys = keys.as_bytes().to_vec();
            client.send(b"after SRTP keys").unwrap();
            let mut data = [0; 32];
            let len = client.recv(&mut data).unwrap();
            assert_eq!(&data[..len], b"after SRTP keys");
            assert_eq!(
                server_task.join().unwrap(),
                (Some(P::SRTP_AEAD_AES_128_GCM), Some(b"mki".to_vec()), keys)
            );
        }
    }
}
