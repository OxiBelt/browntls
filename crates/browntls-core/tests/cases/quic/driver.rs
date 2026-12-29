// Ordered, level-aware driver tests shared by both providers.
mod ordered {
    use super::*;
    use bq::{Driver, Event, Install, Level, Version};

    fn check_paths(send: bq::OneRttPacketKeys<'_>, recv: bq::OneRttPacketKeys<'_>) {
        for path in [0, 1, u32::MAX] {
            let mut data = b"payload".to_vec();
            let tag = send
                .encrypt_in_place_for_path(path, 7, b"h", &mut data)
                .unwrap();
            data.extend_from_slice(tag.as_ref());
            assert!(matches!(
                recv.decrypt_in_place_for_path(path ^ 1, 7, b"h", &mut data.clone()),
                Err(Error::DecryptError)
            ));
            assert_eq!(
                recv.decrypt_in_place_for_path(path, 7, b"h", &mut data)
                    .unwrap(),
                b"payload"
            );
        }
    }

    fn request(d: &mut Driver, level: Level) {
        assert!(matches!(d.next_event().unwrap(), Event::Read(l) if l == level));
    }

    fn write(d: &mut Driver, expected: Level) -> Vec<u8> {
        let Event::Write { level, bytes } = d.next_event().unwrap() else {
            panic!("expected CRYPTO");
        };
        assert_eq!(level, expected);
        assert!(!bytes.is_empty());
        bytes
    }

    fn validate(d: &mut Driver, expected: &[u8]) {
        assert_eq!(
            d.connection().fresh_quic_transport_parameters(),
            Some(expected)
        );
        for _ in 0..2 {
            assert!(
                matches!(d.next_event().unwrap(), Event::ValidateParameters(p) if p == expected)
            );
            assert!(d.read(Level::Handshake, &[0]).is_err());
        }
        d.validate_parameters(true).unwrap();
        assert!(d.validate_parameters(true).is_err());
    }

    #[test]
    fn server_refusal_is_terminal_and_precedes_any_flight() {
        let chain = server_chain(KeyType::EcdsaP256);
        let (c, s) = zero_rtt_configs(&chain);
        let mut client =
            bq::ClientConnection::new(c, Version::V1, server_name(), CLIENT_PARAMS.to_vec())
                .unwrap();
        let mut bytes = vec![];
        client.write_hs(&mut bytes);
        assert!(Driver::client(client).is_err());
        let mut server =
            Driver::server(bq::ServerConnection::new(s, Version::V1, vec![]).unwrap()).unwrap();
        request(&mut server, Level::Initial);
        assert!(server.read(Level::OneRtt, &bytes).is_err());
        assert_eq!(server.read(Level::Initial, &bytes).unwrap(), bytes.len());
        assert!(matches!(
            server.next_event().unwrap(),
            Event::ValidateParameters(_)
        ));
        assert!(server.validate_parameters(false).is_err());
        assert!(server.next_event().is_err());
        assert!(server.connection().alert().is_none());
    }

    #[test]
    fn ordered_keys_parameters_tickets_and_explicit_early_check() {
        let chain = server_chain(KeyType::EcdsaP256);
        let (c, s) = zero_rtt_configs(&chain);
        for round in 0..3 {
            let v = if round == 0 { Version::V1 } else { Version::V2 };
            let mut client = Driver::client(
                bq::ClientConnection::new(c.clone(), v, server_name(), CLIENT_PARAMS.to_vec())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(client.selected_suite_supports_multipath(), None);
            assert_eq!(client.connection().fresh_quic_transport_parameters(), None);
            if round != 0 {
                let Event::Keys(early @ Install::ZeroRtt(_)) = client.next_event().unwrap() else {
                    panic!("missing early keys")
                };
                assert!(early.one_rtt_packet_keys(bq::PathMode::Multipath).is_none());
                assert_eq!(
                    client.connection().quic_transport_parameters(),
                    Some(SERVER_PARAMS)
                );
            }
            let hello = write(&mut client, Level::Initial);
            let mut server = if round == 1 {
                let mut server = Driver::server(
                    bq::ServerConnection::new(s.clone(), v, SERVER_PARAMS.to_vec()).unwrap(),
                )
                .unwrap();
                request(&mut server, Level::Initial);
                assert_eq!(server.read(Level::Initial, &hello).unwrap(), hello.len());
                server
            } else {
                let mut accepted = bq::Acceptor::new(v).read_hs(&hello).unwrap().unwrap();
                if round == 2 {
                    accepted.set_zero_rtt_check(|a| a.resumption_data() == b"session");
                }
                Driver::accepted(accepted, s.clone(), Version::V2, SERVER_PARAMS.to_vec()).unwrap()
            };
            assert!(server.connection().zero_rtt_keys().is_none());
            server.set_resumption_data(&vec![0; 65535]).unwrap();
            assert!(server.set_resumption_data(&vec![0; 65536]).is_err());
            server.set_resumption_data(b"session").unwrap();
            validate(&mut server, CLIENT_PARAMS);
            if round == 2 {
                assert!(matches!(
                    server.next_event().unwrap(),
                    Event::Keys(Install::ZeroRtt(_))
                ));
            }
            let sh = write(&mut server, Level::Initial);
            let Event::Keys(hs @ Install::Handshake(_)) = server.next_event().unwrap() else {
                panic!("missing handshake keys")
            };
            assert!(hs.one_rtt_packet_keys(bq::PathMode::Multipath).is_none());
            request(&mut client, Level::Initial);
            client.set_version(Version::V2).unwrap();
            assert_eq!(client.read(Level::Initial, &sh).unwrap(), sh.len());
            assert!(matches!(
                client.next_event().unwrap(),
                Event::Keys(Install::Handshake(_))
            ));
            let flight = write(&mut server, Level::Handshake);
            let Event::Keys(mut server_keys @ Install::OneRtt { next: Some(_), .. }) =
                server.next_event().unwrap()
            else {
                panic!("missing application keys")
            };
            request(&mut client, Level::Handshake);
            let n = client.read(Level::Handshake, &flight).unwrap();
            assert!(n > 0 && n < flight.len());
            assert!(client.connection().is_handshaking());
            validate(&mut client, SERVER_PARAMS);
            request(&mut client, Level::Handshake);
            assert_eq!(
                client.read(Level::Handshake, &flight[n..]).unwrap(),
                flight.len() - n
            );
            let finish = write(&mut client, Level::Handshake);
            let Event::Keys(mut client_keys @ Install::OneRtt { next: Some(_), .. }) =
                client.next_event().unwrap()
            else {
                panic!("missing application keys")
            };
            assert!(matches!(
                client.next_event().unwrap(),
                Event::HandshakeComplete
            ));
            request(&mut server, Level::Handshake);
            assert_eq!(
                server.read(Level::Handshake, &finish).unwrap(),
                finish.len()
            );
            let tickets = write(&mut server, Level::OneRtt);
            assert!(matches!(
                server.next_event().unwrap(),
                Event::HandshakeComplete
            ));
            assert_eq!(client.selected_suite_supports_multipath(), Some(true));
            assert_eq!(server.selected_suite_supports_multipath(), Some(true));
            check_paths(
                client_keys
                    .one_rtt_packet_keys(bq::PathMode::Multipath)
                    .unwrap(),
                server_keys
                    .one_rtt_packet_keys(bq::PathMode::Multipath)
                    .unwrap(),
            );
            let single = client_keys
                .one_rtt_packet_keys(bq::PathMode::SinglePath)
                .unwrap();
            let mut buf = [42; 16];
            assert!(matches!(
                single.encrypt_in_place_for_path(1, 0, &[], &mut buf),
                Err(Error::General(_))
            ));
            assert!(matches!(
                single.decrypt_in_place_for_path(1, 0, &[], &mut buf),
                Err(Error::General(_))
            ));
            assert_eq!(buf, [42; 16]);
            let next = |k: &mut Install| {
                let Install::OneRtt {
                    next: Some(secrets),
                    ..
                } = k
                else {
                    unreachable!()
                };
                secrets.next_packet_keys()
            };
            check_paths(
                next(&mut server_keys).one_rtt_packet_keys(bq::PathMode::Multipath),
                next(&mut client_keys).one_rtt_packet_keys(bq::PathMode::Multipath),
            );
            request(&mut client, Level::OneRtt);
            assert_eq!(client.read(Level::OneRtt, &tickets).unwrap(), tickets.len());
            let bq::Connection::Client(conn) = client.connection() else {
                unreachable!()
            };
            assert!(conn.tls13_tickets_received() > 0);
            assert_eq!(conn.is_early_data_accepted(), round == 2);
            assert_eq!(
                conn.handshake_kind() == Some(browntls_core::HandshakeKind::Resumed),
                round > 0
            );
        }
    }
}
