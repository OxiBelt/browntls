// Ordered, level-aware driver tests shared by both providers.
mod ordered {
    use super::*;
    use bq::{Driver, Event, Install, Level, Version};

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
            if round != 0 {
                assert!(matches!(
                    client.next_event().unwrap(),
                    Event::Keys(Install::ZeroRtt(_))
                ));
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
            assert!(matches!(
                server.next_event().unwrap(),
                Event::Keys(Install::Handshake(_))
            ));
            request(&mut client, Level::Initial);
            client.set_version(Version::V2).unwrap();
            assert_eq!(client.read(Level::Initial, &sh).unwrap(), sh.len());
            assert!(matches!(
                client.next_event().unwrap(),
                Event::Keys(Install::Handshake(_))
            ));
            let flight = write(&mut server, Level::Handshake);
            assert!(matches!(
                server.next_event().unwrap(),
                Event::Keys(Install::OneRtt { next: Some(_), .. })
            ));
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
            assert!(matches!(
                client.next_event().unwrap(),
                Event::Keys(Install::OneRtt { .. })
            ));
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
