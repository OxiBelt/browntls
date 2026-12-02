// Included inside dtls12_cases, after the DTLS 1.3 cases whose helpers it
// uses: DTLS 1.2 (the opt-in) next to features only DTLS 1.3 has.
mod combination_cases {
    use super::*;

    /// DTLS 1.2 has no post-handshake client authentication (RFC 9147
    /// §5.8.4 is DTLS 1.3): a request on a DTLS 1.2 connection is refused
    /// and sends nothing.
    #[test]
    fn dtls12_refuses_post_handshake_client_auth() {
        let server_chain = server_chain(KeyType::EcdsaP256);
        let client_chain = client_chain(KeyType::EcdsaP256);
        let mut pair = make_pair(
            &pha_dtls_client(&server_chain, &client_chain),
            &pha_dtls_server(&server_chain, &client_chain),
            dtls::Versions::V1_2,
            dtls::Versions::V1_2And1_3,
        );
        let mut sim = Sim::perfect();
        pair.handshake(&mut sim).unwrap();
        assert_eq!(
            pair.server.protocol_version(),
            Some(ProtocolVersion::DTLSv1_2)
        );
        assert!(!pair.server.post_handshake_auth_offered());
        assert!(pair.server.request_client_auth().is_err());
        assert_eq!(pair.server.post_handshake_auth_status(), None);
        assert!(
            !pair
                .server
                .write_datagram(&mut Vec::new(), sim.now)
                .unwrap()
        );
        assert_eq!(pair.client.post_handshake_auth_responses(), 0);
        pair.exchange(&mut sim, "after the refused request");
    }

    /// A client limited to DTLS 1.2, whose configuration allows 0-RTT and
    /// whose store holds DTLS 1.3 tickets allowing it, offers no early
    /// data and leaves those tickets alone.
    #[test]
    fn a_dtls12_client_sends_no_early_data() {
        let (client, server) = early_configs();
        let server = Arc::new(server);
        obtain_tickets(
            &client,
            dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings())
                .unwrap(),
        );
        let mut conn = dtls::ClientConnection::new_with_versions(
            client.clone(),
            server_name(),
            dtls::Versions::V1_2,
        )
        .unwrap();
        let hello = client_datagrams(&mut conn, Duration::from_secs(1000));
        assert!(!hello.is_empty());
        assert_eq!(conn.max_early_data(), None);
        assert_eq!(conn.early_data_bytes_left(), 0);
        assert!(conn.send_early_data(b"early", &mut Vec::new()).is_err());

        let settings = skip_settings().with_versions(dtls::Versions::V1_2And1_3);
        let mut srv = EarlyServer::new(
            dtls::ServerConnection::new_with_settings(server.clone(), PEER, settings).unwrap(),
        );
        let mut sim = Sim::perfect();
        for datagram in hello {
            sim.to_server.send(datagram);
        }
        sim.run(&mut *conn, &mut srv, settled).unwrap();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
        assert_eq!(srv.conn.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
        assert!(!conn.is_early_data_accepted() && !srv.conn.is_early_data_accepted());
        assert!(!srv.conn.skipped_cookie_exchange());
        assert!(srv.early.is_empty());
        assert!(conn.send_early_data(b"late", &mut Vec::new()).is_err());

        // A DTLS 1.3 client of the same configuration still has a ticket
        // allowing 0-RTT.
        let (conn, _) = client_with_early_data(&client, &[]);
        assert!(conn.max_early_data().is_some());
    }
}
