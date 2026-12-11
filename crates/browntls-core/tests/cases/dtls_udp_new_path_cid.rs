// A `UdpServer` sends to a client's new path under a CID the client gave
// for it, not the one the old path saw (RFC 9147 §9, RFC 9853 §9).

#[test]
fn server_records_on_a_new_client_path_carry_a_spare_client_cid() {
    for selection in [dtls::rrc::Selection::Basic, dtls::rrc::Selection::Enhanced] {
        server_cid_on_new_path(selection);
    }
}

fn server_cid_on_new_path(selection: dtls::rrc::Selection) {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut server = UdpServer::new_with_settings(
        Arc::new(dtls_server_config(&chain)),
        loopback(),
        migration_settings(dtls::Versions::V1_3, 8),
    )
    .unwrap();
    server.set_path_selection(selection);
    server.set_read_timeout(Some(Duration::from_millis(100)));
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || {
        let stop = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(Instant::now() < stop, "the exchange did not finish");
            match server.next_event() {
                Ok(ServerEvent::Connected(_)) => {}
                Ok(ServerEvent::Received(peer, data)) => server.send_to(&data, peer).unwrap(),
                Ok(ServerEvent::Closed(_)) => return,
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {}
                other => panic!("{other:?}"),
            }
        }
    });
    let conn = dtls::ClientConnection::new_with_settings(
        Arc::new(client_config(&chain)),
        server_name(),
        migration_settings(dtls::Versions::V1_3, 8),
    )
    .unwrap();
    let start = Instant::now();
    let mut client = UdpClient::from_connection_with_clock(conn, client_socket(remote), start);
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.complete_handshake().unwrap();
    let first = client
        .connection()
        .local_connection_ids()
        .next()
        .unwrap()
        .to_vec();
    client
        .connection_mut()
        .issue_connection_ids(2, dtls::ConnectionIdUsage::Spare)
        .unwrap();
    // The echo comes after the server took the spares, whose ACK follows.
    client.send(b"spares").unwrap();
    let mut buf = [0; 64];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"spares");

    // Reads the datagrams on `socket` until one with a record of `kind`;
    // returns the CID it carries (right after the unified header's first
    // byte).
    let mut wire = [0; 65_535];
    let mut next = |client: &mut UdpClient, socket: &UdpSocket, rrc: bool| -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "nothing arrived");
            socket.set_read_timeout(Some(remaining)).unwrap();
            let len = socket.recv(&mut wire).unwrap();
            let cid = wire[1..9].to_vec();
            let received = client
                .connection_mut()
                .read_datagram(&mut wire[..len], start.elapsed())
                .unwrap();
            let found = if rrc {
                received
                    .authenticated_records()
                    .iter()
                    .any(|record| record.rrc_payload_range().is_some())
            } else {
                !received.app_data().is_empty()
            };
            if found {
                return cid;
            }
        }
    };

    let replacement = client_socket(remote);
    let mut candidate = Vec::new();
    client
        .connection_mut()
        .send(b"from the new path", &mut candidate)
        .unwrap();
    replacement.send(&candidate).unwrap();
    let probe = match selection {
        dtls::rrc::Selection::Basic => next(&mut client, &replacement, true),
        // The old path's probe, under the old path's ID; the new path's
        // probe comes once that one goes unanswered.
        dtls::rrc::Selection::Enhanced => {
            let socket = client.socket().try_clone().unwrap();
            assert_eq!(next(&mut client, &socket, true), first);
            next(&mut client, &replacement, true)
        }
    };
    assert_ne!(probe, first, "{selection:?}");
    assert!(
        client
            .connection()
            .local_connection_ids()
            .any(|id| id == probe)
    );

    drop(client.replace_socket(replacement).unwrap());
    // The server answers once it adopted the new path; it drops what
    // comes from there before.
    client.set_read_timeout(Some(Duration::from_millis(250)));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(Instant::now() < deadline, "the new path was not adopted");
        client.send(b"after").unwrap();
        match client.recv(&mut buf) {
            Ok(len) => {
                assert_eq!(&buf[..len], b"after");
                break;
            }
            Err(err) => {
                assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err:?}")
            }
        }
    }
    let socket = client.socket().try_clone().unwrap();
    let mut data = Vec::new();
    client
        .connection_mut()
        .send(b"on the new path", &mut data)
        .unwrap();
    socket.send(&data).unwrap();
    assert_eq!(next(&mut client, &socket, false), probe, "{selection:?}");
    client.close().unwrap();
    serving.join().unwrap();
}
