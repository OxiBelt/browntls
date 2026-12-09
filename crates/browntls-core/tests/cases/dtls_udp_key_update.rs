// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider) after `cases/dtls_udp.rs`,
// whose helpers they use.
//
// KeyUpdates (RFC 9147 §8) that the blocking `dtls::UdpServer` and
// `dtls::UdpClient` send at once through `refresh_traffic_keys`, seen by a
// low-level peer as the epoch of the application data that follows: 3
// before, 4 once the update is acknowledged.

/// What a low-level peer read from one datagram: each piece of
/// application data with the epoch of its record.
fn data_with_epochs(datagram: &[u8], received: &dtls::Received) -> Vec<(Vec<u8>, u64)> {
    received
        .app_data()
        .iter()
        .map(|data| {
            let record = received
                .authenticated_records()
                .iter()
                .find(|record| record.range().contains(&data.start))
                .expect("the record of the data");
            (datagram[data.clone()].to_vec(), record.epoch())
        })
        .collect()
}

/// Sends what a low-level connection has queued from `socket`; returns the
/// number of datagrams.
fn flush_low_level<D: browntls_core::SideData>(
    conn: &mut dtls::ConnectionCommon<D>,
    socket: &UdpSocket,
) -> usize {
    let mut out = Vec::new();
    let mut sent = 0;
    while conn.write_datagram(&mut out, Duration::ZERO).unwrap() {
        socket.send(&out).unwrap();
        out.clear();
        sent += 1;
    }
    sent
}

/// Reads one datagram from `socket` into a low-level connection, sends
/// what that queued (handshake flights, ACKs, KeyUpdate answers) and
/// returns its application data with epochs, and whether it sent anything.
fn read_low_level<D: browntls_core::SideData>(
    conn: &mut dtls::ConnectionCommon<D>,
    socket: &UdpSocket,
) -> (Vec<(Vec<u8>, u64)>, bool) {
    let mut buf = vec![0; 65535];
    let len = socket.recv(&mut buf).unwrap();
    let received = conn.read_datagram(&mut buf[..len], Duration::ZERO).unwrap();
    let data = data_with_epochs(&buf[..len], &received);
    let answered = flush_low_level(conn, socket) > 0;
    (data, answered)
}

/// Reads datagrams into a low-level connection past its handshake, with
/// no NewSessionTicket to acknowledge, until one makes it answer: only a
/// KeyUpdate does that (with its ACK and the update it asks for). No
/// application data may come first.
fn await_key_update<D: browntls_core::SideData>(
    conn: &mut dtls::ConnectionCommon<D>,
    socket: &UdpSocket,
) {
    loop {
        let (data, answered) = read_low_level(conn, socket);
        assert!(data.is_empty(), "application data before the KeyUpdate");
        if answered {
            return;
        }
    }
}

#[test]
fn a_blocking_server_sends_a_key_update_at_once() {
    let chain = server_chain(KeyType::EcdsaP256);
    // No tickets: after the handshake, only the KeyUpdate makes the client
    // answer.
    let mut config = dtls_server_config(&chain);
    config.send_tls13_tickets = 0;
    let mut server = UdpServer::new(Arc::new(config), loopback()).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    let addr = server.socket().local_addr().unwrap();
    // An address no client uses: the socket stays bound until the test
    // ends, so the client's socket cannot be given its port.
    let unknown_socket = loopback();
    let unknown = unknown_socket.local_addr().unwrap();
    let task = thread::spawn(move || {
        let ServerEvent::Connected(peer) = server.next_event().unwrap() else {
            panic!("expected a handshake");
        };
        let err = server.refresh_traffic_keys(unknown).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
        server.refresh_traffic_keys(peer).unwrap();
        // Echo until the client closes; the events retransmit the
        // KeyUpdate until it is acknowledged.
        loop {
            match server.next_event().unwrap() {
                ServerEvent::Received(from, data) => {
                    assert_eq!(from, peer);
                    server.send_to(&data, peer).unwrap();
                }
                ServerEvent::Closed(from) => return assert_eq!(from, peer),
                other => panic!("unexpected {other:?}"),
            }
        }
    });

    let socket = client_socket(addr);
    socket
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut client =
        dtls::ClientConnection::new(Arc::new(client_config(&chain)), server_name()).unwrap();
    flush_low_level(&mut *client, &socket);
    while client.is_handshaking() {
        read_low_level(&mut *client, &socket);
    }
    // The KeyUpdate arrives with no send of the client's: it left at once.
    // The client's ACK precedes its data, so the echo has the new keys.
    await_key_update(&mut *client, &socket);
    let mut out = Vec::new();
    client.send(b"after the update", &mut out).unwrap();
    socket.send(&out).unwrap();
    let echo = loop {
        if let Some(echo) = read_low_level(&mut *client, &socket).0.pop() {
            break echo;
        }
    };
    assert_eq!(echo, (b"after the update".to_vec(), 4));
    client.send_close_notify();
    flush_low_level(&mut *client, &socket);
    task.join().unwrap();
}

#[test]
fn a_blocking_client_sends_a_key_update_at_once() {
    let chain = server_chain(KeyType::EcdsaP256);
    let server_socket = loopback();
    server_socket
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let addr = server_socket.local_addr().unwrap();
    let client_socket = client_socket(addr);
    server_socket
        .connect(client_socket.local_addr().unwrap())
        .unwrap();
    let config = Arc::new(client_config(&chain));
    let (updated, wait_for_update) = mpsc::channel();
    let task = thread::spawn(move || {
        let mut client = UdpClient::connect(config, server_name(), client_socket).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20)));
        // Completes the handshake, then sends the KeyUpdate; the server
        // must get it before the client calls anything else.
        client.refresh_traffic_keys().unwrap();
        wait_for_update
            .recv_timeout(Duration::from_secs(20))
            .expect("the KeyUpdate reached the server");
        let mut buf = [0; 64];
        for message in [&b"one"[..], b"two", b"three"] {
            client.send(message).unwrap();
            // The server's ACK arrives with the echo.
            let len = client.recv(&mut buf).unwrap();
            assert_eq!(&buf[..len], message);
        }
        client.close().unwrap();
        let err = client.refresh_traffic_keys().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    });

    let mut server = dtls::ServerConnection::new_without_cookie_exchange(
        Arc::new(dtls_server_config(&chain)),
        b"client",
    )
    .unwrap();
    let mut epochs = Vec::new();
    // Whether a datagram after the handshake made the server answer (its
    // ACK and own KeyUpdate) before any application data came.
    let mut answered_first = false;
    while !server.peer_has_closed() {
        let handshaken = !server.is_handshaking();
        let (data, answered) = read_low_level(&mut *server, &server_socket);
        if handshaken && answered && epochs.is_empty() && data.is_empty() && !answered_first {
            answered_first = true;
            updated.send(()).unwrap();
        }
        for (data, epoch) in data {
            let mut out = Vec::new();
            server.send(&data, &mut out).unwrap();
            server_socket.send(&out).unwrap();
            epochs.push((data, epoch));
        }
    }
    task.join().unwrap();
    assert!(answered_first);
    // "one" may leave before the client read the server's ACK; the echo
    // brings it, so the later requests have the new keys.
    let messages: Vec<_> = epochs.iter().map(|(data, _)| data.as_slice()).collect();
    assert_eq!(messages, [&b"one"[..], b"two", b"three"]);
    assert!(matches!(epochs[0].1, 3 | 4), "{epochs:?}");
    assert_eq!((epochs[1].1, epochs[2].1), (4, 4), "{epochs:?}");
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_has_no_key_update() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut server = UdpServer::new_with_versions(
        Arc::new(dtls_server_config(&chain)),
        loopback(),
        dtls::Versions::V1_2,
    )
    .unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let ServerEvent::Connected(peer) = server.next_event().unwrap() else {
            panic!("expected a handshake");
        };
        let err = server.refresh_traffic_keys(peer).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        let ServerEvent::Received(_, data) = server.next_event().unwrap() else {
            panic!("expected data");
        };
        server.send_to(&data, peer).unwrap();
    });

    let config = Arc::new(client_config(&chain));
    let mut client = UdpClient::connect_with_versions(
        config,
        server_name(),
        client_socket(addr),
        dtls::Versions::V1_2,
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20)));
    let err = client.refresh_traffic_keys().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(
        client.connection().protocol_version(),
        Some(ProtocolVersion::DTLSv1_2)
    );
    // The refusals leave both sides working.
    client.send(b"still here").unwrap();
    let mut buf = [0; 64];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"still here");
    task.join().unwrap();
}
