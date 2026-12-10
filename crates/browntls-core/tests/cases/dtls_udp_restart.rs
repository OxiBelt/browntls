// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider), after `cases/dtls_udp.rs`,
// whose helpers they use.
//
// A client restarted on the address of a connected client (RFC 9147 §5.11,
// RFC 6347 §4.2.8), spare connection IDs used when the client replaces its
// socket (RFC 9147 §9), and `path_drop` on the replaced socket (RFC 9853
// §5.2), through the blocking `dtls::UdpServer` and `dtls::UdpClient`.

/// Echoes datagrams and logs the events until a client closes; returns
/// them and the handshakes then under way.
fn echo_restarts(mut server: UdpServer) -> (Vec<String>, usize) {
    let mut log = Vec::new();
    let mut connected = None;
    loop {
        match server.next_event().unwrap() {
            ServerEvent::Connected(peer) => {
                assert!(connected.is_none_or(|addr| addr == peer));
                connected = Some(peer);
                assert!(server.connection(peer).is_some());
                log.push("connected".to_string());
            }
            ServerEvent::Received(peer, data) => {
                server.send_to(&data, peer).unwrap();
                log.push(String::from_utf8(data).unwrap());
            }
            ServerEvent::Failed(peer, err) => {
                assert_eq!(Some(peer), connected);
                assert!(err.to_string().contains("replaced"), "{err}");
                log.push("replaced".to_string());
            }
            ServerEvent::Closed(_) => {
                log.push("closed".to_string());
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(server.peers().count(), 0);
    (log, server.handshakes())
}

fn restart_on_the_same_address(settings: dtls::Settings) {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut server = UdpServer::new_with_settings(
        Arc::new(dtls_server_config(&chain)),
        loopback(),
        settings.clone(),
    )
    .unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || echo_restarts(server));
    let config = Arc::new(client_config(&chain));
    let socket = client_socket(remote);
    let address = socket.local_addr().unwrap();
    let mut first =
        UdpClient::connect_with_settings(config.clone(), server_name(), socket, settings.clone())
            .unwrap();
    first.set_read_timeout(Some(Duration::from_secs(10)));
    first.send(b"first").unwrap();
    let mut buf = [0; 16];
    let len = first.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"first");
    // The client restarts on the same address and port, without closing.
    drop(first);
    let socket = UdpSocket::bind(address).unwrap();
    socket.connect(remote).unwrap();
    let conn = dtls::ClientConnection::new_with_settings(config, server_name(), settings).unwrap();
    let mut second = UdpClient::from_connection(conn, socket);
    second.set_read_timeout(Some(Duration::from_secs(10)));
    second.complete_handshake().unwrap();
    second.send(b"second").unwrap();
    let len = second.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"second");
    second.close().unwrap();
    let (log, handshakes) = serving.join().unwrap();
    assert_eq!(
        log,
        [
            "connected",
            "first",
            "replaced",
            "connected",
            "second",
            "closed"
        ]
    );
    assert_eq!(handshakes, 0);
}

#[test]
fn a_client_restarted_on_its_address_replaces_its_association() {
    restart_on_the_same_address(dtls::Settings::default());
    // The new handshake's CIDs are not in the server's lookup yet.
    restart_on_the_same_address(migration_settings(dtls::Versions::V1_3, 8));
}

#[cfg(feature = "tls12")]
#[test]
fn a_dtls12_client_restarted_on_its_address_replaces_its_association() {
    restart_on_the_same_address(dtls::Settings::default().with_versions(dtls::Versions::V1_2));
    restart_on_the_same_address(migration_settings(dtls::Versions::V1_2, 8));
}

/// Someone who sends and receives at `socket`'s address starts a handshake
/// there, up to the server's ServerHello. The first ClientHello gets a
/// cookie and keeps nothing; the second starts a handshake beside the
/// association.
fn intrude(config: Arc<ClientConfig>, socket: &UdpSocket) {
    let start = Instant::now();
    let mut intruder = dtls::ClientConnection::new(config, server_name()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0; 65_535];
    let mut out = Vec::new();
    let mut flush = |intruder: &mut dtls::ClientConnection| {
        while intruder.write_datagram(&mut out, start.elapsed()).unwrap() {
            socket.send(&out).unwrap();
            out.clear();
        }
    };
    // The next unprotected handshake message for the client's address,
    // skipping what the association sends.
    let answer = |buf: &mut [u8]| loop {
        let len = socket.recv(buf).unwrap();
        if buf[0] == 22 && len > 13 {
            return (len, buf[13]);
        }
    };
    flush(&mut intruder);
    let (len, typ) = answer(&mut buf);
    assert_eq!(typ, 2, "a HelloRetryRequest");
    intruder
        .read_datagram(&mut buf[..len], start.elapsed())
        .unwrap();
    flush(&mut intruder);
    let (_, typ) = answer(&mut buf);
    assert_eq!(typ, 2, "the ServerHello of a new handshake");
    // The rest of that flight is not for whoever reads here next.
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    while socket.recv(&mut buf).is_ok() {}
}

/// A client connected to `remote`, having echoed "before".
fn connected_client(config: &Arc<ClientConfig>, remote: SocketAddr) -> UdpClient {
    let mut client =
        UdpClient::connect(config.clone(), server_name(), client_socket(remote)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.send(b"before").unwrap();
    let mut buf = [0; 16];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"before");
    client
}

#[test]
fn a_new_handshake_from_a_connected_address_leaves_the_association_working() {
    let chain = server_chain(KeyType::EcdsaP256);
    let server = server(&chain);
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || echo_restarts(server));
    let config = Arc::new(client_config(&chain));
    let mut client = connected_client(&config, remote);
    intrude(config, &client.socket().try_clone().unwrap());

    // The association still works, while that handshake is under way.
    client.send(b"during").unwrap();
    let mut buf = [0; 16];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"during");
    client.close().unwrap();
    let (log, handshakes) = serving.join().unwrap();
    assert_eq!(log, ["connected", "before", "during", "closed"]);
    // The new handshake outlives the association, as an ordinary one.
    assert_eq!(handshakes, 1);
}

#[test]
fn a_pending_restart_does_not_lock_out_another_one() {
    let chain = server_chain(KeyType::EcdsaP256);
    let server = server(&chain);
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || echo_restarts(server));
    let config = Arc::new(client_config(&chain));
    let client = connected_client(&config, remote);
    // A handshake from the client's address is under way, and stays
    // unfinished: it holds the association's one place for a restart.
    intrude(config.clone(), &client.socket().try_clone().unwrap());

    // The client restarts there all the same: its ClientHello, with
    // another random, gets a cookie, and once the cookie comes back its
    // handshake takes that place.
    let (_, socket) = client.into_parts();
    let conn = dtls::ClientConnection::new(config, server_name()).unwrap();
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.complete_handshake().unwrap();
    client.send(b"second").unwrap();
    let mut buf = [0; 16];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"second");
    client.close().unwrap();
    let (log, handshakes) = serving.join().unwrap();
    assert_eq!(
        log,
        [
            "connected",
            "before",
            "replaced",
            "connected",
            "second",
            "closed"
        ]
    );
    // Nothing of the abandoned handshake is left.
    assert_eq!(handshakes, 0);
}

#[test]
fn a_forged_plaintext_alert_does_not_end_a_restart() {
    let chain = server_chain(KeyType::EcdsaP256);
    let server = server(&chain);
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || echo_restarts(server));
    let config = Arc::new(client_config(&chain));
    let (_, socket) = connected_client(&config, remote).into_parts();
    // The client restarts on its socket; it is driven by hand up to its
    // second ClientHello, after which an off-path attacker, who knows
    // the address, forges an unprotected fatal alert from it.
    let start = Instant::now();
    let mut conn = dtls::ClientConnection::new(config, server_name()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0; 65_535];
    let mut out = Vec::new();
    let mut flush = |conn: &mut dtls::ClientConnection| {
        while conn.write_datagram(&mut out, start.elapsed()).unwrap() {
            socket.send(&out).unwrap();
            out.clear();
        }
    };
    flush(&mut conn);
    let len = loop {
        let len = socket.recv(&mut buf).unwrap();
        if buf[0] == 22 && len > 13 && buf[13] == 2 {
            break len;
        }
    };
    conn.read_datagram(&mut buf[..len], start.elapsed())
        .unwrap();
    flush(&mut conn);
    // handshake_failure, at epoch 0.
    let alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40];
    socket.send(&alert).unwrap();

    // The restarted handshake carries on, and replaces the association.
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.complete_handshake().unwrap();
    client.send(b"second").unwrap();
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"second");
    client.close().unwrap();
    let (log, handshakes) = serving.join().unwrap();
    assert_eq!(
        log,
        [
            "connected",
            "before",
            "replaced",
            "connected",
            "second",
            "closed"
        ]
    );
    assert_eq!(handshakes, 0);
}

#[test]
fn socket_replacement_uses_a_spare_cid_and_drops_the_old_path() {
    let chain = server_chain(KeyType::EcdsaP256);
    let settings = migration_settings(dtls::Versions::V1_3, 8);
    let mut server = UdpServer::new_with_settings(
        Arc::new(dtls_server_config(&chain)),
        loopback(),
        settings.clone(),
    )
    .unwrap();
    server.set_path_selection(dtls::rrc::Selection::Enhanced);
    server.set_read_timeout(Some(Duration::from_millis(50)));
    let remote = server.socket().local_addr().unwrap();
    let socket = client_socket(remote);
    let admitted = socket.local_addr().unwrap();
    let replacement = client_socket(remote);
    let migrated = replacement.local_addr().unwrap();
    let serving = thread::spawn(move || {
        let stop = Instant::now() + Duration::from_secs(20);
        let mut announced = false;
        let mut log = Vec::new();
        loop {
            assert!(Instant::now() < stop, "migration did not finish");
            match server.next_event() {
                Ok(ServerEvent::Connected(peer)) => {
                    let conn = server.connection_mut(peer).unwrap();
                    assert_eq!(
                        conn.issue_connection_ids(2, dtls::ConnectionIdUsage::Spare)
                            .unwrap(),
                        2
                    );
                }
                Ok(ServerEvent::Received(peer, data)) => {
                    server.send_to(&data, peer).unwrap();
                    log.push(String::from_utf8(data).unwrap());
                }
                Ok(ServerEvent::Closed(peer)) => {
                    assert_eq!(peer, admitted);
                    return log;
                }
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {}
                other => panic!("{other:?}"),
            }
            if !announced && server.peer_addr(admitted) == Some(migrated) {
                server.send_to(b"validated", admitted).unwrap();
                announced = true;
            }
        }
    });
    let mut client = UdpClient::connect_with_settings(
        Arc::new(client_config(&chain)),
        server_name(),
        socket,
        settings,
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.send(b"ids").unwrap();
    let mut buf = [0; 32];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"ids");
    assert_eq!(client.connection().spare_outbound_connection_ids(), 2);
    let used = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();

    drop(client.replace_socket(replacement).unwrap());
    // The next spare, in order (RFC 9147 §9).
    let fresh = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();
    assert_ne!(fresh, used);
    assert_eq!(client.connection().spare_outbound_connection_ids(), 1);
    // The server probes the old path first. The client answers there with
    // path_drop, and the server probes the new path at once rather than
    // after its one-second old-path stage.
    let moved = Instant::now();
    client.send(b"moved").unwrap();
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"validated");
    assert!(
        moved.elapsed() < Duration::from_millis(900),
        "{:?}",
        moved.elapsed()
    );
    client.send(b"after").unwrap();
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"after");
    client.close().unwrap();
    assert_eq!(serving.join().unwrap(), ["ids", "after"]);
}

#[test]
fn connection_ids_requested_by_the_client_rotate_through_the_server() {
    let chain = server_chain(KeyType::EcdsaP256);
    let settings = migration_settings(dtls::Versions::V1_3, 8);
    let mut server = UdpServer::new_with_settings(
        Arc::new(dtls_server_config(&chain)),
        loopback(),
        settings.clone(),
    )
    .unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || echo_restarts(server));
    let mut client = UdpClient::connect_with_settings(
        Arc::new(client_config(&chain)),
        server_name(),
        client_socket(remote),
        settings,
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10)));
    let first = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();
    // RequestConnectionId (RFC 9147 §9) leaves with the next datagram; the
    // server answers with NewConnectionId beside its echo.
    client.connection_mut().request_connection_ids(2).unwrap();
    let mut buf = [0; 32];
    for round in 0..10 {
        client.send(b"ask").unwrap();
        let len = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"ask");
        if client.connection().spare_outbound_connection_ids() == 2 {
            break;
        }
        assert!(round < 9, "no spare CIDs arrived");
    }
    assert!(
        client
            .connection_mut()
            .rotate_outbound_connection_id()
            .unwrap()
    );
    let rotated = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();
    assert_ne!(rotated, first);
    // The server's demux knows the ID it issued.
    client.send(b"rotated").unwrap();
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"rotated");
    client.close().unwrap();
    let (log, handshakes) = serving.join().unwrap();
    assert_eq!(log.first().map(String::as_str), Some("connected"));
    assert_eq!(log.last().map(String::as_str), Some("closed"));
    assert!(log.contains(&"rotated".to_string()));
    assert_eq!(handshakes, 0);
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_session_ids_and_tickets_resume_over_the_udp_adapters() {
    use browntls_core::HandshakeKind;
    for tickets in [false, true] {
        let chain = server_chain(KeyType::EcdsaP256);
        let mut config = dtls_server_config(&chain);
        config.enable_dtls12_resumption().unwrap();
        if tickets {
            config.dtls12_ticketer = prov::Ticketer::new().unwrap();
            config.session_storage = Arc::new(browntls_core::server::NoServerSessionStorage {});
        }
        let mut server =
            UdpServer::new_with_versions(Arc::new(config), loopback(), dtls::Versions::V1_2)
                .unwrap();
        server.set_read_timeout(Some(Duration::from_secs(20)));
        let remote = server.socket().local_addr().unwrap();
        let serving = thread::spawn(move || {
            let (mut kinds, mut closed) = (Vec::new(), 0);
            while closed < 2 {
                match server.next_event().unwrap() {
                    ServerEvent::Connected(peer) => {
                        let conn = server.connection(peer).unwrap();
                        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
                        kinds.push(conn.handshake_kind().unwrap());
                    }
                    ServerEvent::Received(peer, data) => server.send_to(&data, peer).unwrap(),
                    ServerEvent::Closed(_) => closed += 1,
                    other => panic!("{other:?}"),
                }
            }
            kinds
        });
        let config = Arc::new(client_config(&chain));
        // A resuming client sends the last flight (CCS and Finished), which
        // goes out whole: the handshake returns at once rather than waiting
        // for the retransmission timer, made long here so that waiting for
        // it would show.
        let settings = dtls::Settings::default()
            .with_versions(dtls::Versions::V1_2)
            .with_initial_retransmission_timeout(Duration::from_secs(30))
            .unwrap();
        for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let started = Instant::now();
            let mut client = UdpClient::connect_with_settings(
                config.clone(),
                server_name(),
                client_socket(remote),
                settings.clone(),
            )
            .unwrap();
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "{expected:?} handshake took {:?}",
                started.elapsed()
            );
            client.set_read_timeout(Some(Duration::from_secs(10)));
            assert_eq!(client.connection().handshake_kind(), Some(expected));
            client.send(b"resumed").unwrap();
            let mut buf = [0; 16];
            let len = client.recv(&mut buf).unwrap();
            assert_eq!(&buf[..len], b"resumed");
            client.close().unwrap();
        }
        assert_eq!(
            serving.join().unwrap(),
            [HandshakeKind::Full, HandshakeKind::Resumed],
            "tickets: {tickets}"
        );
    }
}
