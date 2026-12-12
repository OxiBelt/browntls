// Cases for the native provider, included by `tests/dtls_udp_native.rs`
// after `cases/dtls_udp_ech_split.rs`, whose helpers they use.
//
// A client of an ECH split forward that moves to another address (RFC
// 9853) under a spare connection ID of the back-end server keeps its
// forward: the client-facing server finds it by the route of that ID
// (`ConnectionIdRoutingKey`), and the back-end server validates the new
// path itself through the forward's new socket.

use dtls::ConnectionIdRoutingKey;

/// The client-facing server, routing the hidden name through `relay` and
/// forwards by connection ID under `keys`.
fn routed_front(
    setup: &EchSetup,
    relay: &SplitRelay,
    keys: &[&ConnectionIdRoutingKey],
    limits: SplitLimits,
) -> UdpServer {
    let mut front = setup.server();
    let address = relay.address;
    let tunnel = relay.tunnel.clone();
    let route = move |name: Option<&str>| {
        (name == Some(ECH_INNER)).then(|| BackendRoute::new(address, tunnel.clone()))
    };
    let acceptor = keys.iter().fold(
        DtlsClientFacingAcceptor::new(setup.keys.clone()),
        |acceptor, key| acceptor.with_connection_id_routing((*key).clone()),
    );
    front.set_ech_split(acceptor, Box::new(route)).unwrap();
    front.set_split_limits(limits).unwrap();
    front
}

fn routing_key() -> ConnectionIdRoutingKey {
    ConnectionIdRoutingKey::new(&[0x5a; 32], &provider()).unwrap()
}

#[test]
fn routing_needs_ids_of_the_routed_length() {
    let chain = server_chain(KeyType::EcdsaP256);
    let key = routing_key();
    for settings in [
        dtls::Settings::default(),
        dtls::Settings::default()
            .with_connection_ids(dtls::ConnectionIdPolicy::new(8, true).unwrap()),
    ] {
        let err = dtls::ServerConnection::new_with_settings(
            Arc::new(dtls_server_config(&chain)),
            &[1, 2, 3, 4],
            settings.with_connection_id_routing(key.clone()),
        )
        .unwrap_err();
        assert!(matches!(err, Error::General(_)), "{err:?}");
    }
    assert!(ConnectionIdRoutingKey::new(&[1; 15], &provider()).is_err());
}

#[test]
fn routing_key_ids_are_checked_and_carried() {
    let key = routing_key();
    assert_eq!(key.key_id(), 0);
    assert!(routing_key().with_key_id(8).is_err());
    let rotated = routing_key().with_key_id(7).unwrap();
    assert_eq!(rotated.key_id(), 7);
    assert_eq!(
        format!("{rotated:?}"),
        "ConnectionIdRoutingKey { key_id: 7, .. }"
    );
    let acceptor = DtlsClientFacingAcceptor::new(EchSetup::new(62).keys.clone())
        .with_connection_id_routing(rotated)
        .with_connection_id_routing(key.clone())
        .with_connection_id_routing(key);
    assert_eq!(
        acceptor.connection_id_routing_key_ids().collect::<Vec<_>>(),
        [0, 7]
    );
    let acceptor = acceptor
        .without_connection_id_routing(7)
        .without_connection_id_routing(9);
    assert_eq!(
        acceptor.connection_id_routing_key_ids().collect::<Vec<_>>(),
        [0]
    );
}

#[test]
fn routing_key_changes_need_routed_ids() {
    let setup = EchSetup::new(61);
    let mut server = setup.server();
    let err = server.set_connection_id_routing(routing_key()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

/// When the back-end server changes routing keys, if at all.
#[derive(Clone, Copy, PartialEq)]
enum KeyChange {
    None,
    /// Before the client connects: its IDs carry the new key's ID.
    BeforeConnecting,
    /// Once the client is connected: its IDs keep the old key's ID.
    WhileConnected,
}

#[test]
fn ech_split_forward_follows_a_client_to_a_new_address() {
    follow_a_client_to_a_new_address(63, KeyChange::None);
}

/// The back-end server changed keys while serving: the client-facing
/// server holding both follows a client whose IDs carry the new key's ID.
#[test]
fn ech_split_forward_follows_a_client_after_a_key_change() {
    follow_a_client_to_a_new_address(70, KeyChange::BeforeConnecting);
}

/// The back-end server changed keys after the client connected: the
/// connection keeps issuing under the old key, and the client still moves.
#[test]
fn ech_split_forward_follows_a_client_across_a_key_change() {
    follow_a_client_to_a_new_address(72, KeyChange::WhileConnected);
}

fn follow_a_client_to_a_new_address(seed: u8, change: KeyChange) {
    let setup = EchSetup::new(seed);
    let old = routing_key();
    let new = ConnectionIdRoutingKey::new(&[0xa5; 32], &provider())
        .unwrap()
        .with_key_id(3)
        .unwrap();
    let backend_settings = dtls::Settings::default()
        .with_return_routability_checks(
            dtls::ConnectionIdPolicy::new(ConnectionIdRoutingKey::CID_LEN, true).unwrap(),
        )
        .with_connection_id_routing(old.clone());
    let mut backend = split_backend_with(&setup, backend_settings);
    let backend_addr = backend.socket().local_addr().unwrap();
    let relay = SplitRelay::new(backend_addr);
    let limits = SplitLimits {
        idle_timeout: Duration::from_secs(2),
        ..SplitLimits::default()
    };
    let (key, mut front) = match change {
        KeyChange::BeforeConnecting => {
            backend.set_connection_id_routing(new.clone()).unwrap();
            let front = routed_front(&setup, &relay, &[&old, &new], limits);
            assert_eq!(old.route_of(&[0x60; 16]), None);
            (new.clone(), front)
        }
        KeyChange::WhileConnected => (
            old.clone(),
            routed_front(&setup, &relay, &[&old, &new], limits),
        ),
        KeyChange::None => (old.clone(), routed_front(&setup, &relay, &[&old], limits)),
    };
    let front_addr = front.socket().local_addr().unwrap();

    let back = thread::spawn(move || {
        let ServerEvent::Connected(peer) = backend.next_event().unwrap() else {
            panic!("expected a handshake");
        };
        if change == KeyChange::WhileConnected {
            backend.set_connection_id_routing(new).unwrap();
        }
        let first = backend.peer_addr(peer).unwrap();
        let conn = backend.connection(peer).unwrap();
        assert_eq!(conn.ech_status(), EchStatus::Accepted);
        assert!(conn.return_routability_checks_negotiated());
        // Every ID the back-end server issues names one route.
        let ids: Vec<Vec<u8>> = conn.local_connection_ids().map(<[u8]>::to_vec).collect();
        let route = key.route_of(&ids[0]).unwrap();
        assert!(ids.iter().all(|id| id[0] >> 5 == key.key_id()));
        let mut seen = Vec::new();
        loop {
            match backend.next_event().unwrap() {
                ServerEvent::Received(addr, data) => {
                    assert_eq!(addr, peer);
                    backend.send_to(&data, peer).unwrap();
                    seen.push((data, backend.peer_addr(peer).unwrap()));
                }
                ServerEvent::Closed(addr) => {
                    assert_eq!(addr, peer);
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
            let conn = backend.connection(peer).unwrap();
            for id in conn.local_connection_ids() {
                assert_eq!(key.route_of(id), Some(route));
            }
        }
        (first, seen, backend)
    });
    let serving = thread::spawn(move || {
        let start = Instant::now();
        let mut events = Vec::new();
        while start.elapsed() < Duration::from_secs(25) {
            let Some(event) = split_event(&mut front, Duration::from_millis(200)) else {
                continue;
            };
            let end = matches!(event, ServerEvent::ForwardEnded(..));
            events.push(event);
            if end {
                break;
            }
        }
        events
    });

    let socket = client_socket(front_addr);
    let client_addr = socket.local_addr().unwrap();
    let settings = dtls::Settings::default()
        .with_return_routability_checks(dtls::ConnectionIdPolicy::new(8, true).unwrap());
    let mut client = UdpClient::connect_with_settings(
        setup.enabled(&setup.keys),
        ServerName::try_from(ECH_INNER).unwrap(),
        socket,
        settings,
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10)));
    assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
    // Spare IDs of the back-end server, for the new path, and of the
    // client, for the back-end server's records there.
    client.connection_mut().request_connection_ids(2).unwrap();
    client
        .connection_mut()
        .issue_connection_ids(2, dtls::ConnectionIdUsage::Spare)
        .unwrap();
    let mut buf = [0; 64];
    client.send(b"before").unwrap();
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"before");
    let deadline = Instant::now() + Duration::from_secs(10);
    while client.connection().spare_outbound_connection_ids() == 0 {
        assert!(Instant::now() < deadline, "no spare IDs came");
        client.send(b"before").unwrap();
        let len = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"before");
    }
    let old_id = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();

    let replacement = client_socket(front_addr);
    let moved = replacement.local_addr().unwrap();
    drop(client.replace_socket(replacement).unwrap());
    // A spare ID the client-facing server never saw.
    let new_id = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();
    assert_ne!(new_id, old_id);
    client.set_read_timeout(Some(Duration::from_millis(250)));
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(Instant::now() < deadline, "the new path did not work");
        client.send(b"after").unwrap();
        match client.recv(&mut buf) {
            Ok(len) if &buf[..len] == b"after" => break,
            Ok(len) => assert_eq!(&buf[..len], b"before"),
            Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::TimedOut),
        }
    }
    assert_ne!(moved, client_addr);
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.close().unwrap();

    // The back-end server moved to the forward's new socket: its own
    // return routability check validated the new path.
    let (first, seen, backend) = back.join().unwrap();
    let (data, last) = seen.last().unwrap();
    assert_eq!(&data[..], b"after");
    assert_ne!(*last, first);
    assert_ne!(*last, moved);
    assert!(backend.peers().count() == 0);
    let events = serving.join().unwrap();
    // One forward, under the client's first address, from start to end.
    assert!(
        events.iter().all(|event| match event {
            ServerEvent::Forwarded(peer, _)
            | ServerEvent::ForwardValidated(peer)
            | ServerEvent::ForwardEnded(peer, _) => *peer == client_addr,
            _ => false,
        }),
        "{events:?}"
    );
    assert!(matches!(events.first(), Some(ServerEvent::Forwarded(..))));
    assert!(matches!(events.last(), Some(ServerEvent::ForwardEnded(..))));
}

/// A datagram from `from` that names `id` in a unified header, with a
/// record that no one can authenticate: what anyone who saw the ID can
/// send.
fn forged_with_id(from: &UdpSocket, id: &[u8]) {
    let mut datagram = vec![0x3c];
    datagram.extend_from_slice(id);
    datagram.extend_from_slice(&[0, 7, 0, 24]);
    datagram.extend_from_slice(&[0xa5; 24]);
    from.send(&datagram).unwrap();
}

#[test]
fn ech_split_copied_connection_ids_move_nothing_and_hold_no_address() {
    let setup = EchSetup::new(64);
    let key = routing_key();
    let backend_settings = dtls::Settings::default()
        .with_return_routability_checks(
            dtls::ConnectionIdPolicy::new(ConnectionIdRoutingKey::CID_LEN, true).unwrap(),
        )
        .with_connection_id_routing(key.clone());
    let mut backend = split_backend_with(&setup, backend_settings);
    let backend_addr = backend.socket().local_addr().unwrap();
    let relay = SplitRelay::new(backend_addr);
    let stable_limits = SplitLimits {
        idle_timeout: Duration::from_secs(3),
        // Copies come back to back: no per-forward interval in between.
        path_interval: Duration::ZERO,
        ..SplitLimits::default()
    };
    let copied_path_limits = SplitLimits {
        unvalidated_timeout: Duration::from_millis(500),
        ..stable_limits
    };
    let mut front = routed_front(&setup, &relay, &[&key], stable_limits);
    let front_addr = front.socket().local_addr().unwrap();
    let (limits_tx, limits_rx) = mpsc::channel();
    let (limits_applied_tx, limits_applied_rx) = mpsc::channel();

    // The back-end server echoes, and its first client never moves.
    let back = thread::spawn(move || {
        let mut firsts = std::collections::HashMap::new();
        let mut closed = 0;
        let start = Instant::now();
        while closed < 2 && start.elapsed() < Duration::from_secs(25) {
            backend.set_read_timeout(Some(Duration::from_millis(200)));
            let event = match backend.next_event() {
                Ok(event) => event,
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => continue,
                Err(err) => panic!("{err}"),
            };
            match event {
                ServerEvent::Connected(peer) => {
                    firsts.insert(peer, backend.peer_addr(peer).unwrap());
                }
                ServerEvent::Received(peer, data) => {
                    assert_eq!(backend.peer_addr(peer), Some(firsts[&peer]));
                    backend.send_to(&data, peer).unwrap();
                }
                ServerEvent::Closed(_) => closed += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(closed, 2);
    });
    let serving = thread::spawn(move || {
        let start = Instant::now();
        let mut events = Vec::new();
        let mut ended = 0;
        while ended < 2 && start.elapsed() < Duration::from_secs(25) {
            while let Ok(limits) = limits_rx.try_recv() {
                front.set_split_limits(limits).unwrap();
                limits_applied_tx.send(()).unwrap();
            }
            let Some(event) = split_event(&mut front, Duration::from_millis(200)) else {
                continue;
            };
            ended += usize::from(matches!(event, ServerEvent::ForwardEnded(..)));
            events.push(event);
        }
        events
    });

    let connect = |socket: UdpSocket| {
        let settings = dtls::Settings::default()
            .with_return_routability_checks(dtls::ConnectionIdPolicy::new(8, true).unwrap());
        let mut client = UdpClient::connect_with_settings(
            setup.enabled(&setup.keys),
            ServerName::try_from(ECH_INNER).unwrap(),
            socket,
            settings,
        )
        .unwrap();
        client.set_read_timeout(Some(Duration::from_secs(10)));
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        client
    };
    let echo = |client: &mut UdpClient, data: &[u8]| {
        let mut buf = [0; 64];
        client.send(data).unwrap();
        let len = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], data);
    };
    let set_limits = |limits| {
        limits_tx.send(limits).unwrap();
        limits_applied_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the client-facing server did not apply split limits");
    };
    let socket = client_socket(front_addr);
    let client_addr = socket.local_addr().unwrap();
    let mut client = connect(socket);
    echo(&mut client, b"one");
    let id = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();
    assert!(key.route_of(&id).is_some());

    // Copies from another address open a path, which the back-end server
    // never answers: nothing reaches that address, and the path ends.
    set_limits(copied_path_limits);
    let spoof = client_socket(front_addr);
    let spoof_addr = spoof.local_addr().unwrap();
    forged_with_id(&spoof, &id);
    forged_with_id(&spoof, &id);
    #[cfg(windows)]
    {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        // A timed receive leaves a Windows UDP socket indeterminate. Keep
        // this socket usable for the second client's handshake below.
        let wait = Timespec::try_from(Duration::from_millis(1500)).unwrap();
        let mut fds = [PollFd::new(&spoof, PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&wait)).unwrap(), 0);
    }
    #[cfg(not(windows))]
    {
        spoof
            .set_read_timeout(Some(Duration::from_millis(1500)))
            .unwrap();
        let mut buf = [0; 256];
        let err = spoof.recv(&mut buf).unwrap_err();
        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
    }
    echo(&mut client, b"two");

    // A copy just before a handshake from that address does not keep the
    // handshake from the client-facing server. Restore the normal
    // unvalidated-forward bound before that handshake: the shorter bound
    // above is for copied migration paths, while a new forward can need
    // longer to complete its two protected handshakes on a loaded host.
    set_limits(stable_limits);
    forged_with_id(&spoof, &id);
    let mut second = connect(spoof);
    echo(&mut second, b"three");
    echo(&mut client, b"four");
    second.close().unwrap();
    client.close().unwrap();

    back.join().unwrap();
    let events = serving.join().unwrap();
    let forwarded: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            ServerEvent::Forwarded(peer, _) => Some(*peer),
            _ => None,
        })
        .collect();
    assert_eq!(forwarded, [client_addr, spoof_addr], "{events:?}");
}

/// A forward opens at most one path per `SplitLimits::path_interval`: after
/// a copy of the client's connection ID from another address opened one,
/// the client's own move gets no path within the interval, while its first
/// address still works.
#[test]
fn ech_split_opens_one_path_per_interval() {
    let setup = EchSetup::new(71);
    let key = routing_key();
    let backend_settings = dtls::Settings::default()
        .with_return_routability_checks(
            dtls::ConnectionIdPolicy::new(ConnectionIdRoutingKey::CID_LEN, true).unwrap(),
        )
        .with_connection_id_routing(key.clone());
    let mut backend = split_backend_with(&setup, backend_settings);
    let backend_addr = backend.socket().local_addr().unwrap();
    let relay = SplitRelay::new(backend_addr);
    let limits = SplitLimits {
        idle_timeout: Duration::from_secs(5),
        path_interval: Duration::from_secs(86_400),
        ..SplitLimits::default()
    };
    let mut front = routed_front(&setup, &relay, &[&key], limits);
    let front_addr = front.socket().local_addr().unwrap();
    let back = thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(25) {
            backend.set_read_timeout(Some(Duration::from_millis(200)));
            match backend.next_event() {
                Ok(ServerEvent::Received(peer, data)) => backend.send_to(&data, peer).unwrap(),
                Ok(ServerEvent::Closed(_)) => break,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {}
                Err(err) => panic!("{err}"),
            }
        }
    });
    let serving = thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(25) {
            if let Some(ServerEvent::ForwardEnded(..)) =
                split_event(&mut front, Duration::from_millis(200))
            {
                break;
            }
        }
    });

    let socket = client_socket(front_addr);
    let settings = dtls::Settings::default()
        .with_return_routability_checks(dtls::ConnectionIdPolicy::new(8, true).unwrap());
    let mut client = UdpClient::connect_with_settings(
        setup.enabled(&setup.keys),
        ServerName::try_from(ECH_INNER).unwrap(),
        socket,
        settings,
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client.connection_mut().request_connection_ids(2).unwrap();
    client
        .connection_mut()
        .issue_connection_ids(2, dtls::ConnectionIdUsage::Spare)
        .unwrap();
    let mut buf = [0; 64];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        client.send(b"before").unwrap();
        let len = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"before");
        if client.connection().spare_outbound_connection_ids() != 0 {
            break;
        }
        assert!(Instant::now() < deadline, "no spare IDs came");
    }
    // A copy from another address takes the forward's path for the day.
    let id = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();
    let spoof = client_socket(front_addr);
    forged_with_id(&spoof, &id);
    thread::sleep(Duration::from_millis(100));

    let first = client.replace_socket(client_socket(front_addr)).unwrap();
    client.set_read_timeout(Some(Duration::from_millis(250)));
    for _ in 0..6 {
        client.send(b"after").unwrap();
        let err = client.recv(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
    // The first address still reaches the back-end server.
    drop(client.replace_socket(first).unwrap());
    client.set_read_timeout(Some(Duration::from_secs(10)));
    loop {
        client.send(b"back").unwrap();
        let len = client.recv(&mut buf).unwrap();
        if &buf[..len] == b"back" {
            break;
        }
    }
    client.close().unwrap();
    back.join().unwrap();
    serving.join().unwrap();
}
