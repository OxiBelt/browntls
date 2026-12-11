// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider) after `cases/dtls_udp.rs`
// and `cases/dtls_udp_key_update.rs`, whose helpers they use.
//
// A blocking `dtls::UdpClient` that nobody called for a while reads what
// arrived meanwhile before it acts on a retransmission timer that expired
// in that time.

/// Moves datagrams between a client and a server connection in memory at
/// `now` until neither has anything to send.
fn pump(client: &mut dtls::ClientConnection, server: &mut dtls::ServerConnection, now: Duration) {
    let mut out = Vec::new();
    loop {
        let mut moved = false;
        while client.write_datagram(&mut out, now).unwrap() {
            server.read_datagram(&mut out, now).unwrap();
            out.clear();
            moved = true;
        }
        while server.write_datagram(&mut out, now).unwrap() {
            client.read_datagram(&mut out, now).unwrap();
            out.clear();
            moved = true;
        }
        if !moved {
            return;
        }
    }
}

/// A client and a server connection after their handshake in memory at
/// time zero, with no tickets: nothing is left to acknowledge. The client
/// has sent a KeyUpdate, returned here, that never arrived.
fn key_update_in_memory(
    chain: &Chain,
) -> (dtls::ClientConnection, dtls::ServerConnection, Vec<u8>) {
    let mut config = dtls_server_config(chain);
    config.send_tls13_tickets = 0;
    let mut server =
        dtls::ServerConnection::new_without_cookie_exchange(Arc::new(config), b"client").unwrap();
    let mut client =
        dtls::ClientConnection::new(Arc::new(client_config(chain)), server_name()).unwrap();
    pump(&mut client, &mut server, Duration::ZERO);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.next_timeout(), None);
    client.refresh_traffic_keys().unwrap();
    let mut update = Vec::new();
    assert!(client.write_datagram(&mut update, Duration::ZERO).unwrap());
    let mut more = Vec::new();
    assert!(!client.write_datagram(&mut more, Duration::ZERO).unwrap());
    (client, server, update)
}

/// Lets the client's KeyUpdate timer expire, its retransmissions lost,
/// `count` times, or until the client gives up; returns how many expiries
/// it took.
fn expire(client: &mut dtls::ClientConnection, count: usize) -> usize {
    let mut lost = Vec::new();
    for expired in 0..count {
        let due = client.next_timeout().unwrap();
        if client.handle_timeout(due).is_err() {
            return expired + 1;
        }
        while client.write_datagram(&mut lost, due).unwrap() {
            lost.clear();
        }
    }
    count
}

/// The client's KeyUpdate goes unacknowledged until its last
/// retransmission. The server's ACK then arrives before the client is
/// called, past the expiry that gives up: the ACK that waits must count,
/// not the timer.
#[test]
fn a_blocking_client_counts_an_ack_that_arrived_while_idle() {
    blocking_ack_while_idle(0);
}

/// As above, with datagrams of application data ahead of the ACK, up to
/// the 16 datagrams an expired timer waits for.
#[test]
fn a_blocking_client_returns_data_ahead_of_the_ack() {
    blocking_ack_while_idle(1);
    blocking_ack_while_idle(15);
}

fn blocking_ack_while_idle(data_first: usize) {
    let chain = server_chain(KeyType::EcdsaP256);
    let give_up = {
        let (mut client, _, _) = key_update_in_memory(&chain);
        expire(&mut client, 64)
    };
    assert!(give_up < 64, "the client never gave up");

    let (mut conn, mut server, mut update) = key_update_in_memory(&chain);
    assert_eq!(expire(&mut conn, give_up - 1), give_up - 1);
    let last = conn.next_timeout().unwrap();

    let server_socket = loopback();
    server_socket
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let socket = client_socket(server_socket.local_addr().unwrap());
    server_socket.connect(socket.local_addr().unwrap()).unwrap();
    // The server reads the KeyUpdate and acknowledges it, after data of
    // its own.
    for i in 0..data_first {
        let mut out = Vec::new();
        server
            .send(format!("data {i}").as_bytes(), &mut out)
            .unwrap();
        server_socket.send(&out).unwrap();
    }
    server.read_datagram(&mut update, Duration::ZERO).unwrap();
    assert!(flush_low_level(&mut *server, &server_socket) > 0);
    loopback_delivered();

    // The client's clock is past the expiry that gives up.
    let start = Instant::now()
        .checked_sub(last + Duration::from_secs(1))
        .expect("a monotonic clock that started long enough ago");
    let mut client = UdpClient::from_connection_with_clock(conn, socket, start);
    client.set_read_timeout(Some(Duration::from_secs(20)));
    let mut buf = [0; 64];
    for i in 0..data_first {
        let len = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], format!("data {i}").as_bytes());
    }
    client.send(b"after idling").unwrap();
    let data = loop {
        if let Some((data, _)) = read_low_level(&mut *server, &server_socket).0.pop() {
            break data;
        }
    };
    assert_eq!(data, b"after idling");
    let mut out = Vec::new();
    server.send(b"still here", &mut out).unwrap();
    server_socket.send(&out).unwrap();
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"still here");
}

/// Returns once the loopback interface has delivered every datagram sent
/// on it before this call. A send can return before delivery (macOS hands
/// loopback packets to an input thread that delivers them in order), while
/// the client above reads only what already waits on its socket: a marker
/// sent now between two fresh sockets arrives after the earlier datagrams.
fn loopback_delivered() {
    let (from, to) = (loopback(), loopback());
    to.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    from.send_to(b"marker", to.local_addr().unwrap()).unwrap();
    let mut buf = [0; 8];
    assert_eq!(to.recv(&mut buf).unwrap(), 6);
}
