// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider) after `cases/dtls_udp.rs`
// and `cases/dtls_udp_pha.rs`, whose helpers and imports they use.
//
// 0-RTT through the blocking adapters (RFC 9147 §5.1, §5.6, §6.1): a
// `UdpServer` whose settings carry `with_early_data_without_cookie` skips
// the cookie exchange for a single-use ticket issued to the same address,
// reports the early data as `ServerEvent::EarlyData` before `Connected`,
// apart from 1-RTT data, and sends at most three times what it received
// until the address is validated; `UdpClient::send_early_data` sends it.

use std::sync::mpsc;

/// The most early data the servers of these cases accept.
const EARLY_MAX: u32 = 4096;

/// How long the cases wait for what loopback must deliver.
const EARLY_WAIT: Duration = Duration::from_secs(20);

/// A client offering 0-RTT with an X25519 key share, which fits its first
/// ClientHello, and a server with single-use tickets allowing it (or
/// stateless tickets, which allow none).
fn early_configs(chain: &Chain, stateless: bool) -> (Arc<ClientConfig>, ServerConfig) {
    let mut provider = prov::default_provider();
    provider.kx_groups = vec![prov::kx_group::X25519];
    let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    client.enable_early_data = true;
    let mut server = server_config(chain);
    server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    server.max_early_data_size = EARLY_MAX;
    if stateless {
        server.ticketer = prov::Ticketer::new().unwrap();
    }
    (Arc::new(client), server)
}

fn early_settings() -> dtls::Settings {
    dtls::Settings::default().with_early_data_without_cookie()
}

/// What the server thread saw.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// Early data, whether its connection skipped the cookie exchange,
    /// whether its address was validated, and the handshake count.
    Early(SocketAddr, Vec<u8>, bool, bool, usize),
    Connected(SocketAddr, bool),
    Received(SocketAddr, Vec<u8>),
    Closed(SocketAddr),
    Failed(SocketAddr),
}

/// A server running in its own thread, which echoes 1-RTT data and
/// reports what it sees.
struct EarlyServing {
    addr: SocketAddr,
    seen: mpsc::Receiver<Seen>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: thread::JoinHandle<()>,
}

impl EarlyServing {
    fn new(mut server: UdpServer) -> Self {
        server.set_read_timeout(Some(Duration::from_millis(20)));
        let addr = server.socket().local_addr().unwrap();
        let (tx, seen) = mpsc::channel();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let event = match server.next_event() {
                    Ok(event) => event,
                    Err(err) if err.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(err) => panic!("{err}"),
                };
                let seen = match event {
                    ServerEvent::EarlyData(peer, data) => {
                        let conn = server.connection(peer).expect("its connection");
                        assert!(conn.is_handshaking() && conn.is_early_data_accepted());
                        Seen::Early(
                            peer,
                            data,
                            conn.skipped_cookie_exchange(),
                            conn.is_address_validated(),
                            server.handshakes(),
                        )
                    }
                    ServerEvent::Connected(peer) => {
                        let conn = server.connection(peer).unwrap();
                        Seen::Connected(peer, conn.is_early_data_accepted())
                    }
                    ServerEvent::Received(peer, data) => {
                        server.send_to(&data, peer).unwrap();
                        Seen::Received(peer, data)
                    }
                    ServerEvent::Closed(peer) => Seen::Closed(peer),
                    ServerEvent::Failed(peer, _) => Seen::Failed(peer),
                    other => panic!("unexpected {other:?}"),
                };
                if tx.send(seen).is_err() {
                    return;
                }
            }
        });
        Self {
            addr,
            seen,
            stop,
            thread,
        }
    }

    fn next(&self) -> Seen {
        self.seen.recv_timeout(EARLY_WAIT).expect("a server event")
    }

    /// Expects no event for `time`.
    fn quiet(&self, time: Duration) {
        if let Ok(seen) = self.seen.recv_timeout(time) {
            panic!("unexpected {seen:?}");
        }
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.join().unwrap();
    }
}

/// A client socket connected to `serving`, with a read timeout.
fn early_socket(serving: &EarlyServing) -> UdpSocket {
    let socket = client_socket(serving.addr);
    socket.set_read_timeout(Some(EARLY_WAIT)).unwrap();
    socket
}

/// Completes a first handshake from `socket`, so that the client holds
/// tickets issued to its address, then closes; returns the socket.
fn obtain_early_tickets(
    config: &Arc<ClientConfig>,
    serving: &EarlyServing,
    socket: UdpSocket,
) -> UdpSocket {
    let addr = socket.local_addr().unwrap();
    let mut client = UdpClient::connect(config.clone(), server_name(), socket).unwrap();
    client.set_read_timeout(Some(EARLY_WAIT));
    client.send(b"first").unwrap();
    let mut buf = [0; 64];
    assert_eq!(client.recv(&mut buf).unwrap(), 5);
    assert!(client.connection().tls13_tickets_received() > 0);
    client.close().unwrap();
    assert_eq!(serving.next(), Seen::Connected(addr, false));
    assert_eq!(serving.next(), Seen::Received(addr, b"first".to_vec()));
    assert_eq!(serving.next(), Seen::Closed(addr));
    client.into_parts().1
}

/// Resumes from `socket` with `early` as early data, completes the
/// handshake, exchanges `after` as 1-RTT data and closes; returns whether
/// the server accepted the early data.
fn resume_with_early_data(
    config: &Arc<ClientConfig>,
    socket: UdpSocket,
    early: &[u8],
    after: &[u8],
) -> bool {
    let conn = dtls::ClientConnection::new(config.clone(), server_name()).unwrap();
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(EARLY_WAIT));
    client.send_early_data(early).unwrap();
    assert_eq!(client.early_data_sent(), early.len());
    // Only one datagram's worth, and no more than the server allows.
    let too_much = vec![0; EARLY_MAX as usize + 1];
    let err = client.send_early_data(&too_much).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    client.complete_handshake().unwrap();
    // No early data once the handshake completed.
    let err = client.send_early_data(b"late").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    let accepted = client.is_early_data_accepted();
    client.send(after).unwrap();
    let mut buf = [0; 256];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], after);
    client.close().unwrap();
    let err = client.send_early_data(b"closed").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(client.early_data_sent(), early.len());
    accepted
}

#[test]
fn accepted_early_data_is_reported_once_before_the_handshake_completes() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(&config, &serving, early_socket(&serving));
    let addr = socket.local_addr().unwrap();

    assert!(resume_with_early_data(
        &config, socket, b"early", b"one rtt"
    ));
    // The cookie exchange was skipped, the address was not validated yet,
    // and the connection counted as a handshake.
    assert_eq!(
        serving.next(),
        Seen::Early(addr, b"early".to_vec(), true, false, 1)
    );
    assert_eq!(serving.next(), Seen::Connected(addr, true));
    // 1-RTT data is never early data, and early data comes once.
    assert_eq!(serving.next(), Seen::Received(addr, b"one rtt".to_vec()));
    assert_eq!(serving.next(), Seen::Closed(addr));
    serving.quiet(Duration::from_millis(200));
    serving.stop();
}

/// Early data the server does not accept is never reported; the client
/// learns it and sends it again as 1-RTT data.
fn assert_early_data_rejected(server: UdpServer, config: &Arc<ClientConfig>, other: bool) {
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(config, &serving, early_socket(&serving));
    let socket = if other {
        early_socket(&serving)
    } else {
        socket
    };
    let addr = socket.local_addr().unwrap();
    assert!(!resume_with_early_data(config, socket, b"early", b"early"));
    assert_eq!(serving.next(), Seen::Connected(addr, false));
    assert_eq!(serving.next(), Seen::Received(addr, b"early".to_vec()));
    assert_eq!(serving.next(), Seen::Closed(addr));
    serving.quiet(Duration::from_millis(200));
    serving.stop();
}

#[test]
fn early_data_without_the_setting_is_rejected_as_before() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let server = UdpServer::new(Arc::new(server_config), loopback()).unwrap();
    assert_early_data_rejected(server, &config, false);
}

#[test]
fn early_data_from_another_address_is_rejected() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    assert_early_data_rejected(server, &config, true);
}

#[test]
fn stateless_tickets_allow_no_early_data_through_the_adapters() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, true);
    let server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(&config, &serving, early_socket(&serving));
    let addr = socket.local_addr().unwrap();
    let conn = dtls::ClientConnection::new(config.clone(), server_name()).unwrap();
    let mut client = UdpClient::from_connection(conn, socket);
    let err = client.send_early_data(b"early").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(client.early_data_sent(), 0);
    client.complete_handshake().unwrap();
    assert!(!client.is_early_data_accepted());
    assert_eq!(serving.next(), Seen::Connected(addr, false));
    serving.quiet(Duration::from_millis(200));
    serving.stop();
}

/// A resuming client's ClientHello and early data datagram, sent from
/// `socket`, and its connection, driven on the clock started at `start`.
fn send_hello_and_early_data(
    config: &Arc<ClientConfig>,
    socket: &UdpSocket,
    start: Instant,
    data: &[u8],
) -> (dtls::ClientConnection, Vec<Vec<u8>>) {
    let mut conn = dtls::ClientConnection::new(config.clone(), server_name()).unwrap();
    let mut hello = Vec::new();
    assert!(conn.write_datagram(&mut hello, start.elapsed()).unwrap());
    assert!(
        !conn
            .write_datagram(&mut Vec::new(), start.elapsed())
            .unwrap()
    );
    let mut early = Vec::new();
    conn.send_early_data(data, &mut early).unwrap();
    for datagram in [&hello, &early] {
        socket.send(datagram).unwrap();
    }
    (conn, vec![hello, early])
}

#[test]
fn a_replayed_hello_with_early_data_is_refused() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(&config, &serving, early_socket(&serving));
    let addr = socket.local_addr().unwrap();

    let start = Instant::now();
    let (conn, recorded) = send_hello_and_early_data(&config, &socket, start, b"once");
    let mut client = UdpClient::from_connection_with_clock(conn, socket, start);
    client.set_read_timeout(Some(EARLY_WAIT));
    client.complete_handshake().unwrap();
    assert!(client.is_early_data_accepted());
    client.close().unwrap();
    assert!(
        matches!(serving.next(), Seen::Early(a, d, true, false, 1) if a == addr && d == b"once")
    );
    assert_eq!(serving.next(), Seen::Connected(addr, true));
    assert_eq!(serving.next(), Seen::Closed(addr));

    // The same datagrams again, from the same address: the ticket is used
    // up, so the server answers with a HelloRetryRequest and keeps
    // nothing. Nothing is reported, early data least of all.
    let socket = client.into_parts().1;
    for datagram in &recorded {
        socket.send(datagram).unwrap();
    }
    let mut buf = vec![0; 2048];
    assert!(socket.recv(&mut buf).unwrap() > 0, "a HelloRetryRequest");
    serving.quiet(Duration::from_millis(300));
    serving.stop();
}

#[test]
fn early_data_sharing_the_hello_datagram_is_reported_too() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(&config, &serving, early_socket(&serving));
    let addr = socket.local_addr().unwrap();

    // The ClientHello and two early data records in one datagram: the
    // acceptor creates the connection from it and keeps the early data.
    let start = Instant::now();
    let mut conn = dtls::ClientConnection::new(config, server_name()).unwrap();
    let mut datagram = Vec::new();
    assert!(conn.write_datagram(&mut datagram, start.elapsed()).unwrap());
    for data in [&b"along"[..], b"with it"] {
        let mut early = Vec::new();
        conn.send_early_data(data, &mut early).unwrap();
        datagram.extend_from_slice(&early);
    }
    socket.send(&datagram).unwrap();
    let mut client = UdpClient::from_connection_with_clock(conn, socket, start);
    client.set_read_timeout(Some(EARLY_WAIT));
    client.complete_handshake().unwrap();
    assert!(client.is_early_data_accepted());
    client.close().unwrap();
    for data in [&b"along"[..], b"with it"] {
        assert_eq!(
            serving.next(),
            Seen::Early(addr, data.to_vec(), true, false, 1)
        );
    }
    assert_eq!(serving.next(), Seen::Connected(addr, true));
    assert_eq!(serving.next(), Seen::Closed(addr));
    serving.quiet(Duration::from_millis(200));
    serving.stop();
}

#[test]
fn a_server_without_cookie_sends_at_most_three_times_what_it_received() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(&config, &serving, early_socket(&serving));
    let addr = socket.local_addr().unwrap();

    let start = Instant::now();
    let (mut conn, sent) = send_hello_and_early_data(&config, &socket, start, b"bounded");
    let received_by_server: usize = sent.iter().map(Vec::len).sum();
    assert!(matches!(serving.next(), Seen::Early(a, _, true, false, 1) if a == addr));

    // The client does not answer: the server's flight and its
    // retransmissions (one after a second) stay within three times what it
    // received, and come as a few datagrams, not a flood.
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut flight = Vec::new();
    let mut buf = vec![0; 65535];
    while start.elapsed() < Duration::from_millis(2500) {
        if let Ok(len) = socket.recv(&mut buf) {
            flight.push(buf[..len].to_vec());
        }
    }
    let sent_by_server: usize = flight.iter().map(Vec::len).sum();
    assert!(flight.len() >= 2, "a retransmission: {}", flight.len());
    assert!(flight.len() <= 12, "no flood: {}", flight.len());
    assert!(sent_by_server <= 3 * received_by_server);

    // The client answers now; its handshake keys validate its address.
    for mut datagram in flight {
        conn.read_datagram(&mut datagram, start.elapsed()).unwrap();
    }
    socket.set_read_timeout(Some(EARLY_WAIT)).unwrap();
    let mut client = UdpClient::from_connection_with_clock(conn, socket, start);
    client.set_read_timeout(Some(EARLY_WAIT));
    client.complete_handshake().unwrap();
    assert!(client.is_early_data_accepted());
    assert_eq!(serving.next(), Seen::Connected(addr, true));
    // Once validated, the server sends as much as it likes.
    let big = vec![7; 1000];
    client.send(&big).unwrap();
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], big);
    assert_eq!(serving.next(), Seen::Received(addr, big));
    serving.stop();
}

#[test]
fn an_unfinished_handshake_with_early_data_is_reported_failed() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let mut server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    server.set_handshake_timeout(Duration::from_millis(500));
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(&config, &serving, early_socket(&serving));
    let addr = socket.local_addr().unwrap();
    let start = Instant::now();
    let _client = send_hello_and_early_data(&config, &socket, start, b"abandoned");
    assert!(matches!(serving.next(), Seen::Early(a, _, true, false, 1) if a == addr));
    // The client never answers: its handshake expires, and since its early
    // data was reported, so is its end.
    assert_eq!(serving.next(), Seen::Failed(addr));
    serving.quiet(Duration::from_millis(200));
    serving.stop();
}

#[test]
fn an_evicted_handshake_with_early_data_is_reported_failed() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (config, server_config) = early_configs(&chain, false);
    let mut server =
        UdpServer::new_with_settings(Arc::new(server_config), loopback(), early_settings())
            .unwrap();
    server.set_max_handshakes(1);
    let serving = EarlyServing::new(server);
    let socket = obtain_early_tickets(&config, &serving, early_socket(&serving));
    let addr = socket.local_addr().unwrap();
    let start = Instant::now();
    let _client = send_hello_and_early_data(&config, &socket, start, b"evicted");
    assert!(matches!(serving.next(), Seen::Early(a, _, true, false, 1) if a == addr));

    // Another client goes through the cookie exchange: its handshake takes
    // the only slot, and the one that reported early data ends.
    let (other_config, _) = early_configs(&chain, false);
    let other = early_socket(&serving);
    let mut conn = dtls::ClientConnection::new(other_config, server_name()).unwrap();
    let mut out = Vec::new();
    assert!(conn.write_datagram(&mut out, start.elapsed()).unwrap());
    other.send(&out).unwrap();
    let mut buf = vec![0; 65535];
    let len = other.recv(&mut buf).unwrap();
    conn.read_datagram(&mut buf[..len], start.elapsed())
        .unwrap();
    out.clear();
    while conn.write_datagram(&mut out, start.elapsed()).unwrap() {
        other.send(&out).unwrap();
        out.clear();
    }
    assert_eq!(serving.next(), Seen::Failed(addr));
    serving.quiet(Duration::from_millis(200));
    serving.stop();
}
