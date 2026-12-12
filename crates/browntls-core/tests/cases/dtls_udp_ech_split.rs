// Cases for the native provider (HPKE), included by
// `tests/dtls_udp_native.rs` after `cases/dtls_udp.rs` and
// `cases/dtls_udp_ech.rs`, whose helpers they use.
//
// Encrypted Client Hello split mode over DTLS 1.3 through the blocking
// `dtls::UdpServer` (`UdpServer::set_ech_split`), a protected backend relay,
// and a back-end server (`ServerConfig::ech_backend`) on loopback sockets.
// Offers that do not decrypt are the client-facing server's own. IPv6
// sources (grouped by /64) are covered by the unit tests of `SplitLimits`.

use std::collections::HashSet;
use std::net::IpAddr;

use browntls_core::ech::split::dtls::{
    BackendRelay, BackendRoute, BackendTunnelClientConfig, BackendTunnelServerConfig,
};
use browntls_core::ech::split::{DtlsClientFacingAcceptor, SplitLimits};
use browntls_pki::DnsName;

const SPLIT_TUNNEL_ID: &[u8] = b"dtls-ech-split-test";
const SPLIT_TUNNEL_PSK: &[u8] = b"0123456789abcdef0123456789abcdef";

/// A protected relay listener and its worker, stopped and joined on drop.
struct SplitRelay {
    address: SocketAddr,
    tunnel: Arc<BackendTunnelClientConfig>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<thread::JoinHandle<std::io::Result<()>>>,
}

impl SplitRelay {
    fn new(target: SocketAddr) -> Self {
        let provider = provider();
        let name = DnsName::try_from("relay.example").unwrap().to_owned();
        let tunnel = Arc::new(
            BackendTunnelClientConfig::with_psk(
                provider.clone(),
                name.clone(),
                SPLIT_TUNNEL_ID.to_vec(),
                SPLIT_TUNNEL_PSK.to_vec(),
            )
            .unwrap(),
        );
        let server = BackendTunnelServerConfig::with_psks(
            provider,
            name,
            vec![(SPLIT_TUNNEL_ID.to_vec(), SPLIT_TUNNEL_PSK.to_vec())],
            prov::Ticketer::new().unwrap(),
        )
        .unwrap();
        let socket = loopback();
        let address = socket.local_addr().unwrap();
        let mut relay = BackendRelay::new(&server, socket, target).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || relay.run(&worker_stop));
        Self {
            address,
            tunnel,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for SplitRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result
                    .expect("protected backend relay worker panicked")
                    .expect("protected backend relay stopped with an I/O error");
            }
        }
    }
}

/// A back-end server for the hidden name, with its cookie exchange.
fn split_backend(setup: &EchSetup) -> UdpServer {
    split_backend_with(setup, dtls::Settings::default())
}

/// [`split_backend`] with `settings`.
fn split_backend_with(setup: &EchSetup, settings: dtls::Settings) -> UdpServer {
    let mut resolver = ResolvesServerCertUsingSni::new();
    let chain = &setup.secret;
    resolver
        .add(
            ECH_INNER,
            CertifiedKey::from_der(chain.cert_chain(), chain.private_key(), &provider()).unwrap(),
        )
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.ech_backend = true;
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    config.ticketer = prov::Ticketer::new().unwrap();
    let mut server = UdpServer::new_with_settings(Arc::new(config), loopback(), settings).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    server
}

/// The client-facing server, routing the hidden name through `relay`.
fn split_front(setup: &EchSetup, relay: &SplitRelay, limits: SplitLimits) -> UdpServer {
    let mut front = setup.server();
    assert_eq!(
        front.set_split_limits(limits).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
        "split mode is off"
    );
    let address = relay.address;
    let tunnel = relay.tunnel.clone();
    let route = move |name: Option<&str>| {
        (name == Some(ECH_INNER)).then(|| BackendRoute::new(address, tunnel.clone()))
    };
    front
        .set_ech_split(
            DtlsClientFacingAcceptor::new(setup.keys.clone()),
            Box::new(route),
        )
        .unwrap();
    front.set_split_limits(limits).unwrap();
    assert_eq!(front.forwards(), 0);
    front
}

/// The next event within `wait`, if any.
fn split_event(server: &mut UdpServer, wait: Duration) -> Option<ServerEvent> {
    server.set_read_timeout(Some(wait));
    match server.next_event() {
        Ok(event) => Some(event),
        Err(err) => {
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            None
        }
    }
}

/// A low-level ECH client on a socket bound to `ip`, connected to
/// `server`; its first ClientHello is sent.
fn split_client_from(
    setup: &EchSetup,
    ip: &str,
    server: &UdpServer,
) -> (dtls::ClientConnection, UdpSocket) {
    split_client_to(setup, ip, server.socket().local_addr().unwrap())
}

/// [`split_client_from`] for the server at `server`.
fn split_client_to(
    setup: &EchSetup,
    ip: &str,
    server: SocketAddr,
) -> (dtls::ClientConnection, UdpSocket) {
    let socket = UdpSocket::bind((ip.parse::<IpAddr>().unwrap(), 0)).unwrap();
    socket.connect(server).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let config = setup.enabled(&setup.keys);
    let mut client =
        dtls::ClientConnection::new(config, ServerName::try_from(ECH_INNER).unwrap()).unwrap();
    send_all(&mut client, &socket);
    (client, socket)
}

/// Expects `Forwarded` for `socket`'s client, with the hidden name.
fn expect_forwarded(server: &mut UdpServer, socket: &UdpSocket) {
    match split_event(server, Duration::from_secs(5)) {
        Some(ServerEvent::Forwarded(peer, name)) => {
            assert_eq!(peer, socket.local_addr().unwrap());
            assert_eq!(name.as_deref(), Some(ECH_INNER));
        }
        other => panic!("expected a forward, got {other:?}"),
    }
}

/// Expects `ForwardEnded` for `socket`'s client within `wait`; returns
/// its error.
fn expect_ended(server: &mut UdpServer, socket: &UdpSocket, wait: Duration) -> Option<Error> {
    match split_event(server, wait) {
        Some(ServerEvent::ForwardEnded(peer, error)) => {
            assert_eq!(peer, socket.local_addr().unwrap());
            error
        }
        other => panic!("expected the end of a forward, got {other:?}"),
    }
}

#[test]
fn ech_split_forwards_an_accepted_offer_to_the_backend_server() {
    let setup = EchSetup::new(60);
    let mut backend = split_backend(&setup);
    let backend_addr = backend.socket().local_addr().unwrap();
    let relay = SplitRelay::new(backend_addr);
    let limits = SplitLimits {
        idle_timeout: Duration::from_millis(500),
        ..SplitLimits::default()
    };
    let mut front = split_front(&setup, &relay, limits);
    let front_addr = front.socket().local_addr().unwrap();

    let back = thread::spawn(move || {
        let ServerEvent::Connected(peer) = backend.next_event().unwrap() else {
            panic!("expected a handshake");
        };
        let conn = backend.connection(peer).unwrap();
        assert_eq!(conn.ech_status(), EchStatus::Accepted);
        assert_eq!(conn.server_name(), Some(ECH_INNER));
        // The back-end server's own HelloRetryRequest, with its cookie.
        assert_eq!(
            conn.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        let ServerEvent::Received(addr, data) = backend.next_event().unwrap() else {
            panic!("expected data");
        };
        assert_eq!((addr, &data[..]), (peer, &b"hidden"[..]));
        backend.send_to(b"from the back end", peer).unwrap();
        match backend.next_event().unwrap() {
            ServerEvent::Closed(addr) => assert_eq!(addr, peer),
            other => panic!("expected the close, got {other:?}"),
        }
        peer
    });
    let serving = thread::spawn(move || {
        let mut events = Vec::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            let Some(event) = split_event(&mut front, Duration::from_millis(200)) else {
                continue;
            };
            let end = matches!(event, ServerEvent::ForwardEnded(..));
            events.push(event);
            if end {
                break;
            }
        }
        (front, events)
    });

    let socket = client_socket(front_addr);
    let client_addr = socket.local_addr().unwrap();
    let config = setup.enabled(&setup.keys);
    let name = ServerName::try_from(ECH_INNER).unwrap();
    let mut client = UdpClient::connect(config, name, socket).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20)));
    assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
    client.send(b"hidden").unwrap();
    let mut buf = [0; 32];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"from the back end");
    client.close().unwrap();

    // The back-end server saw the client-facing server's socket of this
    // forward, not the client.
    let backend_peer = back.join().unwrap();
    assert_ne!(backend_peer, client_addr);
    assert_ne!(backend_peer, front_addr);
    let (front, events) = serving.join().unwrap();
    match &events[..] {
        [
            ServerEvent::Forwarded(a, Some(name)),
            ServerEvent::ForwardValidated(b),
            ServerEvent::ForwardEnded(c, None),
        ] => {
            assert_eq!(
                (name.as_str(), *a, *b, *c),
                (ECH_INNER, client_addr, client_addr, client_addr)
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(front.forwards(), 0);
    assert_eq!((front.handshakes(), front.ech_retries()), (0, 0));
    assert_eq!(front.peers().count(), 0);
}

#[test]
fn ech_split_completes_grease_and_stale_offers_locally() {
    let setup = EchSetup::new(61);
    let stale = EchSetup::new(62).keys;
    let silent = loopback();
    let relay = SplitRelay::new(silent.local_addr().unwrap());
    let mut server = split_front(&setup, &relay, SplitLimits::default());

    // A stale configuration: the client-facing server's own handshake as
    // the public name, with its retry configurations.
    let (mut client, socket) = ech_peer(setup.enabled(&stale), ECH_INNER, &server);
    first_hello(&mut server, &mut client, &socket);
    assert_eq!(server.forwards(), 0);
    client_reads(&mut client, &socket);
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 0));
    let mut buf = vec![0; 65535];
    let rejected = loop {
        let len = socket.recv(&mut buf).unwrap();
        if let Err(err) = client.read_datagram(&mut buf[..len], Duration::ZERO) {
            break err;
        }
    };
    match rejected {
        Error::RejectedEch(rejected) => {
            assert_eq!(rejected.retry_configs(), Some(setup.keys.ech_config_list()));
        }
        other => panic!("{other:?}"),
    }
    assert!(server.remove(socket.local_addr().unwrap()).is_some());

    // GREASE: a complete handshake as the public name.
    let (mut client, socket) = ech_peer(setup.grease(), ECH_OUTER, &server);
    first_hello(&mut server, &mut client, &socket);
    client_reads(&mut client, &socket);
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    let peer = finish_connected(&mut server, &mut client, &socket);
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.ech_status(), EchStatus::Rejected);
    assert_eq!(conn.server_name(), Some(ECH_OUTER));
    assert_eq!(client.ech_status(), EchStatus::Grease);
    assert_eq!(server.forwards(), 0);

    // A connected client's address restarting with an offer that
    // decrypts is ignored: it is no forward, and no handshake of this
    // server's.
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    while socket.recv(&mut buf).is_ok() {} // tickets and acknowledgements
    let config = setup.enabled(&setup.keys);
    let mut restarted =
        dtls::ClientConnection::new(config, ServerName::try_from(ECH_INNER).unwrap()).unwrap();
    send_all(&mut restarted, &socket);
    serve_quietly(&mut server);
    assert_eq!(server.forwards(), 0);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
    // At most the association's own protected retransmissions, no
    // unprotected answer to the ClientHello.
    while let Ok(len) = socket.recv(&mut buf) {
        assert_eq!(buf[0] & 0xe0, 0x20, "{:?}", &buf[..len.min(16)]);
    }
    let mut probe = [0; 1];
    silent.set_nonblocking(true).unwrap();
    assert!(silent.recv(&mut probe).is_err(), "nothing forwarded");
}

/// A restart whose ClientHello carries an offer that decrypts, followed
/// by an epoch-0 handshake record of another type: the split acceptor
/// leaves such a datagram to the local acceptor, which reads the
/// ClientHello and would start an ECH retry. The server still starts no
/// handshake with ECH accepted in place of the association.
#[test]
fn ech_split_restarts_no_association_with_ech_accepted() {
    let setup = EchSetup::new(69);
    let silent = loopback();
    let relay = SplitRelay::new(silent.local_addr().unwrap());
    let mut server = split_front(&setup, &relay, SplitLimits::default());
    let (mut client, socket) = ech_peer(setup.grease(), ECH_OUTER, &server);
    first_hello(&mut server, &mut client, &socket);
    client_reads(&mut client, &socket);
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    finish_connected(&mut server, &mut client, &socket);
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut buf = vec![0; 65535];
    while socket.recv(&mut buf).is_ok() {} // tickets and acknowledgements

    let config = setup.enabled(&setup.keys);
    let mut restarted =
        dtls::ClientConnection::new(config, ServerName::try_from(ECH_INNER).unwrap()).unwrap();
    let mut hello = Vec::new();
    assert!(
        restarted
            .write_datagram(&mut hello, Duration::ZERO)
            .unwrap()
    );
    let mut more = Vec::new();
    assert!(!restarted.write_datagram(&mut more, Duration::ZERO).unwrap());
    // DTLSPlaintext: handshake, DTLS 1.2, epoch 0, sequence number 1, and
    // an empty Finished at message_seq 5.
    hello.extend_from_slice(&[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 12]);
    hello.extend_from_slice(&[20, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0]);
    socket.send(&hello).unwrap();
    serve_quietly(&mut server);
    // No answer, not even the HelloRetryRequest of an ECH retry: at most
    // the association's own protected retransmissions.
    while let Ok(len) = socket.recv(&mut buf) {
        assert_eq!(buf[0] & 0xe0, 0x20, "{:?}", &buf[..len.min(16)]);
    }
    assert_eq!(server.forwards(), 0);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
    let mut probe = [0; 1];
    silent.set_nonblocking(true).unwrap();
    assert!(silent.recv(&mut probe).is_err(), "nothing forwarded");
}

/// A full table of validated forwards drops a new first ClientHello: only
/// unvalidated forwards are evicted.
#[test]
fn ech_split_drops_new_forwards_while_every_forward_is_validated() {
    use std::sync::atomic::AtomicBool;

    let setup = EchSetup::new(70);
    let mut backend = split_backend(&setup);
    let backend_addr = backend.socket().local_addr().unwrap();
    let relay = SplitRelay::new(backend_addr);
    let limits = SplitLimits {
        max_forwards: 1,
        max_unvalidated: 1,
        max_unvalidated_per_source: 1,
        ..SplitLimits::default()
    };
    let mut front = split_front(&setup, &relay, limits);
    let front_addr = front.socket().local_addr().unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let stop = |done: &Arc<AtomicBool>| done.load(Ordering::Acquire);
    let back = thread::spawn({
        let done = done.clone();
        move || {
            while !stop(&done) {
                let _ = split_event(&mut backend, Duration::from_millis(100));
            }
        }
    });
    let (validated_tx, validated) = mpsc::channel();
    let serving = thread::spawn({
        let done = done.clone();
        move || {
            let mut events = Vec::new();
            while !stop(&done) {
                if let Some(event) = split_event(&mut front, Duration::from_millis(100)) {
                    if let ServerEvent::ForwardValidated(peer) = event {
                        validated_tx.send(peer).unwrap();
                    }
                    events.push(event);
                }
            }
            (front, events)
        }
    });

    let socket = client_socket(front_addr);
    let client_addr = socket.local_addr().unwrap();
    let name = ServerName::try_from(ECH_INNER).unwrap();
    let client = UdpClient::connect(setup.enabled(&setup.keys), name, socket).unwrap();
    assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
    let peer = validated.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(peer, client_addr);
    let (_c2, s2) = split_client_to(&setup, "127.0.0.2", front_addr);
    thread::sleep(Duration::from_millis(500));
    done.store(true, Ordering::Release);
    let (front, events) = serving.join().unwrap();
    back.join().unwrap();
    match &events[..] {
        [
            ServerEvent::Forwarded(a, _),
            ServerEvent::ForwardValidated(b),
        ] => {
            assert_eq!((*a, *b), (client_addr, client_addr));
        }
        other => panic!("{other:?}"),
    }
    assert_ne!(s2.local_addr().unwrap(), client_addr);
    assert_eq!(front.forwards(), 1);
    drop(client);
}

#[test]
fn ech_split_bounds_forwards_per_source_and_in_total() {
    let setup = EchSetup::new(63);
    let silent = loopback();
    let limits = SplitLimits {
        max_forwards: 3,
        max_unvalidated: 3,
        max_unvalidated_per_source: 2,
        ..SplitLimits::default()
    };
    let relay = SplitRelay::new(silent.local_addr().unwrap());
    let mut server = split_front(&setup, &relay, limits);
    let (_c1, s1) = split_client_from(&setup, "127.0.0.1", &server);
    expect_forwarded(&mut server, &s1);
    let (_c2, s2) = split_client_from(&setup, "127.0.0.1", &server);
    expect_forwarded(&mut server, &s2);
    // A third unvalidated forward from 127.0.0.1 is one too many.
    let (_c3, _s3) = split_client_from(&setup, "127.0.0.1", &server);
    assert!(split_event(&mut server, Duration::from_millis(300)).is_none());
    assert_eq!(server.forwards(), 2);
    // Another source still gets one, up to the total.
    let (_c4, s4) = split_client_from(&setup, "127.0.0.2", &server);
    expect_forwarded(&mut server, &s4);
    assert_eq!(server.forwards(), 3);
    // Over the total, the oldest unvalidated forward makes room.
    let (_c5, s5) = split_client_from(&setup, "127.0.0.3", &server);
    expect_forwarded(&mut server, &s5);
    match expect_ended(&mut server, &s1, Duration::from_secs(5)) {
        Some(Error::General(_)) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(server.forwards(), 3);
    // A new first ClientHello from an address with a forward is that
    // forward's, not a new one.
    let config = setup.enabled(&setup.keys);
    let mut again =
        dtls::ClientConnection::new(config, ServerName::try_from(ECH_INNER).unwrap()).unwrap();
    send_all(&mut again, &s2);
    assert!(split_event(&mut server, Duration::from_millis(300)).is_none());
    assert_eq!(server.forwards(), 3);

    // Each forward has its own socket toward the back-end server, which
    // got the inner ClientHellos only.
    silent
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut sources = HashSet::new();
    let mut buf = vec![0; 65535];
    while let Ok((len, from)) = silent.recv_from(&mut buf) {
        assert!(len > 0);
        sources.insert(from);
    }
    assert_eq!(sources.len(), 4);
    for client in [&s1, &s2, &s4, &s5] {
        assert!(!sources.contains(&client.local_addr().unwrap()));
    }
}

#[test]
fn ech_split_evicts_the_oldest_unvalidated_forward() {
    let setup = EchSetup::new(64);
    let silent = loopback();
    let limits = SplitLimits {
        max_forwards: 4,
        max_unvalidated: 2,
        max_unvalidated_per_source: 2,
        ..SplitLimits::default()
    };
    let relay = SplitRelay::new(silent.local_addr().unwrap());
    let mut server = split_front(&setup, &relay, limits);
    let (_c1, s1) = split_client_from(&setup, "127.0.0.1", &server);
    expect_forwarded(&mut server, &s1);
    let (_c2, s2) = split_client_from(&setup, "127.0.0.2", &server);
    expect_forwarded(&mut server, &s2);
    let (_c3, s3) = split_client_from(&setup, "127.0.0.3", &server);
    expect_forwarded(&mut server, &s3);
    match expect_ended(&mut server, &s1, Duration::from_secs(5)) {
        Some(Error::General(_)) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(server.forwards(), 2);
}

#[test]
fn ech_split_ends_forwards_that_stay_unvalidated() {
    let setup = EchSetup::new(65);
    let silent = loopback();
    let limits = SplitLimits {
        unvalidated_timeout: Duration::from_millis(200),
        ..SplitLimits::default()
    };
    let relay = SplitRelay::new(silent.local_addr().unwrap());
    let mut server = split_front(&setup, &relay, limits);
    let (_client, socket) = split_client_from(&setup, "127.0.0.1", &server);
    expect_forwarded(&mut server, &socket);
    assert_eq!(server.forwards(), 1);
    let started = Instant::now();
    match expect_ended(&mut server, &socket, Duration::from_secs(5)) {
        Some(Error::General(_)) => {}
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert_eq!(server.forwards(), 0);
    // Dropping the server stops nothing more: no thread is left.
    drop(server);
}

/// A back-end server that answers without its cookie exchange: the
/// forward ends, and the client gets an `internal_error` alert only.
#[test]
fn ech_split_ends_a_forward_to_a_backend_without_cookies() {
    let setup = EchSetup::new(66);
    let backend_socket = loopback();
    let backend_addr = backend_socket.local_addr().unwrap();
    let relay = SplitRelay::new(backend_addr);
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(setup.secret.cert_chain(), setup.secret.private_key())
        .unwrap();
    config.ech_backend = true;
    let backend = thread::spawn(move || {
        let mut conn =
            dtls::ServerConnection::new_without_cookie_exchange(Arc::new(config), b"peer").unwrap();
        backend_socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = vec![0; 65535];
        let (len, from) = backend_socket.recv_from(&mut buf).unwrap();
        conn.read_datagram(&mut buf[..len], Duration::ZERO).unwrap();
        let mut out = Vec::new();
        while conn.write_datagram(&mut out, Duration::ZERO).unwrap() {
            backend_socket.send_to(&out, from).unwrap();
            out.clear();
        }
    });
    let mut server = split_front(&setup, &relay, SplitLimits::default());
    let (mut client, socket) = split_client_from(&setup, "127.0.0.1", &server);
    expect_forwarded(&mut server, &socket);
    backend.join().unwrap();
    match expect_ended(&mut server, &socket, Duration::from_secs(5)) {
        Some(Error::General(_)) => {}
        other => panic!("{other:?}"),
    }
    let mut buf = vec![0; 65535];
    let len = socket.recv(&mut buf).unwrap();
    assert_eq!(
        client
            .read_datagram(&mut buf[..len], Duration::ZERO)
            .unwrap_err(),
        Error::AlertReceived(browntls_core::AlertDescription::InternalError)
    );
    assert_eq!(server.forwards(), 0);
}

#[test]
fn ech_split_needs_the_same_keys_in_the_local_configuration() {
    let setup = EchSetup::new(67);
    let other = EchSetup::new(68).keys;
    let mut server = setup.server();
    let route = |_: Option<&str>| None;
    let refused = server
        .set_ech_split(DtlsClientFacingAcceptor::new(other), Box::new(route))
        .unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    // Without a route, an offer that decrypts is dropped.
    server
        .set_ech_split(
            DtlsClientFacingAcceptor::new(setup.keys.clone()),
            Box::new(route),
        )
        .unwrap();
    let invalid = SplitLimits {
        max_forwards: 0,
        ..SplitLimits::default()
    };
    assert!(server.set_split_limits(invalid).is_err());
    let (_client, _socket) = split_client_from(&setup, "127.0.0.1", &server);
    assert!(split_event(&mut server, Duration::from_millis(200)).is_none());
    assert_eq!(server.forwards(), 0);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}
