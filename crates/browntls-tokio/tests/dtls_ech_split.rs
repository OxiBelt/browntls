//! Encrypted Client Hello split mode over DTLS 1.3 through the Tokio
//! client-facing server (`ech_split::dtls`): forwards relayed to a Tokio
//! back-end server with `ServerConfig::ech_backend`, local clients on the
//! low-level driver over their datagram pipe, and the limits.
#![cfg(all(feature = "dtls", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::dtls::{ClientConnection, Settings};
use browntls_core::ech::split::{DtlsClientFacingAcceptor, SplitLimits};
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::{ClientConfig, Error, HandshakeKind, ServerConfig, version};
use browntls_tokio::dtls::{Recv, ServerEvent, UdpClient, UdpServer};
use browntls_tokio::ech_split::dtls::{
    ClientFacingDriver, ClientFacingListener, Decided, Forward, QueueLimits,
};
use common::{Pki, localhost};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

const DEADLINE: Duration = Duration::from_secs(10);
const PUBLIC_NAME: &str = "public.example";

fn ech_keys(config_id: u8) -> Arc<EchServerConfig> {
    let key = EchServerKey::generate(config_id, PUBLIC_NAME, 32, ALL_SUPPORTED_SUITES).unwrap();
    Arc::new(EchServerConfig::new(vec![key]).unwrap())
}

fn cookies() -> Arc<dyn browntls_core::server::ProducesTickets> {
    Arc::new(
        browntls_core::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .unwrap(),
    )
}

/// The client-facing server's own configuration, in shared mode with
/// `keys`. Every name gets the `localhost` certificate.
fn local_config(pki: &Pki, keys: &Arc<EchServerConfig>) -> Arc<ServerConfig> {
    let mut config = pki.server_config(&version::TLS13);
    config.ech = Some(keys.clone());
    config.hello_retry_cookies = Some(cookies());
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// A back-end server for the inner name `localhost`.
fn backend_config(pki: &Pki) -> Arc<ServerConfig> {
    let mut config = pki.server_config(&version::TLS13);
    config.ech_backend = true;
    config.hello_retry_cookies = Some(cookies());
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

fn client_config(pki: &Pki, mode: Option<EchMode>) -> Arc<ClientConfig> {
    let mut config = pki.client_config(&version::TLS13);
    config.ech_mode = mode;
    Arc::new(config)
}

fn enabled(keys: &EchServerConfig) -> Option<EchMode> {
    Some(EchMode::Enable(
        EchConfig::new(keys.ech_config_list(), ALL_SUPPORTED_SUITES).unwrap(),
    ))
}

fn grease() -> Option<EchMode> {
    Some(EchMode::Grease(
        EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap(),
    ))
}

async fn front(
    pki: &Pki,
    keys: &Arc<EchServerConfig>,
    limits: SplitLimits,
) -> (ClientFacingListener, ClientFacingDriver, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (listener, driver) = ClientFacingListener::new(
        DtlsClientFacingAcceptor::new(keys.clone()),
        local_config(pki, keys),
        socket,
        Settings::default(),
        limits,
        QueueLimits::default(),
    )
    .unwrap();
    (listener, driver, addr)
}

async fn connected_socket(ip: &str, server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind((ip, 0)).await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

/// Sends a first ClientHello with an offer that decrypts, from `ip`.
async fn first_hello(pki: &Pki, keys: &EchServerConfig, ip: &str, front: SocketAddr) -> UdpSocket {
    let socket = connected_socket(ip, front).await;
    let mut client = ClientConnection::new(client_config(pki, enabled(keys)), localhost()).unwrap();
    let mut out = Vec::new();
    while client.write_datagram(&mut out, Duration::ZERO).unwrap() {
        socket.send(&out).await.unwrap();
        out.clear();
    }
    socket
}

async fn forward(listener: &mut ClientFacingListener, from: &UdpSocket) -> Forward {
    match timeout(DEADLINE, listener.accept()).await.unwrap().unwrap() {
        Decided::Forward(forward) => {
            assert_eq!(forward.peer_addr(), from.local_addr().unwrap());
            assert_eq!(forward.server_name(), Some("localhost"));
            assert_eq!(forward.ech_status(), EchStatus::Accepted);
            assert!(!format!("{forward:?}").contains("localhost"));
            forward
        }
        other => panic!("expected a forward, got {other:?}"),
    }
}

async fn nothing(listener: &mut ClientFacingListener) {
    let waited = timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(waited.is_err(), "{waited:?}");
}

/// A back-end socket toward a back-end server that never answers.
async fn silent_backend() -> (UdpSocket, UdpSocket) {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = connected_socket("127.0.0.1", silent.local_addr().unwrap()).await;
    (silent, socket)
}

#[tokio::test]
async fn a_forward_relays_to_a_tokio_backend_server() {
    let pki = Pki::new();
    let keys = ech_keys(51);
    let mut backend = UdpServer::new(
        backend_config(&pki),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    )
    .unwrap();
    backend.set_read_timeout(Some(DEADLINE));
    let backend_addr = backend.socket().local_addr().unwrap();
    // One forward at most: once validated, it is never evicted.
    let limits = SplitLimits {
        max_forwards: 1,
        max_unvalidated: 1,
        max_unvalidated_per_source: 1,
        idle_timeout: Duration::from_millis(300),
        ..SplitLimits::default()
    };
    let (mut listener, driver, front_addr) = front(&pki, &keys, limits).await;
    let socket = connected_socket("127.0.0.1", front_addr).await;
    let client_addr = socket.local_addr().unwrap();
    let mut client =
        UdpClient::new(client_config(&pki, enabled(&keys)), localhost(), socket).unwrap();
    client.set_timeout(Some(DEADLINE));
    let (connected, handshake_done) = tokio::sync::oneshot::channel();

    let (pki, keys) = (&pki, &keys);
    let serve = async move {
        let forward = match listener.accept().await.unwrap() {
            Decided::Forward(forward) => forward,
            other => panic!("{other:?}"),
        };
        assert_eq!(forward.peer_addr(), client_addr);
        assert_eq!(forward.server_name(), Some("localhost"));
        let socket = connected_socket("127.0.0.1", backend_addr).await;
        let started = Instant::now();
        let full = async {
            handshake_done.await.unwrap();
            let _other = first_hello(pki, keys, "127.0.0.2", front_addr).await;
            nothing(&mut listener).await;
        };
        let (relayed, ()) = tokio::join!(forward.relay(socket), full);
        relayed.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(300));
        // The driver ends once the listener and the forwards are gone.
        drop(listener);
    };
    let back = async {
        let ServerEvent::Connected(peer) = backend.next_event().await.unwrap() else {
            panic!("expected a handshake");
        };
        assert_ne!(peer, client_addr);
        let conn = backend.connection(peer).unwrap();
        assert_eq!(conn.ech_status(), EchStatus::Accepted);
        assert_eq!(conn.server_name(), Some("localhost"));
        assert_eq!(
            conn.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        let ServerEvent::Received(addr, data) = backend.next_event().await.unwrap() else {
            panic!("expected data");
        };
        assert_eq!((addr, &data[..]), (peer, &b"hidden"[..]));
        backend.send_to(b"back", peer).await.unwrap();
        loop {
            match backend.next_event().await.unwrap() {
                ServerEvent::Closed(addr) => break assert_eq!(addr, peer),
                ServerEvent::Received(..) => {}
                other => panic!("expected the close, got {other:?}"),
            }
        }
    };
    let talk = async {
        client.complete_handshake().await.unwrap();
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        connected.send(()).unwrap();
        client.send(b"hidden").await.unwrap();
        assert_eq!(client.recv(&mut [0; 8]).await.unwrap(), Recv::Data(4));
        client.close().await.unwrap();
    };
    let (run, (), (), ()) = timeout(DEADLINE, async {
        tokio::join!(driver.run(), serve, back, talk)
    })
    .await
    .unwrap();
    run.unwrap();
}

#[tokio::test]
async fn local_clients_run_on_their_pipe() {
    let pki = Pki::new();
    let keys = ech_keys(52);
    let (mut listener, driver, front_addr) = front(&pki, &keys, SplitLimits::default()).await;
    // GREASE completes as the public name; a stale configuration (whose
    // public name the certificate holds) gets the retry configurations.
    let key = EchServerKey::generate(53, "localhost", 32, ALL_SUPPORTED_SUITES).unwrap();
    let stale = EchServerConfig::new(vec![key]).unwrap();
    let greased = connected_socket("127.0.0.1", front_addr).await;
    let mut greased = UdpClient::new(client_config(&pki, grease()), localhost(), greased).unwrap();
    greased.set_timeout(Some(DEADLINE));
    let rejected = connected_socket("127.0.0.1", front_addr).await;
    let mut rejected =
        UdpClient::new(client_config(&pki, enabled(&stale)), localhost(), rejected).unwrap();
    rejected.set_timeout(Some(DEADLINE));

    let serve = async move {
        for _ in 0..2 {
            let local = match listener.accept().await.unwrap() {
                Decided::Local(local) => local,
                other => panic!("{other:?}"),
            };
            assert!(local.connection().is_handshaking());
            let peer = local.peer_addr();
            let origin = local.clock_origin();
            let mut driver = local.into_driver();
            assert_eq!(driver.clock_origin(), origin);
            assert_eq!(driver.get_ref().0.peer_addr(), peer);
            driver.set_timeout(Some(DEADLINE));
            tokio::spawn(async move {
                // The client with the stale configuration aborts.
                if driver.complete_handshake().await.is_err() {
                    return;
                }
                assert_eq!(driver.get_ref().1.ech_status(), EchStatus::Rejected);
                let data = driver.recv().await.unwrap().unwrap().to_vec();
                driver.send(&data).await.unwrap();
                let _ = driver.recv().await;
            });
        }
        drop(listener);
    };
    let talk = async {
        greased.complete_handshake().await.unwrap();
        assert_eq!(greased.connection().ech_status(), EchStatus::Grease);
        greased.send(b"public").await.unwrap();
        assert_eq!(greased.recv(&mut [0; 8]).await.unwrap(), Recv::Data(6));
        greased.close().await.unwrap();
        let error = rejected.complete_handshake().await.unwrap_err();
        let error = error.into_inner().unwrap().downcast::<Error>().unwrap();
        match *error {
            Error::RejectedEch(rejected) => {
                assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));
            }
            other => panic!("{other:?}"),
        }
    };
    let (run, (), ()) = timeout(DEADLINE, async { tokio::join!(driver.run(), serve, talk) })
        .await
        .unwrap();
    run.unwrap();
}

#[tokio::test]
async fn forwards_are_bounded_and_the_oldest_unvalidated_is_evicted() {
    let pki = Pki::new();
    let keys = ech_keys(54);
    let limits = SplitLimits {
        max_forwards: 3,
        max_unvalidated: 2,
        max_unvalidated_per_source: 1,
        ..SplitLimits::default()
    };
    let (mut listener, driver, front_addr) = front(&pki, &keys, limits).await;
    let test = async move {
        let c1 = first_hello(&pki, &keys, "127.0.0.1", front_addr).await;
        let f1 = forward(&mut listener, &c1).await;
        // One unvalidated forward per source.
        let _c2 = first_hello(&pki, &keys, "127.0.0.1", front_addr).await;
        nothing(&mut listener).await;
        let c3 = first_hello(&pki, &keys, "127.0.0.2", front_addr).await;
        let f3 = forward(&mut listener, &c3).await;
        // A third unvalidated forward replaces the oldest, whose relay
        // ends.
        let c4 = first_hello(&pki, &keys, "127.0.0.3", front_addr).await;
        let f4 = forward(&mut listener, &c4).await;
        let (_silent, socket) = silent_backend().await;
        let aborted = timeout(DEADLINE, f1.relay(socket)).await.unwrap();
        assert_eq!(
            aborted.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );

        // Cancelling a relay drops its forward: the address is new again.
        let (silent, socket) = silent_backend().await;
        assert!(
            timeout(Duration::from_millis(100), f4.relay(socket))
                .await
                .is_err()
        );
        let mut buf = [0; 2048];
        let len = silent.recv(&mut buf).await.unwrap();
        assert!(len > 0, "the inner ClientHello was sent");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let c4 = first_hello(&pki, &keys, "127.0.0.3", front_addr).await;
        let f4 = forward(&mut listener, &c4).await;
        drop((f3, f4, listener));
    };
    let (run, ()) = timeout(DEADLINE, async { tokio::join!(driver.run(), test) })
        .await
        .unwrap();
    run.unwrap();
}

#[tokio::test]
async fn forwards_beyond_the_total_replace_unvalidated_ones_which_time_out() {
    let pki = Pki::new();
    let keys = ech_keys(55);
    let limits = SplitLimits {
        max_forwards: 2,
        max_unvalidated: 2,
        max_unvalidated_per_source: 2,
        unvalidated_timeout: Duration::from_millis(200),
        ..SplitLimits::default()
    };
    let (mut listener, driver, front_addr) = front(&pki, &keys, limits).await;
    let test = async move {
        let c1 = first_hello(&pki, &keys, "127.0.0.1", front_addr).await;
        let f1 = forward(&mut listener, &c1).await;
        let c2 = first_hello(&pki, &keys, "127.0.0.1", front_addr).await;
        let f2 = forward(&mut listener, &c2).await;
        // Over the total, the oldest unvalidated forward makes room.
        let c3 = first_hello(&pki, &keys, "127.0.0.2", front_addr).await;
        let f3 = forward(&mut listener, &c3).await;
        let (_silent, socket) = silent_backend().await;
        let aborted = timeout(DEADLINE, f1.relay(socket)).await.unwrap();
        assert_eq!(
            aborted.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        let (_silent, socket) = silent_backend().await;
        let started = Instant::now();
        let timed_out = timeout(DEADLINE, f2.relay(socket)).await.unwrap();
        assert_eq!(timed_out.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1));
        // A back-end socket must be connected.
        let unconnected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let refused = f3.relay(unconnected).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        // The driver ends even with a forward that never relayed.
        let c4 = first_hello(&pki, &keys, "127.0.0.3", front_addr).await;
        let f4 = forward(&mut listener, &c4).await;
        drop((f4, listener));
    };
    let (run, ()) = timeout(DEADLINE, async { tokio::join!(driver.run(), test) })
        .await
        .unwrap();
    run.unwrap();
}

#[tokio::test]
async fn the_listener_checks_its_configuration() {
    let pki = Pki::new();
    let keys = ech_keys(56);
    let other = ech_keys(57);
    let socket = || async { UdpSocket::bind("127.0.0.1:0").await.unwrap() };
    let new = |keys: &Arc<EchServerConfig>, socket, limits, queues| {
        ClientFacingListener::new(
            DtlsClientFacingAcceptor::new(keys.clone()),
            local_config(&pki, &other),
            socket,
            Settings::default(),
            limits,
            queues,
        )
    };
    let refused = new(
        &keys,
        socket().await,
        SplitLimits::default(),
        QueueLimits::default(),
    );
    assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let limits = SplitLimits {
        max_forwards: 0,
        ..SplitLimits::default()
    };
    let refused = new(&other, socket().await, limits, QueueLimits::default());
    assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    // A client's queue holds at least one transmission burst of ten
    // datagrams: a smaller one would drop part of every flight.
    for peer_queue in [0, 9] {
        let queues = QueueLimits {
            peer_queue,
            ..QueueLimits::default()
        };
        assert!(queues.validate().is_err());
        let refused = new(&other, socket().await, SplitLimits::default(), queues);
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
    let smallest = QueueLimits {
        peer_queue: 10,
        ..QueueLimits::default()
    };
    assert_eq!(smallest.validate().unwrap(), smallest);
    assert!(new(&other, socket().await, SplitLimits::default(), smallest).is_ok());
    // An accept queue a Tokio channel could not hold.
    let queues = QueueLimits {
        accept_queue: usize::MAX,
        ..QueueLimits::default()
    };
    assert!(queues.validate().is_err());
    let refused = new(&other, socket().await, SplitLimits::default(), queues);
    assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let largest = QueueLimits {
        max_local: 65_536,
        accept_queue: 65_536 + 4096,
        ..QueueLimits::default()
    };
    assert_eq!(largest.validate().unwrap(), largest);
    let (mut listener, driver) = new(
        &other,
        socket().await,
        SplitLimits::default(),
        QueueLimits::default(),
    )
    .unwrap();
    assert!(format!("{listener:?} {driver:?}").contains("ClientFacing"));
    // The driver is gone: accepting and taking another acceptor fail.
    drop(driver);
    let gone = listener
        .set_acceptor(DtlsClientFacingAcceptor::new(other.clone()))
        .unwrap_err();
    assert_eq!(gone.kind(), io::ErrorKind::BrokenPipe);
    let gone = listener.accept().await.unwrap_err();
    assert_eq!(gone.kind(), io::ErrorKind::BrokenPipe);
}

/// A client that moves to another address under a spare connection ID of
/// the back-end server keeps its forward: the client-facing server finds it
/// by that ID's route, and the back-end server validates the new path
/// through the forward's new socket (RFC 9853).
#[tokio::test]
async fn a_forward_follows_its_client_to_a_new_address() {
    follow_a_client_to_a_new_address(52, KeyChange::None).await;
}

/// The same when the back-end server changes routing keys before the
/// client connects, and the listener takes an acceptor holding both
/// first: the client's IDs carry the new key's ID, which only that
/// acceptor reads.
#[tokio::test]
async fn a_forward_follows_its_client_under_a_new_key() {
    follow_a_client_to_a_new_address(60, KeyChange::BeforeConnecting).await;
}

/// The same when the back-end server changes routing keys once the client
/// is connected (its connection keeps issuing under the old key), and the
/// listener takes an acceptor holding both while the forward relays.
#[tokio::test]
async fn a_forward_follows_its_client_after_a_key_change() {
    follow_a_client_to_a_new_address(58, KeyChange::WhileConnected).await;
}

/// When the routing keys change around a move.
#[derive(Clone, Copy, PartialEq)]
enum KeyChange {
    None,
    /// Before the client connects: its IDs carry the new key's ID.
    BeforeConnecting,
    /// Once the client is connected: its IDs keep the old key's ID.
    WhileConnected,
}

async fn follow_a_client_to_a_new_address(seed: u8, change: KeyChange) {
    use browntls_core::dtls::{ConnectionIdPolicy, ConnectionIdRoutingKey, ConnectionIdUsage};

    let pki = Pki::new();
    let keys = ech_keys(seed);
    let provider = browntls_core::crypto::native::default_provider();
    let key = ConnectionIdRoutingKey::new(&[0x33; 32], &provider).unwrap();
    let new = ConnectionIdRoutingKey::new(&[0x35; 32], &provider)
        .unwrap()
        .with_key_id(1)
        .unwrap();
    let backend_settings = Settings::default()
        .with_return_routability_checks(
            ConnectionIdPolicy::new(ConnectionIdRoutingKey::CID_LEN, true).unwrap(),
        )
        .with_connection_id_routing(key.clone());
    let mut backend = UdpServer::new_with_settings(
        backend_config(&pki),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        backend_settings,
    )
    .unwrap();
    backend.set_read_timeout(Some(DEADLINE));
    let backend_addr = backend.socket().local_addr().unwrap();
    let limits = SplitLimits {
        idle_timeout: Duration::from_millis(500),
        ..SplitLimits::default()
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let front_addr = socket.local_addr().unwrap();
    let (mut listener, driver) = ClientFacingListener::new(
        DtlsClientFacingAcceptor::new(keys.clone()).with_connection_id_routing(key.clone()),
        local_config(&pki, &keys),
        socket,
        Settings::default(),
        limits,
        QueueLimits::default(),
    )
    .unwrap();
    if change != KeyChange::None {
        // Another ECH configuration list is refused.
        let other = DtlsClientFacingAcceptor::new(ech_keys(seed + 1));
        let err = listener.set_acceptor(other).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    let both = DtlsClientFacingAcceptor::new(keys.clone())
        .with_connection_id_routing(key.clone())
        .with_connection_id_routing(new.clone());
    let mut both = Some(both);
    if change == KeyChange::BeforeConnecting {
        listener.set_acceptor(both.take().unwrap()).unwrap();
        backend.set_connection_id_routing(new.clone()).unwrap();
    }
    let socket = connected_socket("127.0.0.1", front_addr).await;
    let client_addr = socket.local_addr().unwrap();
    let settings = Settings::default()
        .with_return_routability_checks(ConnectionIdPolicy::new(8, true).unwrap());
    let mut client = UdpClient::new_with_settings(
        client_config(&pki, enabled(&keys)),
        localhost(),
        socket,
        settings,
    )
    .unwrap();
    client.set_timeout(Some(DEADLINE));

    let serve = async move {
        let forward = match listener.accept().await.unwrap() {
            Decided::Forward(forward) => forward,
            other => panic!("{other:?}"),
        };
        assert_eq!(forward.peer_addr(), client_addr);
        if let Some(both) = both {
            listener.set_acceptor(both).unwrap();
        }
        let socket = connected_socket("127.0.0.1", backend_addr).await;
        forward.relay(socket).await.unwrap();
        drop(listener);
    };
    let back = async {
        let ServerEvent::Connected(peer) = backend.next_event().await.unwrap() else {
            panic!("expected a handshake");
        };
        if change == KeyChange::WhileConnected {
            backend.set_connection_id_routing(new.clone()).unwrap();
        }
        let first = backend.peer_addr(peer).unwrap();
        assert!(
            backend
                .connection(peer)
                .unwrap()
                .return_routability_checks_negotiated()
        );
        let mut moved = None;
        loop {
            match backend.next_event().await.unwrap() {
                ServerEvent::Received(addr, data) => {
                    assert_eq!(addr, peer);
                    backend.send_to(&data, peer).await.unwrap();
                }
                ServerEvent::PeerAddressChanged(addr, to) => {
                    assert_eq!(addr, peer);
                    moved = Some(to);
                }
                ServerEvent::Closed(addr) => break assert_eq!(addr, peer),
                other => panic!("unexpected {other:?}"),
            }
        }
        // The forward's new socket, neither its first nor the client's.
        let moved = moved.expect("the back-end server saw no new path");
        assert_ne!(moved, first);
        assert_ne!(moved, client_addr);
    };
    let talk = async {
        client.complete_handshake().await.unwrap();
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        client.request_connection_ids(2).await.unwrap();
        client
            .issue_connection_ids(2, ConnectionIdUsage::Spare)
            .await
            .unwrap();
        let mut buf = [0; 16];
        while client.connection().spare_outbound_connection_ids() == 0 {
            client.send(b"before").await.unwrap();
            assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(6));
        }
        let old_id = client
            .connection()
            .outbound_connection_id()
            .unwrap()
            .to_vec();
        let replacement = connected_socket("127.0.0.1", front_addr).await;
        drop(client.replace_socket(replacement).unwrap());
        // A spare ID the client-facing server never saw, under the key
        // the connection began with.
        let id = client.connection().outbound_connection_id().unwrap();
        assert_ne!(id, old_id);
        let (under, not_under) = match change {
            KeyChange::BeforeConnecting => (&new, &key),
            _ => (&key, &new),
        };
        assert!(under.route_of(id).is_some());
        assert!(not_under.route_of(id).is_none());
        loop {
            client.send(b"after").await.unwrap();
            match timeout(Duration::from_millis(250), client.recv(&mut buf)).await {
                Ok(Ok(Recv::Data(5))) if &buf[..5] == b"after" => break,
                Ok(Ok(Recv::Data(6))) => assert_eq!(&buf[..6], b"before"),
                Ok(other) => panic!("{other:?}"),
                Err(_) => {}
            }
        }
        client.close().await.unwrap();
    };
    let (run, (), (), ()) = timeout(Duration::from_secs(20), async {
        tokio::join!(driver.run(), serve, back, talk)
    })
    .await
    .unwrap();
    run.unwrap();
}

/// Datagrams that copy a forward's connection ID from another address
/// move nothing: the back-end server never answers them, nothing reaches
/// that address, and a handshake from there right after one is a new
/// client's.
#[tokio::test]
async fn copied_connection_ids_move_nothing_and_hold_no_address() {
    use browntls_core::dtls::{ConnectionIdPolicy, ConnectionIdRoutingKey};

    let pki = Pki::new();
    let keys = ech_keys(53);
    let provider = browntls_core::crypto::native::default_provider();
    let key = ConnectionIdRoutingKey::new(&[0x34; 32], &provider).unwrap();
    let backend_settings = Settings::default()
        .with_return_routability_checks(
            ConnectionIdPolicy::new(ConnectionIdRoutingKey::CID_LEN, true).unwrap(),
        )
        .with_connection_id_routing(key.clone());
    let mut backend = UdpServer::new_with_settings(
        backend_config(&pki),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        backend_settings,
    )
    .unwrap();
    backend.set_read_timeout(Some(DEADLINE));
    let backend_addr = backend.socket().local_addr().unwrap();
    let limits = SplitLimits {
        unvalidated_timeout: Duration::from_millis(500),
        idle_timeout: Duration::from_secs(2),
        // Copies come back to back: no per-forward interval in between.
        path_interval: Duration::ZERO,
        ..SplitLimits::default()
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let front_addr = socket.local_addr().unwrap();
    let (mut listener, driver) = ClientFacingListener::new(
        DtlsClientFacingAcceptor::new(keys.clone()).with_connection_id_routing(key.clone()),
        local_config(&pki, &keys),
        socket,
        Settings::default(),
        limits,
        QueueLimits::default(),
    )
    .unwrap();
    let new_client = |socket| {
        let settings = Settings::default()
            .with_return_routability_checks(ConnectionIdPolicy::new(8, true).unwrap());
        let mut client = UdpClient::new_with_settings(
            client_config(&pki, enabled(&keys)),
            localhost(),
            socket,
            settings,
        )
        .unwrap();
        client.set_timeout(Some(DEADLINE));
        client
    };
    let socket = connected_socket("127.0.0.1", front_addr).await;
    let client_addr = socket.local_addr().unwrap();
    let mut client = new_client(socket);
    let spoof = connected_socket("127.0.0.1", front_addr).await;
    let spoof_addr = spoof.local_addr().unwrap();

    let serve = async move {
        let mut relays = Vec::new();
        let mut peers = Vec::new();
        for _ in 0..2 {
            let forward = match listener.accept().await.unwrap() {
                Decided::Forward(forward) => forward,
                other => panic!("{other:?}"),
            };
            peers.push(forward.peer_addr());
            let socket = connected_socket("127.0.0.1", backend_addr).await;
            relays.push(tokio::spawn(forward.relay(socket)));
        }
        for relay in relays {
            relay.await.unwrap().unwrap();
        }
        drop(listener);
        peers
    };
    let back = async {
        let mut closed = 0;
        while closed < 2 {
            match backend.next_event().await.unwrap() {
                ServerEvent::Connected(_) => {}
                ServerEvent::Received(peer, data) => {
                    backend.send_to(&data, peer).await.unwrap();
                }
                ServerEvent::Closed(_) => closed += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
    };
    let talk = async {
        let mut buf = [0; 256];
        client.complete_handshake().await.unwrap();
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        client.send(b"one").await.unwrap();
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(3));
        let id = client
            .connection()
            .outbound_connection_id()
            .unwrap()
            .to_vec();
        assert!(key.route_of(&id).is_some());
        // A record under that ID that no one can authenticate.
        let mut forged = vec![0x3c];
        forged.extend_from_slice(&id);
        forged.extend_from_slice(&[0, 7, 0, 24]);
        forged.extend_from_slice(&[0xa5; 24]);
        spoof.send(&forged).await.unwrap();
        spoof.send(&forged).await.unwrap();
        assert!(
            timeout(Duration::from_millis(1500), spoof.recv(&mut buf))
                .await
                .is_err()
        );
        client.send(b"two").await.unwrap();
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(3));
        // Right before a handshake from that address.
        spoof.send(&forged).await.unwrap();
        let mut second = new_client(spoof);
        second.complete_handshake().await.unwrap();
        assert_eq!(second.connection().ech_status(), EchStatus::Accepted);
        second.send(b"three").await.unwrap();
        assert_eq!(second.recv(&mut buf).await.unwrap(), Recv::Data(5));
        client.send(b"four").await.unwrap();
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(4));
        second.close().await.unwrap();
        client.close().await.unwrap();
    };
    let (run, peers, (), ()) = timeout(Duration::from_secs(20), async {
        tokio::join!(driver.run(), serve, back, talk)
    })
    .await
    .unwrap();
    run.unwrap();
    assert_eq!(peers, [client_addr, spoof_addr]);
}

/// A forward opens at most one path per `SplitLimits::path_interval`: after
/// a copy of the client's connection ID from another address opened one,
/// the client's own move gets no path within the interval, while its first
/// address still works.
#[tokio::test]
async fn a_forward_opens_one_path_per_interval() {
    use browntls_core::dtls::{ConnectionIdPolicy, ConnectionIdRoutingKey, ConnectionIdUsage};

    let pki = Pki::new();
    let keys = ech_keys(59);
    let provider = browntls_core::crypto::native::default_provider();
    let key = ConnectionIdRoutingKey::new(&[0x36; 32], &provider).unwrap();
    let backend_settings = Settings::default()
        .with_return_routability_checks(
            ConnectionIdPolicy::new(ConnectionIdRoutingKey::CID_LEN, true).unwrap(),
        )
        .with_connection_id_routing(key.clone());
    let mut backend = UdpServer::new_with_settings(
        backend_config(&pki),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        backend_settings,
    )
    .unwrap();
    backend.set_read_timeout(Some(DEADLINE));
    let backend_addr = backend.socket().local_addr().unwrap();
    let limits = SplitLimits {
        idle_timeout: Duration::from_secs(5),
        path_interval: Duration::from_secs(86_400),
        ..SplitLimits::default()
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let front_addr = socket.local_addr().unwrap();
    let (mut listener, driver) = ClientFacingListener::new(
        DtlsClientFacingAcceptor::new(keys.clone()).with_connection_id_routing(key),
        local_config(&pki, &keys),
        socket,
        Settings::default(),
        limits,
        QueueLimits::default(),
    )
    .unwrap();
    let settings = Settings::default()
        .with_return_routability_checks(ConnectionIdPolicy::new(8, true).unwrap());
    let mut client = UdpClient::new_with_settings(
        client_config(&pki, enabled(&keys)),
        localhost(),
        connected_socket("127.0.0.1", front_addr).await,
        settings,
    )
    .unwrap();
    client.set_timeout(Some(DEADLINE));
    let spoof = connected_socket("127.0.0.1", front_addr).await;
    let moved = connected_socket("127.0.0.1", front_addr).await;

    let serve = async move {
        let forward = match listener.accept().await.unwrap() {
            Decided::Forward(forward) => forward,
            other => panic!("{other:?}"),
        };
        let socket = connected_socket("127.0.0.1", backend_addr).await;
        forward.relay(socket).await.unwrap();
        drop(listener);
    };
    let back = async {
        loop {
            match backend.next_event().await.unwrap() {
                ServerEvent::Received(peer, data) => {
                    backend.send_to(&data, peer).await.unwrap();
                }
                ServerEvent::Closed(_) => break,
                _ => {}
            }
        }
    };
    let talk = async {
        client.complete_handshake().await.unwrap();
        client.request_connection_ids(2).await.unwrap();
        client
            .issue_connection_ids(2, ConnectionIdUsage::Spare)
            .await
            .unwrap();
        let mut buf = [0; 16];
        while client.connection().spare_outbound_connection_ids() == 0 {
            client.send(b"before").await.unwrap();
            assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(6));
        }
        // A copy from another address takes the forward's path for the day.
        let id = client.connection().outbound_connection_id().unwrap();
        let mut forged = vec![0x3c];
        forged.extend_from_slice(id);
        forged.extend_from_slice(&[0, 7, 0, 24]);
        forged.extend_from_slice(&[0xa5; 24]);
        spoof.send(&forged).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let first = client.replace_socket(moved).unwrap();
        for _ in 0..6 {
            client.send(b"after").await.unwrap();
            let got = timeout(Duration::from_millis(250), client.recv(&mut buf)).await;
            assert!(got.is_err(), "{got:?}");
        }
        // The first address still reaches the back-end server.
        drop(client.replace_socket(first).unwrap());
        loop {
            client.send(b"back").await.unwrap();
            if let Ok(Ok(Recv::Data(4))) =
                timeout(Duration::from_millis(250), client.recv(&mut buf)).await
                && &buf[..4] == b"back"
            {
                break;
            }
        }
        client.close().await.unwrap();
    };
    let (run, (), (), ()) = timeout(Duration::from_secs(20), async {
        tokio::join!(driver.run(), serve, back, talk)
    })
    .await
    .unwrap();
    run.unwrap();
}
