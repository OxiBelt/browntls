//! Encrypted Client Hello (RFC 9849) through the Tokio DTLS event server
//! and session listener: an accepted offer's connection is kept from the
//! first ClientHello on, under its own small bound, apart from pending
//! handshakes; rejected and GREASE offers stay stateless.
#![cfg(all(feature = "dtls", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::dtls::ClientConnection;
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::{AlertDescription, ClientConfig, Error, HandshakeKind, ServerConfig, version};
use browntls_tokio::dtls::{
    Recv, ServerEvent, SessionDriver, SessionLimits, UdpClient, UdpListener, UdpServer,
};
use common::{Pki, localhost};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(10);
/// How long the server is polled to read what waits on its socket.
const PUMP: Duration = Duration::from_millis(20);
const PUBLIC_NAME: &str = "public.example";

fn ech_keys(config_id: u8) -> Arc<EchServerConfig> {
    let key = EchServerKey::generate(config_id, PUBLIC_NAME, 32, ALL_SUPPORTED_SUITES).unwrap();
    Arc::new(EchServerConfig::new(vec![key]).unwrap())
}

/// A cookie-sealing server with `keys`. The inner name is `localhost`,
/// whose certificate the server presents whatever the client names.
fn server_config(pki: &Pki, keys: &Arc<EchServerConfig>) -> Arc<ServerConfig> {
    let mut config = pki.server_config(&version::TLS13);
    config.ech = Some(keys.clone());
    config.hello_retry_cookies = Some(Arc::new(
        browntls_core::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .unwrap(),
    ));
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

async fn server(config: Arc<ServerConfig>) -> UdpServer {
    UdpServer::new(config, UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap()
}

async fn connected_socket(server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

/// A low-level client to `localhost` on its own socket.
async fn peer(config: Arc<ClientConfig>, server: &UdpServer) -> (ClientConnection, UdpSocket) {
    let socket = connected_socket(server.socket().local_addr().unwrap()).await;
    (ClientConnection::new(config, localhost()).unwrap(), socket)
}

/// Polls the server for a moment, in which it runs its timers first and
/// reads what waits on its socket, expecting no event.
async fn pump(server: &mut UdpServer) {
    server.set_read_timeout(Some(PUMP));
    match server.next_event().await {
        Err(err) => assert_eq!(err.kind(), io::ErrorKind::TimedOut),
        Ok(event) => panic!("unexpected {event:?}"),
    }
}

async fn send_all(client: &mut ClientConnection, socket: &UdpSocket) {
    let mut out = Vec::new();
    while client.write_datagram(&mut out, Duration::ZERO).unwrap() {
        socket.send(&out).await.unwrap();
        out.clear();
    }
}

async fn recv(socket: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0; 65535];
    let len = timeout(DEADLINE, socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf.truncate(len);
    buf
}

/// Reads the server's next datagram into the client.
async fn client_reads(client: &mut ClientConnection, socket: &UdpSocket) -> Result<(), Error> {
    let mut buf = recv(socket).await;
    client.read_datagram(&mut buf, Duration::ZERO).map(|_| ())
}

/// Runs `client` while the server, which sends one datagram per peer and
/// pass, runs too, expecting no event. Cancelling `next_event` keeps the
/// server's state.
async fn alongside<T>(server: &mut UdpServer, client: impl Future<Output = T>) -> T {
    server.set_read_timeout(None);
    let mut client = pin!(client);
    let mut event = pin!(server.next_event());
    poll_fn(|cx| {
        if let Poll::Ready(result) = client.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if let Poll::Ready(event) = event.as_mut().poll(cx) {
            panic!("unexpected {event:?}");
        }
        Poll::Pending
    })
    .await
}

/// Sends what the client queued and reads the server's first answer
/// once the server has processed it.
async fn exchange(
    server: &mut UdpServer,
    client: &mut ClientConnection,
    socket: &UdpSocket,
) -> Result<(), Error> {
    send_all(client, socket).await;
    alongside(server, client_reads(client, socket)).await
}

/// Completes the handshake of a client whose second ClientHello the
/// server has processed, and returns the address the server reported.
async fn finish(
    server: &mut UdpServer,
    client: &mut ClientConnection,
    socket: &UdpSocket,
) -> SocketAddr {
    alongside(server, async {
        while client.is_handshaking() {
            client_reads(client, socket).await.unwrap();
        }
    })
    .await;
    send_all(client, socket).await;
    server.set_read_timeout(Some(DEADLINE));
    match server.next_event().await.unwrap() {
        ServerEvent::Connected(peer) => peer,
        other => panic!("expected the handshake, got {other:?}"),
    }
}

fn counts(server: &UdpServer) -> (usize, usize) {
    (server.handshakes(), server.ech_retries())
}

async fn bounded(test: impl Future<Output = ()>) {
    timeout(Duration::from_secs(30), test).await.unwrap();
}

#[tokio::test]
async fn an_ech_handshake_completes_through_the_event_server() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(31);
        let mut server = server(server_config(&pki, &keys)).await;
        server.set_read_timeout(Some(DEADLINE));
        let socket = connected_socket(server.socket().local_addr().unwrap()).await;
        let peer = socket.local_addr().unwrap();
        let mut client =
            UdpClient::new(client_config(&pki, enabled(&keys)), localhost(), socket).unwrap();
        client.set_timeout(Some(DEADLINE));
        let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
        handshake.unwrap();
        assert!(matches!(event.unwrap(), ServerEvent::Connected(addr) if addr == peer));
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        let conn = server.connection(peer).unwrap();
        assert_eq!(conn.ech_status(), EchStatus::Accepted);
        // The outer ClientHello named the public name.
        assert_eq!(conn.server_name(), Some("localhost"));
        assert_eq!(
            conn.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!(counts(&server), (0, 0));
        client.send(b"hidden").await.unwrap();
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Received(addr, data) if addr == peer && data == b"hidden"
        ));
        server.send_to(b"back", peer).await.unwrap();
        assert_eq!(client.recv(&mut [0; 8]).await.unwrap(), Recv::Data(4));
    })
    .await;
}

#[tokio::test]
async fn ech_retries_are_bounded_apart_from_pending_handshakes() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(32);
        let mut server = server(server_config(&pki, &keys)).await;
        server.set_max_handshakes(2);
        server.set_max_ech_retries(0);
        server.set_max_ech_retries(3);

        // A pending handshake without ECH, past its cookie exchange.
        let (mut plain, plain_socket) = peer(client_config(&pki, None), &server).await;
        exchange(&mut server, &mut plain, &plain_socket)
            .await
            .unwrap();
        assert_eq!(counts(&server), (0, 0));
        exchange(&mut server, &mut plain, &plain_socket)
            .await
            .unwrap();
        assert_eq!(counts(&server), (1, 0));

        // A flood of first ClientHellos whose ECH offers are accepted.
        let mut flood = Vec::new();
        for n in 0..8 {
            let (mut client, socket) = peer(client_config(&pki, enabled(&keys)), &server).await;
            exchange(&mut server, &mut client, &socket).await.unwrap();
            assert_eq!(counts(&server), (1, (n + 1).min(3)), "flood {n}");
            flood.push((client, socket));
        }

        // The pending handshake was not evicted.
        let peer = finish(&mut server, &mut plain, &plain_socket).await;
        assert_eq!(peer, plain_socket.local_addr().unwrap());
        assert_eq!(
            server.connection(peer).unwrap().ech_status(),
            EchStatus::NotOffered
        );
        assert_eq!(counts(&server), (0, 3));

        // An evicted retry's second ClientHello finds nothing; the
        // acceptor refuses its cookie (RFC 9147 §5.1), and the server
        // sends that alert.
        let (evicted, socket) = &mut flood[0];
        send_all(evicted, socket).await;
        pump(&mut server).await;
        assert_eq!(counts(&server), (0, 3));
        assert_eq!(
            client_reads(evicted, socket).await,
            Err(Error::AlertReceived(AlertDescription::IllegalParameter))
        );

        // Kept retries become pending handshakes; at the handshake limit
        // the last replaces the oldest.
        for (n, (client, socket)) in flood.iter_mut().skip(5).enumerate() {
            exchange(&mut server, client, socket).await.unwrap();
            assert_eq!(counts(&server), ((n + 1).min(2), 2 - n));
        }
        let (client, socket) = flood.last_mut().unwrap();
        let peer = finish(&mut server, client, socket).await;
        let conn = server.connection(peer).unwrap();
        assert_eq!(conn.ech_status(), EchStatus::Accepted);
        assert_eq!(conn.server_name(), Some("localhost"));
        assert_eq!(client.ech_status(), EchStatus::Accepted);
        assert_eq!(counts(&server), (1, 0));

        // A lowered limit evicts the oldest retries at once.
        for _ in 0..3 {
            let (mut client, socket) = peer_pair(&pki, &keys, &server).await;
            exchange(&mut server, &mut client, &socket).await.unwrap();
        }
        assert_eq!(counts(&server), (1, 3));
        server.set_max_ech_retries(1);
        assert_eq!(counts(&server), (1, 1));
        let (_, remaining) = &flood[6];
        assert!(server.remove(remaining.local_addr().unwrap()).is_some());
        assert_eq!(counts(&server), (0, 1));
    })
    .await;
}

/// Discards what waits on `socket`, such as the acknowledgment of a
/// finished handshake, which is for nobody who reads there next.
async fn drain(socket: &UdpSocket) {
    let mut buf = vec![0; 65535];
    while timeout(Duration::from_millis(100), socket.recv(&mut buf))
        .await
        .is_ok()
    {}
}

#[tokio::test]
async fn unverified_ech_restarts_do_not_displace_one_another() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(37);
        let mut server = server(server_config(&pki, &keys)).await;
        let config = client_config(&pki, enabled(&keys));
        let (mut first, socket) = peer(config.clone(), &server).await;
        exchange(&mut server, &mut first, &socket).await.unwrap();
        exchange(&mut server, &mut first, &socket).await.unwrap();
        let peer = finish(&mut server, &mut first, &socket).await;
        drain(&socket).await;
        let new = || ClientConnection::new(config.clone(), localhost()).unwrap();

        // Anyone with the public ECH configuration can forge a first
        // ClientHello from the client's address, before and after the
        // restarted client's own: each keeps an unverified connection,
        // under its own random.
        exchange(&mut server, &mut new(), &socket).await.unwrap();
        assert_eq!(counts(&server), (0, 1));
        let mut restarted = new();
        exchange(&mut server, &mut restarted, &socket)
            .await
            .unwrap();
        assert_eq!(counts(&server), (0, 2));
        exchange(&mut server, &mut new(), &socket).await.unwrap();
        assert_eq!(counts(&server), (0, 3));

        // The client's second ClientHello verifies the address; the
        // unverified ones go, and its handshake replaces the association.
        exchange(&mut server, &mut restarted, &socket)
            .await
            .unwrap();
        assert_eq!(counts(&server), (0, 0));
        alongside(&mut server, async {
            while restarted.is_handshaking() {
                client_reads(&mut restarted, &socket).await.unwrap();
            }
        })
        .await;
        send_all(&mut restarted, &socket).await;
        server.set_read_timeout(Some(DEADLINE));
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Failed(addr, _) if addr == peer
        ));
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Connected(addr) if addr == peer
        ));
        assert_eq!(restarted.ech_status(), EchStatus::Accepted);
        assert_eq!(counts(&server), (0, 0));
    })
    .await;
}

/// An unprotected record holding one ClientHello fragment: `part` at
/// `offset` of message `message_seq`, whose body is `length` bytes.
fn hello_fragment(
    record_seq: u64,
    message_seq: u16,
    length: usize,
    offset: usize,
    part: &[u8],
) -> Vec<u8> {
    let mut out = vec![22, 0xfe, 0xfd, 0, 0];
    out.extend_from_slice(&record_seq.to_be_bytes()[2..]);
    out.extend_from_slice(&(12 + part.len() as u16).to_be_bytes());
    out.push(1);
    out.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&message_seq.to_be_bytes());
    out.extend_from_slice(&(offset as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&(part.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(part);
    out
}

#[tokio::test]
async fn a_restarts_later_hello_fragments_reach_only_its_own_handshake() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(39);
        let mut server = server(server_config(&pki, &keys)).await;
        let config = client_config(&pki, enabled(&keys));
        let (mut first, socket) = peer(config.clone(), &server).await;
        exchange(&mut server, &mut first, &socket).await.unwrap();
        exchange(&mut server, &mut first, &socket).await.unwrap();
        let peer = finish(&mut server, &mut first, &socket).await;
        drain(&socket).await;
        let new = || ClientConnection::new(config.clone(), localhost()).unwrap();

        // A forged unverified restart, and the client's own.
        let mut forged_hello = Vec::new();
        assert!(
            new()
                .write_datagram(&mut forged_hello, Duration::ZERO)
                .unwrap()
        );
        socket.send(&forged_hello).await.unwrap();
        pump(&mut server).await;
        drain(&socket).await;
        let mut restarted = new();
        exchange(&mut server, &mut restarted, &socket)
            .await
            .unwrap();
        assert_eq!(counts(&server), (0, 2));

        // A forged later fragment of the second ClientHello, with a length
        // of its own, starts no message anywhere.
        let forged = hello_fragment(70, 1, 5000, 60, &[0; 10]);
        socket.send(&forged).await.unwrap();
        pump(&mut server).await;
        // The client's second ClientHello, with its Encrypted Client Hello,
        // takes two fragments. Between them, the forged handshake reads its
        // ClientHello again, which makes it the latest to read, and another
        // forged fragment arrives.
        let mut hellos = Vec::new();
        let mut out = Vec::new();
        while restarted.write_datagram(&mut out, Duration::ZERO).unwrap() {
            hellos.push(std::mem::take(&mut out));
        }
        let [head, tail] = &hellos[..] else {
            panic!("{} datagrams", hellos.len());
        };
        socket.send(head).await.unwrap();
        pump(&mut server).await;
        socket.send(&forged_hello).await.unwrap();
        pump(&mut server).await;
        drain(&socket).await;
        let forged = hello_fragment(71, 1, 5000, 60, &[0; 10]);
        socket.send(&forged).await.unwrap();
        pump(&mut server).await;
        socket.send(tail).await.unwrap();
        pump(&mut server).await;
        assert_eq!(counts(&server), (0, 0));

        alongside(&mut server, async {
            while restarted.is_handshaking() {
                client_reads(&mut restarted, &socket).await.unwrap();
            }
        })
        .await;
        send_all(&mut restarted, &socket).await;
        server.set_read_timeout(Some(DEADLINE));
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Failed(addr, _) if addr == peer
        ));
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Connected(addr) if addr == peer
        ));
        assert_eq!(restarted.ech_status(), EchStatus::Accepted);
    })
    .await;
}

#[tokio::test]
async fn an_attackers_matching_partial_hello_does_not_take_a_restarts_fragments() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(40);
        let mut server = server(server_config(&pki, &keys)).await;
        let config = client_config(&pki, enabled(&keys));
        let (mut first, socket) = peer(config.clone(), &server).await;
        exchange(&mut server, &mut first, &socket).await.unwrap();
        exchange(&mut server, &mut first, &socket).await.unwrap();
        let peer = finish(&mut server, &mut first, &socket).await;
        drain(&socket).await;
        let new = || ClientConnection::new(config.clone(), localhost()).unwrap();

        // An attacker's unverified restart, then the client's own.
        let mut forged_hello = Vec::new();
        assert!(
            new()
                .write_datagram(&mut forged_hello, Duration::ZERO)
                .unwrap()
        );
        let forged_random =
            browntls_core::dtls::Acceptor::client_hello_random(&forged_hello).unwrap();
        socket.send(&forged_hello).await.unwrap();
        pump(&mut server).await;
        drain(&socket).await;
        let mut restarted = new();
        exchange(&mut server, &mut restarted, &socket)
            .await
            .unwrap();
        let mut hellos = Vec::new();
        let mut out = Vec::new();
        while restarted.write_datagram(&mut out, Duration::ZERO).unwrap() {
            hellos.push(std::mem::take(&mut out));
        }
        let [head, tail] = &hellos[..] else {
            panic!("{} datagrams", hellos.len());
        };

        // The attacker starts a second ClientHello in its own handshake,
        // of the length the client's has (which is predictable), before
        // the client's first fragment arrives.
        let length = u32::from_be_bytes([0, head[14], head[15], head[16]]) as usize;
        let mut start = vec![0xfe, 0xfd];
        start.extend_from_slice(&forged_random);
        start.extend_from_slice(&[0; 8]);
        socket
            .send(&hello_fragment(1, 1, length, 0, &start))
            .await
            .unwrap();
        pump(&mut server).await;
        socket.send(head).await.unwrap();
        pump(&mut server).await;
        // The client's later fragment continues both: it reaches its own.
        socket.send(tail).await.unwrap();
        pump(&mut server).await;
        assert_eq!(counts(&server), (0, 0));

        alongside(&mut server, async {
            while restarted.is_handshaking() {
                client_reads(&mut restarted, &socket).await.unwrap();
            }
        })
        .await;
        send_all(&mut restarted, &socket).await;
        server.set_read_timeout(Some(DEADLINE));
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Failed(addr, _) if addr == peer
        ));
        assert!(matches!(
            server.next_event().await.unwrap(),
            ServerEvent::Connected(addr) if addr == peer
        ));
    })
    .await;
}

#[tokio::test]
async fn unverified_ech_restarts_are_bounded_and_evicted_like_other_retries() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(38);
        let mut server = server(server_config(&pki, &keys)).await;
        let config = client_config(&pki, enabled(&keys));
        let (mut first, socket) = peer(config.clone(), &server).await;
        exchange(&mut server, &mut first, &socket).await.unwrap();
        exchange(&mut server, &mut first, &socket).await.unwrap();
        finish(&mut server, &mut first, &socket).await;
        drain(&socket).await;

        // A few unverified restarts per address: a fifth one takes the
        // place of the oldest.
        for n in 1..=5 {
            let mut forged = ClientConnection::new(config.clone(), localhost()).unwrap();
            exchange(&mut server, &mut forged, &socket).await.unwrap();
            assert_eq!(counts(&server), (0, n.min(4)), "restart {n}");
        }

        // They count as ECH retries, and the oldest make room for a new
        // one from another address.
        server.set_max_ech_retries(4);
        let (mut other, other_socket) = peer_pair(&pki, &keys, &server).await;
        exchange(&mut server, &mut other, &other_socket)
            .await
            .unwrap();
        assert_eq!(counts(&server), (0, 4));
        server.set_max_ech_retries(1);
        assert_eq!(counts(&server), (0, 1));
        let (mut last, last_socket) = peer_pair(&pki, &keys, &server).await;
        exchange(&mut server, &mut last, &last_socket)
            .await
            .unwrap();
        assert_eq!(counts(&server), (0, 1));
        exchange(&mut server, &mut last, &last_socket)
            .await
            .unwrap();
        let peer = finish(&mut server, &mut last, &last_socket).await;
        assert_eq!(peer, last_socket.local_addr().unwrap());
        assert_eq!(counts(&server), (0, 0));
    })
    .await;
}

async fn peer_pair(
    pki: &Pki,
    keys: &EchServerConfig,
    server: &UdpServer,
) -> (ClientConnection, UdpSocket) {
    peer(client_config(pki, enabled(keys)), server).await
}

#[tokio::test]
async fn an_ech_retry_answers_a_retransmitted_hello_until_it_expires() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(33);
        let mut server = server(server_config(&pki, &keys)).await;
        server.set_handshake_timeout(Duration::from_secs(1));
        let (mut client, socket) = peer_pair(&pki, &keys, &server).await;
        let mut hello = Vec::new();
        assert!(client.write_datagram(&mut hello, Duration::ZERO).unwrap());
        socket.send(&hello).await.unwrap();
        let retry = alongside(&mut server, recv(&socket)).await;
        assert_eq!(counts(&server), (0, 1));
        // The HelloRetryRequest was lost: the kept connection answers the
        // first ClientHello again (only the record sequence number
        // differs), and nothing else is kept.
        socket.send(&hello).await.unwrap();
        let again = alongside(&mut server, recv(&socket)).await;
        assert_eq!(again[13..], retry[13..]);
        assert_eq!(counts(&server), (0, 1));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        pump(&mut server).await;
        assert_eq!(counts(&server), (0, 0));
    })
    .await;
}

#[tokio::test]
async fn an_ech_retry_has_its_own_timeout_until_its_second_hello() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(37);
        let mut server = server(server_config(&pki, &keys)).await;
        // Shorter than the (default, 30-second) handshake timeout.
        server.set_ech_retry_timeout(Duration::from_millis(300));
        let (mut idle, idle_socket) = peer_pair(&pki, &keys, &server).await;
        exchange(&mut server, &mut idle, &idle_socket)
            .await
            .unwrap();
        let (mut client, socket) = peer_pair(&pki, &keys, &server).await;
        exchange(&mut server, &mut client, &socket).await.unwrap();
        assert_eq!(counts(&server), (0, 2));
        exchange(&mut server, &mut client, &socket).await.unwrap();
        assert_eq!(counts(&server), (1, 1));
        // The unanswered retry expires; the promoted one now has the
        // handshake timeout, counted from its second ClientHello.
        tokio::time::sleep(Duration::from_millis(400)).await;
        pump(&mut server).await;
        assert_eq!(counts(&server), (1, 0));
        let peer = finish(&mut server, &mut client, &socket).await;
        assert_eq!(peer, socket.local_addr().unwrap());
        assert_eq!(client.ech_status(), EchStatus::Accepted);
    })
    .await;
}

#[tokio::test]
async fn rejected_and_grease_ech_offers_stay_stateless() {
    bounded(async {
        let pki = Pki::new();
        let keys = ech_keys(34);
        let mut server = server(server_config(&pki, &keys)).await;

        // A stale configuration: nothing kept for the first ClientHello.
        // Its public name is the one the server's certificate holds, so
        // that the client authenticates the rejection.
        let key = EchServerKey::generate(35, "localhost", 32, ALL_SUPPORTED_SUITES).unwrap();
        let stale = EchServerConfig::new(vec![key]).unwrap();
        let (mut client, socket) = peer_pair(&pki, &stale, &server).await;
        exchange(&mut server, &mut client, &socket).await.unwrap();
        assert_eq!(counts(&server), (0, 0));
        // The server's flight, which the client rejects in the end with
        // the server's current configurations to retry with.
        let mut read = exchange(&mut server, &mut client, &socket).await;
        assert_eq!(counts(&server), (1, 0));
        while read.is_ok() {
            read = alongside(&mut server, client_reads(&mut client, &socket)).await;
        }
        match read {
            Err(Error::RejectedEch(rejected)) => {
                assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(client.ech_status(), EchStatus::Rejected);
        assert!(server.remove(socket.local_addr().unwrap()).is_some());

        // GREASE: stateless too, then a complete handshake.
        let (mut client, socket) = peer(client_config(&pki, grease()), &server).await;
        exchange(&mut server, &mut client, &socket).await.unwrap();
        assert_eq!(counts(&server), (0, 0));
        exchange(&mut server, &mut client, &socket).await.unwrap();
        assert_eq!(counts(&server), (1, 0));
        let peer = finish(&mut server, &mut client, &socket).await;
        assert_eq!(
            server.connection(peer).unwrap().ech_status(),
            EchStatus::Rejected
        );
        assert_eq!(client.ech_status(), EchStatus::Grease);
        assert_eq!(counts(&server), (0, 0));
    })
    .await;
}

async fn drive(driver: SessionDriver, application: impl Future<Output = ()>) {
    let (result, ()) = timeout(DEADLINE, async { tokio::join!(driver.run(), application) })
        .await
        .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn a_session_reports_its_ech_status() {
    let pki = Pki::new();
    let keys = ech_keys(36);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (mut listener, driver) =
        UdpListener::new(server_config(&pki, &keys), socket, SessionLimits::default()).unwrap();
    let mut accepted = UdpClient::new(
        client_config(&pki, enabled(&keys)),
        localhost(),
        connected_socket(address).await,
    )
    .unwrap();
    let mut greased = UdpClient::new(
        client_config(&pki, grease()),
        localhost(),
        connected_socket(address).await,
    )
    .unwrap();
    drive(driver, async move {
        for (client, status) in [
            (&mut accepted, EchStatus::Accepted),
            (&mut greased, EchStatus::Rejected),
        ] {
            let (handshake, session) = tokio::join!(client.complete_handshake(), listener.accept());
            handshake.unwrap();
            let session = session.unwrap();
            assert_eq!(session.ech_status(), status);
            session.close().await.unwrap();
        }
        assert_eq!(accepted.connection().ech_status(), EchStatus::Accepted);
        assert_eq!(greased.connection().ech_status(), EchStatus::Grease);
        drop(listener);
    })
    .await;
}
