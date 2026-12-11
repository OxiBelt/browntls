//! A Tokio DTLS `UdpClient` that nobody polled for a while reads what
//! arrived meanwhile before it acts on a retransmission timer that expired
//! in that time, against a low-level server driven by hand over loopback
//! UDP. Time runs, but jumps ahead at points the test chooses: paused time
//! that advances by itself while real sockets wait is not reliable on
//! every supported Tokio release.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use browntls_core::dtls::ServerConnection;
use browntls_core::version::TLS13;
use browntls_tokio::dtls::{Recv, UdpClient};
use common::{Pki, localhost};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

/// How long any one step that waits for the network may take.
const LIMIT: Duration = Duration::from_secs(10);

/// Moves Tokio's clock, which the client's clock follows, to `at` after
/// `origin`, without waiting.
async fn advance_to(origin: Instant, at: Duration) {
    tokio::time::pause();
    let now = origin.elapsed();
    if at > now {
        tokio::time::advance(at - now).await;
    }
    tokio::time::resume();
}

/// Returns once the loopback interface has delivered every datagram sent
/// on it before this call. A send can return before delivery (macOS hands
/// loopback packets to an input thread that delivers them in order), while
/// the client reads only what already waits on its socket once its timer
/// expired: a marker sent now between two fresh sockets arrives after the
/// earlier datagrams.
async fn loopback_delivered() {
    let from = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to_addr = to.local_addr().unwrap();
    from.send_to(b"marker", to_addr).await.unwrap();
    let mut buf = [0; 8];
    let len = timeout(LIMIT, to.recv(&mut buf))
        .await
        .expect("the marker")
        .unwrap();
    assert_eq!(len, 6);
}

/// A server connection driven by hand over a connected socket.
struct Peer {
    conn: ServerConnection,
    socket: UdpSocket,
    start: Instant,
}

impl Peer {
    async fn flush(&mut self) {
        let mut out = Vec::new();
        while self
            .conn
            .write_datagram(&mut out, self.start.elapsed())
            .unwrap()
        {
            assert_eq!(self.socket.send(&out).await.unwrap(), out.len());
            out.clear();
        }
    }

    /// Reads one datagram, sends what that queued and returns its
    /// application data.
    async fn read(&mut self) -> Vec<Vec<u8>> {
        let mut input = vec![0; 65_535];
        let len = timeout(LIMIT, self.socket.recv(&mut input))
            .await
            .expect("a datagram")
            .unwrap();
        let received = self
            .conn
            .read_datagram(&mut input[..len], self.start.elapsed())
            .unwrap();
        let data = received
            .app_data()
            .iter()
            .map(|range| input[range.clone()].to_vec())
            .collect();
        self.flush().await;
        data
    }

    async fn handshake(&mut self) {
        self.flush().await;
        while self.conn.is_handshaking() {
            self.read().await;
        }
    }

    async fn send(&mut self, data: &[u8]) {
        let mut out = Vec::new();
        self.conn.send(data, &mut out).unwrap();
        assert_eq!(self.socket.send(&out).await.unwrap(), out.len());
    }

    /// Reads until `expected` arrives.
    async fn receive(&mut self, expected: &[u8]) {
        loop {
            if let Some(data) = self.read().await.pop() {
                assert_eq!(data, expected);
                return;
            }
        }
    }
}

/// A client after its handshake with a peer that sends no tickets, with
/// the origin of the client's clock: nothing is left to acknowledge.
async fn pair(pki: &Pki) -> (UdpClient, Peer, Instant) {
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_socket
        .connect(server_socket.local_addr().unwrap())
        .await
        .unwrap();
    server_socket
        .connect(client_socket.local_addr().unwrap())
        .await
        .unwrap();
    let mut config = pki.server_config(&TLS13);
    config.send_tls13_tickets = 0;
    let mut peer = Peer {
        conn: ServerConnection::new_without_cookie_exchange(Arc::new(config), b"loopback peer")
            .unwrap(),
        socket: server_socket,
        start: Instant::now(),
    };
    let mut client = UdpClient::new(
        Arc::new(pki.client_config(&TLS13)),
        localhost(),
        client_socket,
    )
    .unwrap();
    // The client's clock started a moment before: it is never behind this.
    let origin = Instant::now();
    let (handshake, ()) = timeout(LIMIT, async {
        tokio::join!(client.complete_handshake(), peer.handshake())
    })
    .await
    .unwrap();
    handshake.unwrap();
    // The client reads the ACK of its Finished ahead of this.
    peer.send(b"ready").await;
    let mut buf = [0; 64];
    client.set_timeout(Some(LIMIT));
    assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(5));
    (client, peer, origin)
}

/// Lets the client's next timer expire and the client act on it, its
/// retransmission lost; returns the error that ended the client, if any.
async fn expire_once(client: &mut UdpClient, origin: Instant) -> io::Result<()> {
    let due = client.connection().next_timeout().unwrap();
    advance_to(origin, due).await;
    client.set_timeout(Some(Duration::from_millis(50)));
    let mut buf = [0; 64];
    match client.recv(&mut buf).await {
        Err(err) if err.kind() == io::ErrorKind::TimedOut => {
            assert!(
                client.connection().next_timeout().unwrap() > due,
                "the timer was not acted on"
            );
            Ok(())
        }
        Err(err) => Err(err),
        Ok(received) => panic!("unexpected {received:?}"),
    }
}

/// How many expiries of a KeyUpdate's timer a client takes before it gives
/// up, its retransmissions lost.
async fn key_update_give_up(pki: &Pki) -> usize {
    let (mut client, _peer, origin) = pair(pki).await;
    client.refresh_traffic_keys().await.unwrap();
    for expiries in 1..64 {
        if let Err(err) = expire_once(&mut client, origin).await {
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            return expiries;
        }
    }
    panic!("the client never gave up");
}

/// The client's KeyUpdate goes unacknowledged until a second before it
/// would give up. The server's ACK then arrives while nobody polls the
/// client, and its last retransmission timer expires: the ACK that waits
/// must count, not the timer.
#[tokio::test]
async fn an_ack_that_arrived_while_idle_beats_an_expired_timer() {
    ack_while_idle(0, false).await;
}

/// As above, when the task spent its Tokio budget before the client's
/// next operation: the socket then hides the ACK, which must still count.
#[tokio::test]
async fn an_ack_beats_an_expired_timer_after_a_spent_budget() {
    ack_while_idle(0, true).await;
    ack_while_idle(1, true).await;
}

/// As above, with datagrams of application data ahead of the ACK, up to
/// the 16 datagrams an expired timer waits for: each receive returns one,
/// and the next one reads on.
#[tokio::test]
async fn data_ahead_of_the_ack_is_returned_before_the_timer() {
    ack_while_idle(1, false).await;
    ack_while_idle(15, false).await;
}

/// Polls `operation` first right after spending the task's Tokio budget.
async fn with_spent_budget<F: Future>(operation: F) -> F::Output {
    let mut operation = pin!(operation);
    let mut first = true;
    poll_fn(|cx| {
        if std::mem::take(&mut first) {
            for _ in 0..1024 {
                if !tokio::task::coop::has_budget_remaining() {
                    break;
                }
                let mut unit = pin!(tokio::task::coop::consume_budget());
                assert!(unit.as_mut().poll(cx).is_ready());
            }
        }
        operation.as_mut().poll(cx)
    })
    .await
}

async fn ack_while_idle(data_first: usize, spent_budget: bool) {
    let pki = Pki::new();
    let give_up = key_update_give_up(&pki).await;

    let (mut client, mut peer, origin) = pair(&pki).await;
    client.refresh_traffic_keys().await.unwrap();
    for _ in 1..give_up {
        expire_once(&mut client, origin).await.unwrap();
    }
    // The next expiry is the one that gives up.
    let last = client.connection().next_timeout().unwrap();

    // The server reads the KeyUpdate and acknowledges it, after data of
    // its own.
    for i in 0..data_first {
        peer.send(format!("data {i}").as_bytes()).await;
    }
    assert!(peer.read().await.is_empty());
    loopback_delivered().await;

    // Nobody polls the client past that expiry.
    advance_to(origin, last + Duration::from_secs(1)).await;
    client.set_timeout(Some(LIMIT));
    let mut buf = [0; 64];
    for i in 0..data_first {
        let received = if spent_budget && i == 0 {
            with_spent_budget(client.recv(&mut buf)).await
        } else {
            client.recv(&mut buf).await
        };
        let Recv::Data(len) = received.unwrap() else {
            panic!("expected data");
        };
        assert_eq!(&buf[..len], format!("data {i}").as_bytes());
    }
    if spent_budget && data_first == 0 {
        with_spent_budget(client.send(b"after idling")).await
    } else {
        client.send(b"after idling").await
    }
    .unwrap();
    // The KeyUpdate's retransmissions come first.
    peer.receive(b"after idling").await;
    peer.send(b"still here").await;
    assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(10));
    assert_eq!(&buf[..10], b"still here");
}

/// Junk waiting on the socket holds an expired retransmission timer back
/// for a few datagrams only, across polls.
#[tokio::test]
async fn a_flood_does_not_hold_an_expired_timer_back() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut peer, origin) = pair(&pki).await;
        client.refresh_traffic_keys().await.unwrap();
        let due = client.connection().next_timeout().unwrap();
        advance_to(origin, due).await;
        // More than one poll's I/O budget, even if the socket's receive
        // buffer drops some.
        for _ in 0..1000 {
            peer.socket.send(&[0x2f; 40]).await.unwrap();
        }
        // A fresh budget for the receive: a spent one would stop its reads
        // before the bound does.
        tokio::task::yield_now().await;
        // Two polls of a receive: the first reads junk ahead of the timer,
        // acts on it and reads on until its I/O budget is spent, the
        // second reads on.
        let mut buf = [0; 64];
        {
            let mut recv = pin!(client.recv(&mut buf));
            for _ in 0..2 {
                let polled = poll_fn(|cx| Poll::Ready(recv.as_mut().poll(cx))).await;
                assert!(polled.is_pending(), "nothing but junk arrived");
            }
        }
        // The timer was acted on: the next expiry is later.
        let next = client.connection().next_timeout().unwrap();
        assert!(next > due, "the expired timer was held back");
        // The junk failed nothing.
        client.set_timeout(Some(LIMIT));
        client.send(b"after the flood").await.unwrap();
        peer.receive(b"after the flood").await;
    })
    .await
    .unwrap();
}

/// A record kept for a buffer too short to take it holds an expired timer
/// back for a few calls only.
#[tokio::test]
async fn short_buffers_do_not_hold_an_expired_timer_back() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut peer, origin) = pair(&pki).await;
        client.refresh_traffic_keys().await.unwrap();
        // A record waits, and the KeyUpdate's timer expires.
        peer.send(b"longer than one byte").await;
        loopback_delivered().await;
        let due = client.connection().next_timeout().unwrap();
        advance_to(origin, due).await;
        let mut short = [0; 1];
        for _ in 0..64 {
            let err = client.recv(&mut short).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        let next = client.connection().next_timeout().unwrap();
        assert!(next > due, "the expired timer was held back");
        let mut buf = [0; 64];
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(20));
        assert_eq!(&buf[..20], b"longer than one byte");
    })
    .await
    .unwrap();
}

/// A caller that polls only with a spent Tokio budget holds an expired
/// timer back for a few polls only.
#[tokio::test]
async fn a_spent_budget_on_every_poll_does_not_hold_an_expired_timer_back() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, _peer, origin) = pair(&pki).await;
        client.refresh_traffic_keys().await.unwrap();
        let due = client.connection().next_timeout().unwrap();
        advance_to(origin, due).await;
        let mut buf = [0; 64];
        {
            let mut recv = pin!(client.recv(&mut buf));
            for _ in 0..32 {
                let polled = poll_fn(|cx| {
                    for _ in 0..1024 {
                        if !tokio::task::coop::has_budget_remaining() {
                            break;
                        }
                        let mut unit = pin!(tokio::task::coop::consume_budget());
                        assert!(unit.as_mut().poll(cx).is_ready());
                    }
                    Poll::Ready(recv.as_mut().poll(cx))
                })
                .await;
                assert!(polled.is_pending(), "nothing arrived");
            }
        }
        let next = client.connection().next_timeout().unwrap();
        assert!(next > due, "the expired timer was held back");
    })
    .await
    .unwrap();
}
