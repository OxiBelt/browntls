//! A Tokio DTLS `UdpClient` that nobody polled for a while reads what
//! arrived meanwhile before it acts on a retransmission timer that expired
//! in that time, against a low-level server driven by hand over loopback
//! UDP (paused time).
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
use tokio::time::{Instant, sleep, timeout};

/// Far beyond a KeyUpdate's give-up time (paused time).
const IDLE_LIMIT: Duration = Duration::from_secs(3600);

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
        let len = self.socket.recv(&mut input).await.unwrap();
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
    // Time is paused: the client's clock starts at this very instant.
    let origin = Instant::now();
    let mut client = UdpClient::new(
        Arc::new(pki.client_config(&TLS13)),
        localhost(),
        client_socket,
    )
    .unwrap();
    let (handshake, ()) = tokio::join!(client.complete_handshake(), peer.handshake());
    handshake.unwrap();
    // The client reads the ACK of its Finished ahead of this.
    peer.send(b"ready").await;
    let mut buf = [0; 64];
    assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(5));
    (client, peer, origin)
}

/// How long a client retransmits a KeyUpdate that is never acknowledged
/// before it gives up.
async fn key_update_give_up(pki: &Pki) -> Duration {
    let (mut client, peer, _) = pair(pki).await;
    client.refresh_traffic_keys().await.unwrap();
    let started = Instant::now();
    client.set_timeout(Some(IDLE_LIMIT));
    // The peer is kept, unread: its socket stays open.
    let mut buf = [0; 64];
    let err = client.recv(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    drop(peer);
    started.elapsed()
}

/// The client's KeyUpdate goes unacknowledged until a second before it
/// would give up. The server's ACK then arrives while nobody polls the
/// client, and its last retransmission timer expires: the ACK that waits
/// must count, not the timer.
#[tokio::test(start_paused = true)]
async fn an_ack_that_arrived_while_idle_beats_an_expired_timer() {
    ack_while_idle(0, false).await;
}

/// As above, when the task spent its Tokio budget before the client's
/// next operation: the socket then hides the ACK, which must still count.
#[tokio::test(start_paused = true)]
async fn an_ack_beats_an_expired_timer_after_a_spent_budget() {
    ack_while_idle(0, true).await;
    ack_while_idle(1, true).await;
}

/// As above, with datagrams of application data ahead of the ACK, up to
/// the 16 datagrams an expired timer waits for: each receive returns one,
/// and the next one reads on.
#[tokio::test(start_paused = true)]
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
            while tokio::task::coop::has_budget_remaining() {
                let mut unit = pin!(tokio::task::coop::consume_budget());
                assert!(unit.as_mut().poll(cx).is_ready());
            }
        }
        operation.as_mut().poll(cx)
    })
    .await
}

async fn ack_while_idle(data_first: usize, spent_budget: bool) {
    timeout(IDLE_LIMIT * 2, async {
        let pki = Pki::new();
        let give_up = key_update_give_up(&pki).await;

        let (mut client, mut peer, origin) = pair(&pki).await;
        client.refresh_traffic_keys().await.unwrap();
        let started = Instant::now();
        client.set_timeout(Some(give_up - Duration::from_secs(1)));
        let mut buf = [0; 64];
        let err = client.recv(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        // The next expiry is the one that gives up.
        let now = origin.elapsed();
        let due = client.connection().next_timeout().unwrap();
        assert!(due > now && due - now <= Duration::from_secs(1));

        // The server reads the KeyUpdate and acknowledges it, after data
        // of its own.
        for i in 0..data_first {
            peer.send(format!("data {i}").as_bytes()).await;
        }
        assert!(peer.read().await.is_empty());

        // Nobody polls the client past that expiry.
        sleep(Duration::from_secs(2)).await;
        assert!(started.elapsed() > give_up);
        client.set_timeout(Some(Duration::from_secs(10)));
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
    })
    .await
    .unwrap();
}

/// Junk waiting on the socket holds an expired retransmission timer back
/// for a few datagrams only, across polls.
#[tokio::test(start_paused = true)]
async fn a_flood_does_not_hold_an_expired_timer_back() {
    timeout(IDLE_LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut peer, origin) = pair(&pki).await;
        client.refresh_traffic_keys().await.unwrap();
        let due = client.connection().next_timeout().unwrap();
        sleep(due - origin.elapsed()).await;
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
        client.set_timeout(Some(Duration::from_secs(10)));
        client.send(b"after the flood").await.unwrap();
        peer.receive(b"after the flood").await;
    })
    .await
    .unwrap();
}

/// A record kept for a buffer too short to take it holds an expired timer
/// back for a few calls only.
#[tokio::test(start_paused = true)]
async fn short_buffers_do_not_hold_an_expired_timer_back() {
    timeout(IDLE_LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut peer, origin) = pair(&pki).await;
        client.refresh_traffic_keys().await.unwrap();
        // A record waits, and the KeyUpdate's timer expires.
        peer.send(b"longer than one byte").await;
        let due = client.connection().next_timeout().unwrap();
        sleep(due - origin.elapsed()).await;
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
