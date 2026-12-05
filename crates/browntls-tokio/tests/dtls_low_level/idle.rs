//! A driver that nobody polled for a while reads what arrived meanwhile
//! before it acts on a retransmission timer that expired in that time.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use tokio::time::{Instant, sleep, timeout};

use super::{Pki, handshake, memory_pair};

/// Far beyond a KeyUpdate's give-up time (paused time).
const IDLE_LIMIT: Duration = Duration::from_secs(3600);

/// How long a client retransmits a KeyUpdate that is never acknowledged
/// before it gives up.
async fn key_update_give_up(pki: &Pki) -> Duration {
    let (mut client, mut server) = memory_pair(pki);
    handshake(&mut client, &mut server).await;
    client.refresh_traffic_keys().await.unwrap();
    let started = Instant::now();
    client.set_timeout(Some(IDLE_LIMIT));
    // The server is kept, unpolled: its end of the link stays open.
    let err = client.recv().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    drop(server);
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

/// As above, when the task spent its Tokio budget before the driver's
/// next operation: the transport then hides the ACK, which must still
/// count.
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
    timeout(IDLE_LIMIT * 2, async {
        let pki = Pki::new();
        let give_up = key_update_give_up(&pki).await;

        let (mut client, mut server) = memory_pair(&pki);
        handshake(&mut client, &mut server).await;
        client.refresh_traffic_keys().await.unwrap();
        let started = Instant::now();
        client.set_timeout(Some(give_up - Duration::from_secs(1)));
        let err = client.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        // The next expiry is the one that gives up.
        let now = client.clock_origin().elapsed();
        let due = client.get_ref().1.next_timeout().unwrap();
        assert!(due > now && due - now <= Duration::from_secs(1));

        // The server reads the KeyUpdate and acknowledges it.
        // Data sealed straight through the connection goes ahead of it
        // (a send of the driver would read the KeyUpdate first).
        for i in 0..data_first {
            let (link, conn) = server.get_mut();
            let mut datagram = Vec::new();
            conn.send(format!("data {i}").as_bytes(), &mut datagram)
                .unwrap();
            link.send_raw(datagram);
        }
        server.set_timeout(Some(Duration::from_millis(500)));
        let err = server.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Nobody polls the client past that expiry.
        sleep(Duration::from_secs(2)).await;
        assert!(started.elapsed() > give_up);
        client.set_timeout(Some(Duration::from_secs(10)));
        for i in 0..data_first {
            let record = if spent_budget && i == 0 {
                with_spent_budget(client.recv()).await
            } else {
                client.recv().await
            };
            assert_eq!(record.unwrap().unwrap(), format!("data {i}").as_bytes());
        }
        if spent_budget && data_first == 0 {
            with_spent_budget(client.send(b"after idling")).await
        } else {
            client.send(b"after idling").await
        }
        .unwrap();
        server.set_timeout(Some(Duration::from_secs(10)));
        assert_eq!(server.recv().await.unwrap().unwrap(), b"after idling");
        server.send(b"still here").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"still here");
    })
    .await
    .unwrap();
}

/// Junk waiting in the transport holds an expired retransmission timer
/// back for a few datagrams only, across polls.
#[tokio::test(start_paused = true)]
async fn a_flood_does_not_hold_an_expired_timer_back() {
    timeout(IDLE_LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut server) = memory_pair(&pki);
        handshake(&mut client, &mut server).await;
        // Whatever the handshake left (tickets, ACKs) is read first.
        client.send(b"ping").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"ping");
        server.send(b"pong").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"pong");
        client.refresh_traffic_keys().await.unwrap();
        let offered = client.get_ref().0.offered.clone();
        let sent = offered.lock().unwrap().len();
        let now = client.clock_origin().elapsed();
        let due = client.get_ref().1.next_timeout().unwrap();
        sleep(due - now).await;
        for _ in 0..1000 {
            server.get_ref().0.send_raw(vec![0x2f; 40]);
        }
        // Two polls of a receive: the first reads junk ahead of the timer
        // until its I/O budget is spent, the second acts on the timer.
        {
            let mut recv = pin!(client.recv());
            for _ in 0..2 {
                let polled = poll_fn(|cx| Poll::Ready(recv.as_mut().poll(cx))).await;
                assert!(polled.is_pending(), "nothing but junk arrived");
            }
        }
        // The timer was acted on: the KeyUpdate went again, and the next
        // expiry is later.
        assert!(offered.lock().unwrap().len() > sent, "nothing sent");
        let next = client.get_ref().1.next_timeout().unwrap();
        assert!(next > due, "the expired timer was held back");
        // The junk failed nothing: the KeyUpdate completes.
        client.set_timeout(Some(Duration::from_secs(10)));
        server.set_timeout(Some(Duration::from_secs(10)));
        client.send(b"after the flood").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"after the flood");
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
        let (mut client, mut server) = memory_pair(&pki);
        handshake(&mut client, &mut server).await;
        client.send(b"ping").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"ping");
        server.send(b"pong").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"pong");
        client.refresh_traffic_keys().await.unwrap();
        // A record waits, and the KeyUpdate's timer expires.
        let (link, conn) = server.get_mut();
        let mut datagram = Vec::new();
        conn.send(b"longer than one byte", &mut datagram).unwrap();
        link.send_raw(datagram);
        let now = client.clock_origin().elapsed();
        let due = client.get_ref().1.next_timeout().unwrap();
        sleep(due - now).await;
        let mut buf = [0; 1];
        for _ in 0..64 {
            let err = client.recv_into(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        let next = client.get_ref().1.next_timeout().unwrap();
        assert!(next > due, "the expired timer was held back");
        assert_eq!(
            client.recv().await.unwrap().unwrap(),
            b"longer than one byte"
        );
    })
    .await
    .unwrap();
}
