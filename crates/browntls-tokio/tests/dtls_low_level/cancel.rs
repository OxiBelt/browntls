//! Cancellation, operation timeouts, KeyUpdates and a lossy network, on
//! in-memory links under paused Tokio time.

use std::collections::HashSet;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use browntls_core::dtls::{ClientConnection, ServerConnection};
use browntls_tokio::dtls::low_level::DtlsDriver;
use tokio::time::{Instant, timeout};

use super::common::{Pki, localhost};
use super::net::{self, Faults};
use super::{LIMIT, client_config, handshake, memory_pair, server_config};

/// Polls `future` once, expecting `Pending`, then drops it.
pub(super) async fn cancel_pending(future: impl Future) {
    let mut future = pin!(future);
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

/// Polls `future` up to `polls` times, yielding to other tasks in between,
/// and drops it unless it completed.
async fn interrupted<F: Future>(future: F, polls: usize) -> Option<F::Output> {
    let mut future = pin!(future);
    for _ in 0..polls {
        if let Poll::Ready(output) = poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await {
            return Some(output);
        }
        tokio::task::yield_now().await;
    }
    None
}

/// The datagrams offered since `from`, which must all be the same bytes.
fn same_offers(offered: &[Vec<u8>], from: usize) -> Vec<u8> {
    let offers = &offered[from..];
    assert!(!offers.is_empty());
    assert!(offers.iter().all(|offer| offer == &offers[0]));
    offers[0].clone()
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_handshake_resends_the_same_hello_and_completes() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut server) = memory_pair(&pki);
        let (gate, offered) = {
            let link = client.get_ref().0;
            (link.gate.clone(), link.offered.clone())
        };
        gate.close();
        cancel_pending(client.complete_handshake()).await;
        cancel_pending(client.complete_handshake()).await;
        assert!(client.get_ref().1.is_handshaking());
        gate.open();
        handshake(&mut client, &mut server).await;
        // The ClientHello sealed by the first attempt was offered three
        // times, byte for byte, and never resealed.
        let offered = offered.lock().unwrap();
        same_offers(&offered[..3], 0);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_send_is_delivered_once_by_the_next_operation() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut server) = memory_pair(&pki);
        handshake(&mut client, &mut server).await;
        client.send(b"settle").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"settle");
        let now = client.clock_origin().elapsed();
        assert!(!client.get_ref().1.wants_write(now));

        let (gate, offered) = {
            let link = client.get_ref().0;
            (link.gate.clone(), link.offered.clone())
        };
        let from = offered.lock().unwrap().len();
        gate.close();
        // Sealed and offered, then cancelled: the datagram stays with the
        // driver, and a receive offers the very same bytes first.
        cancel_pending(client.send(b"once")).await;
        cancel_pending(client.recv()).await;
        let pending = same_offers(&offered.lock().unwrap(), from);
        gate.open();
        // A later send goes after the cancelled one; nothing is resealed.
        client.send(b"twice?").await.unwrap();
        assert_eq!(offered.lock().unwrap()[from + 2], pending);
        assert_eq!(server.recv().await.unwrap().unwrap(), b"once");
        assert_eq!(server.recv().await.unwrap().unwrap(), b"twice?");
        // Nothing else arrives: the cancelled data went out once.
        server.set_timeout(Some(Duration::from_millis(50)));
        let err = server.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn operations_cancelled_at_random_points_keep_their_state() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_link, server_link) = net::pair();
        let conn = ServerConnection::new(server_config(&pki), b"peer").unwrap();
        let mut server = DtlsDriver::new(conn, server_link);
        let echo = tokio::spawn(async move {
            server.complete_handshake().await.unwrap();
            while let Some(record) = server.recv().await.unwrap() {
                let record = record.to_vec();
                server.send(&record).await.unwrap();
            }
        });
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        let mut client = DtlsDriver::new(conn, client_link);
        // Each attempt is dropped after one to three polls.
        let mut attempts = 0;
        loop {
            match interrupted(client.complete_handshake(), 1 + attempts % 3).await {
                Some(result) => break result.unwrap(),
                None => attempts += 1,
            }
        }
        assert!(attempts > 0);
        assert!(!client.get_ref().1.is_handshaking());
        for i in 0..5u8 {
            client.send(&[i; 3]).await.unwrap();
        }
        let mut seen = Vec::new();
        let mut cut = 0;
        while seen.len() < 5 {
            match interrupted(client.recv(), 1 + cut % 2).await {
                Some(record) => seen.push(record.unwrap().unwrap().to_vec()),
                None => cut += 1,
            }
        }
        assert_eq!(seen, (0..5u8).map(|i| vec![i; 3]).collect::<Vec<_>>());
        client.close().await.unwrap();
        echo.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn operation_timeouts_measure_elapsed_time_and_keep_state() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut server) = memory_pair(&pki);
        client.set_timeout(Some(Duration::ZERO));
        let err = client.complete_handshake().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        // The server is not polled: the handshake times out after 300 ms.
        client.set_timeout(Some(Duration::from_millis(300)));
        let start = Instant::now();
        let err = client.complete_handshake().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(300));
        assert!(start.elapsed() < Duration::from_millis(400));
        client.set_timeout(None);
        assert_eq!(client.timeout(), None);
        handshake(&mut client, &mut server).await;
        server.set_timeout(Some(Duration::from_millis(100)));
        let err = server.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        client.send(b"after the timeouts").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"after the timeouts");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn key_updates_from_either_side_keep_data_flowing() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut server) = memory_pair(&pki);
        handshake(&mut client, &mut server).await;
        for round in 0..3u8 {
            // The KeyUpdate is retransmitted until acknowledged: a receive
            // on the other side reads it and answers.
            client.refresh_traffic_keys().await.unwrap();
            client.send(&[round]).await.unwrap();
            assert_eq!(server.recv().await.unwrap().unwrap(), [round]);
            server.refresh_traffic_keys().await.unwrap();
            server.send(&[round, round]).await.unwrap();
            assert_eq!(client.recv().await.unwrap().unwrap(), [round, round]);
        }
        client.close().await.unwrap();
        let err = client.refresh_traffic_keys().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(server.recv().await.unwrap().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_lossy_reordering_network_completes_and_never_duplicates() {
    timeout(Duration::from_secs(600), async {
        let pki = Pki::new();
        let faults = Faults {
            drop: 4,
            duplicate: 3,
            reorder: 5,
        };
        let (client_link, server_link) = net::pair_with(faults, true);
        let conn = ServerConnection::new(server_config(&pki), b"peer").unwrap();
        let mut server = DtlsDriver::new(conn, server_link);
        let echo = tokio::spawn(async move {
            server.complete_handshake().await.unwrap();
            // Until the client closes or its link is gone.
            while let Ok(Some(record)) = server.recv().await {
                let record = record.to_vec();
                server.send(&record).await.unwrap();
            }
        });
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        let mut client = DtlsDriver::new(conn, client_link);
        client.complete_handshake().await.unwrap();
        client.set_timeout(Some(Duration::from_secs(2)));
        let sent: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 8]).collect();
        let mut echoed = HashSet::new();
        for (i, message) in sent.iter().enumerate() {
            client.send(message).await.unwrap();
            if i % 4 == 3 {
                client.refresh_traffic_keys().await.unwrap();
            }
        }
        // Drain what comes back; datagrams are lost, never duplicated.
        while let Ok(Some(record)) = client.recv().await {
            assert!(sent.contains(&record.to_vec()));
            assert!(echoed.insert(record.to_vec()), "duplicate record");
        }
        // Retry until one round trip succeeds: the association works.
        let mut probe = 0u8;
        loop {
            probe += 1;
            assert!(probe < 50, "no round trip over the lossy network");
            client.send(&[0xff, probe]).await.unwrap();
            if let Ok(Some(record)) = client.recv().await
                && record[0] == 0xff
            {
                break;
            }
        }
        client.set_timeout(None);
        client.close().await.unwrap();
        drop(client);
        echo.await.unwrap();
    })
    .await
    .unwrap();
}
