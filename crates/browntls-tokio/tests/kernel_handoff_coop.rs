//! Kernel-handoff reads must yield over a transport without its own budget.
#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/handoff_coop.rs"]
mod handoff_coop;

#[cfg(feature = "coop")]
use std::future::{Future, poll_fn};
use std::io;
#[cfg(feature = "coop")]
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
#[cfg(feature = "coop")]
use std::sync::atomic::Ordering;
#[cfg(feature = "coop")]
use std::task::Poll;

use browntls_core::kernel::KernelHandoffBlocker;
use browntls_tokio::server;
use browntls_tokio::{TlsAcceptor, TlsConnector};
use common::coop::{BUDGET, RawPipe, assert_budgeted, count_reads_per_poll, raw_pair};
use common::{Pki, localhost};
use handoff_coop::{client_config, queue_empty_records_and_close, server_config};

const RECORDS: usize = 1024;

async fn flooded() -> (server::TlsStream<RawPipe>, Arc<AtomicUsize>) {
    let pki = Pki::new();
    let (client_io, server_io) = raw_pair(usize::MAX);
    let (client, server) = tokio::join!(
        TlsConnector::from(Arc::new(client_config(&pki))).connect(localhost(), client_io),
        TlsAcceptor::from(Arc::new(server_config(&pki))).accept(server_io),
    );
    let client = client.unwrap();
    let mut server = server.unwrap();
    server.get_mut().1.request_client_auth().unwrap();
    assert_eq!(
        server.get_ref().1.kernel_handoff_blocker(),
        Some(KernelHandoffBlocker::RevocationPending),
    );

    let reads = server.get_ref().0.reads.clone();
    let (client_io, connection) = client.into_inner();
    let algorithm = connection
        .negotiated_cipher_suite()
        .unwrap()
        .tls13()
        .unwrap()
        .aead_alg;
    let secrets = connection.dangerous_extract_secrets().unwrap();
    let wire_len = queue_empty_records_and_close(&client_io, secrets, algorithm, RECORDS);
    assert!(wire_len > RECORDS);

    (server, reads)
}

#[tokio::test]
async fn handoff_yields_when_records_remain_ready() {
    let (server, reads) = flooded().await;
    let (result, counts) = count_reads_per_poll(server.into_kernel_handoff(), reads).await;
    assert_eq!(
        result.unwrap_err().error.kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(counts.iter().sum::<usize>(), 2 * RECORDS, "{counts:?}");
    assert_budgeted(&counts, 1 + BUDGET);
}

#[cfg(feature = "coop")]
#[tokio::test]
async fn a_budget_yield_preserves_the_stream_for_cancellation() {
    let (server, reads) = flooded().await;
    let mut handoff = Box::pin(server.into_kernel_handoff());
    let (pending, first_reads) = poll_fn(|cx| {
        let before = reads.load(Ordering::Relaxed);
        let pending = handoff.as_mut().poll(cx).is_pending();
        Poll::Ready((pending, reads.load(Ordering::Relaxed) - before))
    })
    .await;
    assert!(pending);
    assert!((1..=1 + BUDGET).contains(&first_reads), "{first_reads}");

    let (stream, received) = Pin::into_inner(handoff).into_stream().unwrap();
    assert!(received.is_empty());
    let (result, counts) = count_reads_per_poll(stream.into_kernel_handoff(), reads).await;
    assert_eq!(
        result.unwrap_err().error.kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(first_reads + counts.iter().sum::<usize>(), 2 * RECORDS);
    assert_budgeted(&counts, 1 + BUDGET);
}
