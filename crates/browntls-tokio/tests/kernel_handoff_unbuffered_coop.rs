//! Unbuffered handoff must yield over a transport without its own budget.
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
use std::time::Duration;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::kernel::KernelHandoffBlocker;
use browntls_core::server::{PostHandshakeAuthStatus, UnbufferedServerConnection};
use browntls_tokio::unbuffered::{TlsAcceptor, TlsConnector, TlsStream};
use common::coop::{BUDGET, RawPipe, assert_budgeted, count_reads_per_poll, raw_pair};
use common::{Pki, localhost, pattern};
use handoff_coop::{client_config, queue_empty_records_and_close, server_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::timeout;

const RECORDS: usize = 1024;
const LIMIT: Duration = Duration::from_secs(10);

type Client = TlsStream<DuplexStream, UnbufferedClientConnection>;
type Server = TlsStream<DuplexStream, UnbufferedServerConnection>;

async fn requested() -> (Client, Server) {
    let pki = Pki::new();
    let (client_io, server_io) = duplex(64 * 1024);
    let (client, server) = tokio::join!(
        TlsConnector::from(Arc::new(client_config(&pki))).connect(localhost(), client_io),
        TlsAcceptor::from(Arc::new(server_config(&pki))).accept(server_io),
    );
    let client = client.unwrap();
    let mut server = server.unwrap();
    server.get_mut().1.request_client_auth().unwrap();
    (client, server)
}

async fn flooded() -> (
    TlsStream<RawPipe, UnbufferedServerConnection>,
    Arc<AtomicUsize>,
) {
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

#[tokio::test]
async fn handoff_completes_after_the_client_certificate_answer() {
    let (mut client, server) = requested().await;
    let client_side = async {
        client.write_all(b"before the answer").await.unwrap();
        client.flush().await.unwrap();
        while client.get_ref().1.post_handshake_auth_responses() == 0 {
            let _ = timeout(Duration::from_millis(20), client.read(&mut [0; 1])).await;
        }
        client
    };
    let (client, handoff) = timeout(LIMIT, async {
        tokio::join!(client_side, server.into_kernel_handoff())
    })
    .await
    .expect("the handoff never completed");
    let handoff = handoff.unwrap();
    assert_eq!(
        handoff.get_ref().1.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Authenticated),
    );
    assert!(handoff.get_ref().1.peer_certificates().is_some());
    assert_eq!(handoff.get_ref().1.kernel_handoff_blocker(), None);
    let (_io, connection, received) = handoff.into_parts();
    assert_eq!(received, b"before the answer");
    connection.dangerous_into_kernel_connection().unwrap();
    drop(client);
}

#[tokio::test]
async fn plaintext_limit_still_returns_a_usable_stream() {
    let (mut client, server) = requested().await;
    let sent = pattern(200 * 1024);
    let writer = tokio::spawn({
        let sent = sent.clone();
        async move {
            client.write_all(&sent).await.unwrap();
            client.flush().await.unwrap();
            client
        }
    });
    let err = timeout(LIMIT, server.into_kernel_handoff())
        .await
        .expect("the handoff never ended")
        .unwrap_err();
    assert_eq!(err.error.kind(), io::ErrorKind::Unsupported);
    let taken = err.received.len();
    assert!((64 * 1024..sent.len()).contains(&taken), "{taken}");
    assert_eq!(err.received, sent[..taken]);

    let mut server = err.stream;
    let mut rest = vec![0; sent.len() - taken];
    timeout(LIMIT, server.read_exact(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest, sent[taken..]);
    drop(timeout(LIMIT, writer).await.unwrap().unwrap());
}
