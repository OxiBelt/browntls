//! `SmartQueryPool` and the streams: reads and writes wait for their turn by
//! the priority of their stream.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use browntls_tokio::pool::{PoolError, PriorityOrder, QueryOptions, SmartQueryPool};
use browntls_tokio::{client, server, unbuffered};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::yield_now;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

/// A pool of one permit.
fn one_at_a_time(order: PriorityOrder, max_waiting: Option<usize>) -> SmartQueryPool {
    SmartQueryPool::new(QueryOptions {
        max_running: NonZeroUsize::MIN,
        max_waiting,
        order,
    })
}

async fn pair(
    pki: &Pki,
) -> (
    client::TlsStream<DuplexStream>,
    server::TlsStream<DuplexStream>,
) {
    let version = versions()[0];
    let (c, s) = duplex(1 << 16);
    let (client, server) = tokio::join!(
        pki.connector(version).connect(localhost(), c),
        pki.acceptor(version).accept(s),
    );
    (client.unwrap(), server.unwrap())
}

async fn unbuffered_pair(
    pki: &Pki,
) -> (
    unbuffered::ClientTlsStream<DuplexStream>,
    unbuffered::ServerTlsStream<DuplexStream>,
) {
    let version = versions()[0];
    let (c, s) = duplex(1 << 16);
    let connector = unbuffered::TlsConnector::from(Arc::new(pki.client_config(version)));
    let acceptor = unbuffered::TlsAcceptor::from(Arc::new(pki.server_config(version)));
    let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
    (client.unwrap(), server.unwrap())
}

/// Yields until `n` queries wait in `pool`.
async fn until_waiting(pool: &SmartQueryPool, n: usize) {
    timeout(LIMIT, async {
        while pool.waiting() != n {
            yield_now().await;
        }
    })
    .await
    .unwrap();
}

/// Starts a write of `id` on each stream while the pool's only permit is
/// held, then gives it back: the order in which the writes completed.
async fn write_order<S>(pool: &SmartQueryPool, streams: Vec<(i64, S)>) -> Vec<i64>
where
    S: AsyncWriteExt + Unpin + Send + 'static,
{
    let permit = pool.acquire(0).await.unwrap();
    let done = Arc::new(Mutex::new(Vec::new()));
    let tasks: Vec<_> = streams
        .into_iter()
        .map(|(id, mut stream)| {
            let done = done.clone();
            tokio::spawn(async move {
                stream.write_all(&id.to_be_bytes()).await.unwrap();
                done.lock().unwrap().push(id);
                stream.flush().await.unwrap();
                stream
            })
        })
        .collect();
    until_waiting(pool, tasks.len()).await;
    assert!(done.lock().unwrap().is_empty());
    drop(permit);
    for task in tasks {
        timeout(LIMIT, task).await.unwrap().unwrap();
    }
    assert_eq!((pool.running(), pool.waiting()), (0, 0));
    Arc::try_unwrap(done).unwrap().into_inner().unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn buffered_writes_go_by_priority_in_either_order() {
    let pki = Pki::new();
    for (order, expected) in [
        (PriorityOrder::Descending, [10, 5, 1, -3]),
        (PriorityOrder::Ascending, [-3, 1, 5, 10]),
    ] {
        let pool = one_at_a_time(order, None);
        let mut streams = Vec::new();
        let mut servers = Vec::new();
        for id in [1, 10, -3, 5] {
            let (mut client, server) = pair(&pki).await;
            client.set_query_pool(Some((pool.clone(), id)));
            assert_eq!(client.query_priority(), Some(id));
            streams.push((id, client));
            servers.push(server);
        }
        assert_eq!(write_order(&pool, streams).await, expected);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unbuffered_writes_go_by_priority() {
    let pki = Pki::new();
    let pool = one_at_a_time(PriorityOrder::default(), None);
    let mut streams = Vec::new();
    let mut servers = Vec::new();
    for id in [2, 7, 4] {
        let (mut client, server) = unbuffered_pair(&pki).await;
        client.set_query_pool(Some((pool.clone(), id)));
        streams.push((id, client));
        servers.push(server);
    }
    assert_eq!(write_order(&pool, streams).await, [7, 4, 2]);
}

#[tokio::test(flavor = "current_thread")]
async fn reads_go_by_priority_and_connectors_set_the_pool() {
    let pki = Pki::new();
    let version = versions()[0];
    let pool = one_at_a_time(PriorityOrder::default(), None);
    let mut readers = Vec::new();
    let mut writers = Vec::new();
    for id in [3, 9, 6] {
        let (c, s) = duplex(1 << 16);
        let connector = pki.connector(version);
        let acceptor = pki.acceptor(version).query_pool(pool.clone(), id);
        let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
        let server = server.unwrap();
        assert_eq!(server.query_priority(), Some(id));
        readers.push((id, server));
        writers.push(client.unwrap());
    }
    let permit = pool.acquire(0).await.unwrap();
    let done = Arc::new(Mutex::new(Vec::new()));
    let tasks: Vec<_> = readers
        .into_iter()
        .map(|(id, mut server)| {
            let done = done.clone();
            tokio::spawn(async move {
                let mut buf = [0; 8];
                server.read_exact(&mut buf).await.unwrap();
                assert_eq!(i64::from_be_bytes(buf), id);
                done.lock().unwrap().push(id);
                server
            })
        })
        .collect();
    until_waiting(&pool, 3).await;
    for (writer, id) in writers.iter_mut().zip([3i64, 9, 6]) {
        writer.write_all(&id.to_be_bytes()).await.unwrap();
        writer.flush().await.unwrap();
    }
    drop(permit);
    for task in tasks {
        timeout(LIMIT, task).await.unwrap().unwrap();
    }
    assert_eq!(*done.lock().unwrap(), [9, 6, 3]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_full_queue_fails_the_operation_and_leaves_the_stream_usable() {
    let pki = Pki::new();
    let pool = one_at_a_time(PriorityOrder::default(), Some(0));
    let (mut client, mut server) = pair(&pki).await;
    client.set_query_pool(Some((pool.clone(), 1)));
    let permit = pool.acquire(0).await.unwrap();
    let err = client.write_all(b"refused").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::QuotaExceeded);
    let inner = err.get_ref().and_then(|e| e.downcast_ref::<PoolError>());
    assert_eq!(inner, Some(&PoolError::Full));
    drop(permit);
    client.write_all(b"accepted").await.unwrap();
    client.flush().await.unwrap();
    let mut buf = [0; 8];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"accepted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_halves_of_a_split_stream_share_one_place() {
    let pki = Pki::new();
    let pool = one_at_a_time(PriorityOrder::default(), None);
    let (mut client, mut server) = pair(&pki).await;
    client.set_query_pool(Some((pool.clone(), 1)));
    let (mut read_half, mut write_half) = client.into_split();
    let permit = pool.acquire(0).await.unwrap();
    let reader = tokio::spawn(async move {
        let mut buf = [0; 4];
        read_half.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        read_half
    });
    until_waiting(&pool, 1).await;
    let writer = tokio::spawn(async move {
        write_half.write_all(b"ping").await.unwrap();
        write_half.flush().await.unwrap();
        write_half
    });
    // The write half waits in the read half's place.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(pool.waiting(), 1);
    assert!(!writer.is_finished());
    drop(permit);
    let mut buf = [0; 4];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    server.write_all(b"pong").await.unwrap();
    server.flush().await.unwrap();
    let write_half = timeout(LIMIT, writer).await.unwrap().unwrap();
    let read_half = timeout(LIMIT, reader).await.unwrap().unwrap();
    let mut client = read_half.reunite(write_half).unwrap();
    assert!(client.set_query_priority(4));
    assert_eq!(client.query_priority(), Some(4));
    client.set_query_pool(None);
    assert!(!client.set_query_priority(5));
    assert_eq!(client.query_priority(), None);
}

#[tokio::test(flavor = "current_thread")]
async fn a_new_priority_takes_effect_for_a_waiting_operation() {
    let pki = Pki::new();
    let pool = one_at_a_time(PriorityOrder::default(), None);
    let (mut low, _low_server) = unbuffered_pair(&pki).await;
    let (mut high, _high_server) = unbuffered_pair(&pki).await;
    low.set_query_pool(Some((pool.clone(), 1)));
    high.set_query_pool(Some((pool.clone(), 2)));
    let (mut low_rd, low_wr) = low.into_split();
    let permit = pool.acquire(0).await.unwrap();
    let done = Arc::new(Mutex::new(Vec::new()));
    let tasks = [(1, low_wr), (2, unsplit_write_half(high))].map(|(id, mut half)| {
        let done = done.clone();
        tokio::spawn(async move {
            half.write_all(b"data").await.unwrap();
            done.lock().unwrap().push(id);
            half
        })
    });
    until_waiting(&pool, 2).await;
    // The read half raises the priority of the stream it shares: the write
    // half's place is given up, and it comes again with 3.
    low_rd
        .with_stream(|stream| assert!(stream.set_query_priority(3)))
        .await
        .unwrap();
    until_waiting(&pool, 2).await;
    drop(permit);
    for task in tasks {
        timeout(LIMIT, task).await.unwrap().unwrap();
    }
    assert_eq!(*done.lock().unwrap(), [1, 2]);
}

/// The write half of a stream whose read half is dropped.
fn unsplit_write_half(
    stream: unbuffered::ClientTlsStream<DuplexStream>,
) -> browntls_tokio::WriteHalf<unbuffered::ClientTlsStream<DuplexStream>> {
    stream.into_split().1
}
