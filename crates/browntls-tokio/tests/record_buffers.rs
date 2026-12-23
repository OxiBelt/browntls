//! Unbuffered streams that borrow their record buffers from a
//! `SmartContextPool`: they hold none while idle, and lose no data.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::server::UnbufferedAcceptor;
use browntls_tokio::pool::SmartContextPool;
use browntls_tokio::unbuffered;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

async fn pair(
    pki: &Pki,
    pool: &SmartContextPool,
    lazy: bool,
) -> (
    unbuffered::ClientTlsStream<DuplexStream>,
    unbuffered::ServerTlsStream<DuplexStream>,
) {
    let version = versions()[0];
    let (c, s) = duplex(1 << 16);
    let connector = unbuffered::TlsConnector::from(Arc::new(pki.client_config(version)))
        .context_pool(pool.clone());
    let server_config = Arc::new(pki.server_config(version));
    let accept = async {
        if lazy {
            let start = unbuffered::LazyConfigAcceptor::new(UnbufferedAcceptor::new(), s)
                .await
                .unwrap();
            start
                .context_pool(pool.clone())
                .into_stream(server_config)
                .await
        } else {
            unbuffered::TlsAcceptor::from(server_config)
                .context_pool(pool.clone())
                .accept(s)
                .await
        }
    };
    let (client, server) = tokio::join!(connector.connect(localhost(), c), accept);
    (client.unwrap(), server.unwrap())
}

/// Sends `len` bytes each way, in pieces, and reads them all.
async fn exchange(
    client: &mut unbuffered::ClientTlsStream<DuplexStream>,
    server: &mut unbuffered::ServerTlsStream<DuplexStream>,
    len: usize,
) {
    let data = pattern(len);
    let (mut to_client, mut to_server) = (vec![0; len], vec![0; len]);
    timeout(LIMIT, async {
        tokio::join!(
            async {
                for piece in data.chunks(7_000) {
                    client.write_all(piece).await.unwrap();
                }
                client.flush().await.unwrap();
                client.read_exact(&mut to_client).await.unwrap();
            },
            async {
                server.read_exact(&mut to_server).await.unwrap();
                for piece in data.chunks(1_000) {
                    server.write_all(piece).await.unwrap();
                }
                server.flush().await.unwrap();
            },
        )
    })
    .await
    .unwrap();
    assert_eq!(to_client, data);
    assert_eq!(to_server, data);
}

#[tokio::test]
async fn idle_streams_hold_no_buffers_and_lose_no_data() {
    let pki = Pki::new();
    for lazy in [false, true] {
        let pool = SmartContextPool::new(16);
        let (mut client, mut server) = pair(&pki, &pool, lazy).await;
        exchange(&mut client, &mut server, 200_000).await;
        exchange(&mut client, &mut server, 10).await;
        // A read that waits for the peer holds no buffer either.
        let mut byte = [0; 1];
        let waiting = timeout(Duration::from_millis(20), client.read(&mut byte)).await;
        assert!(waiting.is_err(), "the peer sent nothing");
        let kept = pool.idle_buffers();
        assert!(kept > 0, "no buffer came back");
        // The streams are idle: they hold no buffer that their drop could
        // give back.
        drop((client, server));
        assert_eq!(pool.idle_buffers(), kept);
    }
}

#[tokio::test]
async fn streams_share_the_buffers_of_one_pool() {
    let pki = Pki::new();
    let pool = SmartContextPool::new(2);
    let mut pairs = Vec::new();
    for _ in 0..4 {
        pairs.push(pair(&pki, &pool, false).await);
    }
    for (client, server) in &mut pairs {
        exchange(client, server, 50_000).await;
    }
    assert_eq!(pool.idle_buffers(), 2);
    // Taken apart, a stream gives back what it buffered as copies.
    let (mut client, mut server) = pairs.pop().unwrap();
    client.write_all(b"unread").await.unwrap();
    client.flush().await.unwrap();
    let mut first = [0; 2];
    server.read_exact(&mut first).await.unwrap();
    let parts = server.into_parts();
    assert_eq!(parts.plaintext, b"read");
    pool.clear();
    assert_eq!(pool.idle_buffers(), 0);
}
