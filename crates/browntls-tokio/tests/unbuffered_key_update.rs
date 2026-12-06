//! KeyUpdates asked for through the unbuffered streams
//! (`TlsStream::refresh_traffic_keys` and the write halves): sent and
//! flushed at once, answered by the peer's reads, refused without TLS 1.3
//! and after `shutdown`, and left to the next flush by a dropped future.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/gate.rs"]
mod gate;

use std::future::{Future, poll_fn};
use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use browntls_core::SupportedProtocolVersion;
use browntls_core::version::{TLS12, TLS13};
use browntls_tokio::unbuffered::{ClientTlsStream, ServerTlsStream, TlsAcceptor, TlsConnector};
use common::*;
use gate::{Gate, GateState};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

/// One TLS 1.3 record holding a KeyUpdate: the header, the message (type,
/// length, request), the content type and the AEAD tag.
const KEY_UPDATE_RECORD: usize = 5 + 5 + 1 + 16;

struct Pair {
    client: ClientTlsStream<Gate>,
    server: ServerTlsStream<Gate>,
    client_gate: Arc<GateState>,
    server_gate: Arc<GateState>,
}

async fn pair(version: &'static SupportedProtocolVersion) -> Pair {
    let pki = Pki::new();
    let (c, s) = duplex(64 * 1024);
    let client_gate = Arc::new(GateState::default());
    let server_gate = Arc::new(GateState::default());
    let connector = TlsConnector::from(Arc::new(pki.client_config(version)));
    let acceptor = TlsAcceptor::from(Arc::new(pki.server_config(version)));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(
            connector.connect(localhost(), Gate::new(c, client_gate.clone())),
            acceptor.accept(Gate::new(s, server_gate.clone())),
        )
    })
    .await
    .expect("handshake timed out");
    Pair {
        client: client.unwrap(),
        server: server.unwrap(),
        client_gate,
        server_gate,
    }
}

/// A read that finds no plaintext: it takes in what came (a KeyUpdate) and
/// writes the answer it calls for.
async fn read_nothing(stream: &mut (impl AsyncReadExt + Unpin)) {
    let nothing = timeout(Duration::from_millis(100), stream.read(&mut [0; 1])).await;
    assert!(nothing.is_err(), "{nothing:?}");
}

async fn exchange(pair: &mut Pair, round: u8) {
    pair.server.write_all(&[round; 100]).await.unwrap();
    pair.server.flush().await.unwrap();
    let mut buf = [0; 100];
    pair.client.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [round; 100]);
    pair.client.write_all(&[!round; 50]).await.unwrap();
    pair.client.flush().await.unwrap();
    let mut buf = [0; 50];
    pair.server.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [!round; 50]);
}

#[tokio::test]
async fn a_key_update_is_sent_at_once_and_answered() {
    let mut pair = pair(&TLS13).await;
    let sent = pair.server_gate.written();
    pair.server.refresh_traffic_keys().await.unwrap();
    // No write: the call itself wrote and flushed the KeyUpdate.
    assert_eq!(pair.server_gate.written() - sent, KEY_UPDATE_RECORD);

    // The client's read takes it in and answers with a KeyUpdate of its
    // own, which the request asked for.
    let answered = pair.client_gate.written();
    read_nothing(&mut pair.client).await;
    assert_eq!(pair.client_gate.written() - answered, KEY_UPDATE_RECORD);
    exchange(&mut pair, 1).await;

    // The client asks too.
    let sent = pair.client_gate.written();
    pair.client.refresh_traffic_keys().await.unwrap();
    assert_eq!(pair.client_gate.written() - sent, KEY_UPDATE_RECORD);
    exchange(&mut pair, 2).await;
}

#[tokio::test]
async fn repeated_key_updates_keep_the_stream_working() {
    let mut pair = pair(&TLS13).await;
    for round in 0..8u8 {
        if round % 2 == 0 {
            pair.server.refresh_traffic_keys().await.unwrap();
        }
        if round % 3 == 0 {
            pair.client.refresh_traffic_keys().await.unwrap();
        }
        exchange(&mut pair, round).await;
    }
    // Before the peer answers, another request updates our key only.
    let sent = pair.server_gate.written();
    pair.server.refresh_traffic_keys().await.unwrap();
    pair.server.refresh_traffic_keys().await.unwrap();
    assert_eq!(pair.server_gate.written() - sent, 2 * KEY_UPDATE_RECORD);
    exchange(&mut pair, 0xaa).await;
}

#[tokio::test]
async fn tls12_has_no_key_update() {
    let mut pair = pair(&TLS12).await;
    let sent = pair.server_gate.written();
    let err = pair.server.refresh_traffic_keys().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    let err = pair.client.refresh_traffic_keys().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert_eq!(pair.server_gate.written(), sent);
    // The refusal leaves the streams as they were.
    exchange(&mut pair, 3).await;
}

#[tokio::test]
async fn after_shutdown_a_key_update_fails_like_a_write() {
    let mut pair = pair(&TLS13).await;
    pair.server.shutdown().await.unwrap();
    let sent = pair.server_gate.written();
    let err = pair.server.refresh_traffic_keys().await.unwrap_err();
    let write = pair.server.write(b"x").await.unwrap_err();
    assert_eq!(err.kind(), write.kind());
    assert_eq!(pair.server_gate.written(), sent);
    // The client still reads to the end.
    let mut rest = Vec::new();
    pair.client.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
}

#[tokio::test]
async fn a_dropped_key_update_goes_out_with_the_next_flush() {
    let mut pair = pair(&TLS13).await;
    pair.server_gate.close();
    let sent = pair.server_gate.written();
    {
        // Queued, then waiting for the transport.
        let mut update = std::pin::pin!(pair.server.refresh_traffic_keys());
        assert!(poll_fn(|cx| Poll::Ready(update.as_mut().poll(cx).is_pending())).await);
    }
    assert_eq!(pair.server_gate.written(), sent);
    pair.server_gate.open();
    pair.server.flush().await.unwrap();
    // Sent once, not again by the flush.
    assert_eq!(pair.server_gate.written() - sent, KEY_UPDATE_RECORD);
    let answered = pair.client_gate.written();
    read_nothing(&mut pair.client).await;
    assert_eq!(pair.client_gate.written() - answered, KEY_UPDATE_RECORD);
    exchange(&mut pair, 4).await;
}

#[tokio::test]
async fn a_client_write_half_sends_a_key_update() {
    let Pair {
        client,
        mut server,
        client_gate,
        server_gate,
    } = pair(&TLS13).await;
    let (mut read, mut write) = client.into_split();
    let sent = client_gate.written();
    write.refresh_traffic_keys().await.unwrap();
    assert_eq!(client_gate.written() - sent, KEY_UPDATE_RECORD);

    // The server answers while the read half waits on another task.
    let reader = tokio::spawn(async move {
        let mut buf = [0; 5];
        read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        read
    });
    let answered = server_gate.written();
    read_nothing(&mut server).await;
    assert_eq!(server_gate.written() - answered, KEY_UPDATE_RECORD);
    server.write_all(b"hello").await.unwrap();
    server.flush().await.unwrap();
    let read = timeout(LIMIT, reader).await.unwrap().unwrap();

    write.write_all(b"after").await.unwrap();
    write.flush().await.unwrap();
    let mut buf = [0; 5];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"after");
    drop(read.reunite(write).unwrap());
}

#[tokio::test]
async fn a_server_write_half_sends_a_key_update() {
    let Pair {
        mut client,
        server,
        client_gate,
        server_gate,
    } = pair(&TLS13).await;
    let (mut read, mut write) = server.into_split();
    let sent = server_gate.written();
    write.refresh_traffic_keys().await.unwrap();
    assert_eq!(server_gate.written() - sent, KEY_UPDATE_RECORD);

    // The client answers while the read half waits on another task.
    let reader = tokio::spawn(async move {
        let mut buf = [0; 5];
        read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        read
    });
    let answered = client_gate.written();
    read_nothing(&mut client).await;
    assert_eq!(client_gate.written() - answered, KEY_UPDATE_RECORD);
    client.write_all(b"hello").await.unwrap();
    client.flush().await.unwrap();
    let read = timeout(LIMIT, reader).await.unwrap().unwrap();

    write.write_all(b"after").await.unwrap();
    write.flush().await.unwrap();
    let mut buf = [0; 5];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"after");
    drop(read.reunite(write).unwrap());
}
