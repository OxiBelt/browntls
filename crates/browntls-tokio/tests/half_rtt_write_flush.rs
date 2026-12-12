//! A server write-side operation must flush a buffered half-RTT answer
//! before it waits for the client's Finished.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::{Future, poll_fn};
use std::io::{self, Read as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use browntls_core::ClientConnection;
use browntls_tokio::{TlsStream, server};
use common::server_early::{Setup, read_early, receive, send};
#[path = "common/gate.rs"]
mod gate;
use gate::{Gate, GateState};
use tokio::io::{AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);
type Server = server::TlsStream<BufWriter<DuplexStream>>;
type Operation<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + 'a>>;

async fn prepared() -> (Server, ClientConnection, DuplexStream) {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut client_io, server_io) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    // The peer sends its ClientHello and early request, but not Finished.
    send(&mut client, &mut client_io).await;

    let io = BufWriter::with_capacity(32 * 1024, server_io);
    let mut server = setup.acceptor(true).accept(io).await.unwrap();
    assert!(server.get_ref().1.is_handshaking());
    assert_eq!(read_early(&mut server, 13).await, b"early request");
    (server, client, client_io)
}

async fn receive_data(client: &mut ClientConnection, io: &mut DuplexStream, expected: &[u8]) {
    let mut data = Vec::new();
    while data.len() < expected.len() {
        receive(client, io).await;
        loop {
            let mut chunk = [0; 16];
            match client.reader().read(&mut chunk) {
                Ok(0) => panic!("connection closed before the expected data"),
                Ok(n) => data.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("client read failed: {err}"),
            }
            if data.len() >= expected.len() {
                break;
            }
        }
    }
    assert_eq!(data, expected);
}

#[derive(Clone, Copy)]
enum Outcome {
    Success,
    HeartbeatNotNegotiated,
    Shutdown,
}

async fn check<W, F>(
    mut server: W,
    mut client: ClientConnection,
    mut client_io: DuplexStream,
    operation: F,
    outcome: Outcome,
) where
    W: AsyncWrite + Unpin,
    F: for<'a> FnOnce(&'a mut W) -> Operation<'a>,
{
    server.write_all(b"reply").await.unwrap();
    let mut operation = operation(&mut server);
    timeout(LIMIT, async {
        tokio::select! {
            biased;
            result = &mut operation => {
                panic!("operation returned before the client's Finished: {result:?}")
            }
            () = receive_data(&mut client, &mut client_io, b"reply") => {}
        }
    })
    .await
    .expect("the buffered half-RTT reply did not reach the client");
    assert!(!client.is_handshaking());

    // Only now does the client release EndOfEarlyData and Finished.
    send(&mut client, &mut client_io).await;
    let result = timeout(LIMIT, operation)
        .await
        .expect("operation did not finish after Finished");
    match outcome {
        Outcome::Success | Outcome::Shutdown => result.unwrap(),
        Outcome::HeartbeatNotNegotiated => {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    if !matches!(outcome, Outcome::Shutdown) {
        server.write_all(b"after").await.unwrap();
        server.flush().await.unwrap();
        receive_data(&mut client, &mut client_io, b"after").await;
    }
}

#[tokio::test]
async fn ordinary_flush_control_delivers_the_reply_before_finished() {
    let (server, client, io) = prepared().await;
    check(
        server,
        client,
        io,
        |stream| Box::pin(stream.flush()),
        Outcome::Success,
    )
    .await;
}

#[tokio::test]
async fn refresh_delivers_the_reply_before_finished_on_every_server_wrapper() {
    let (server, client, io) = prepared().await;
    check(
        server,
        client,
        io,
        |stream| Box::pin(stream.refresh_traffic_keys()),
        Outcome::Success,
    )
    .await;

    let (server, client, io) = prepared().await;
    check(
        TlsStream::from(server),
        client,
        io,
        |stream| Box::pin(stream.refresh_traffic_keys()),
        Outcome::Success,
    )
    .await;

    let (server, client, io) = prepared().await;
    let (_read, write) = server.into_split();
    check(
        write,
        client,
        io,
        |stream| Box::pin(stream.refresh_traffic_keys()),
        Outcome::Success,
    )
    .await;
}

#[tokio::test]
async fn heartbeat_delivers_the_reply_before_finished_even_if_not_negotiated() {
    let (server, client, io) = prepared().await;
    check(
        server,
        client,
        io,
        |stream| Box::pin(stream.send_heartbeat_request(b"probe", 16)),
        Outcome::HeartbeatNotNegotiated,
    )
    .await;
}

#[tokio::test]
async fn shutdown_delivers_the_reply_before_finished() {
    let (server, client, io) = prepared().await;
    check(
        server,
        client,
        io,
        |stream| Box::pin(stream.shutdown()),
        Outcome::Shutdown,
    )
    .await;
}

#[tokio::test]
async fn cancelled_refresh_recovers_after_a_blocked_transport_flush() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut client_io, server_io) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut client_io).await;
    let gate = Arc::new(GateState::default());
    let io = BufWriter::with_capacity(32 * 1024, Gate::new(server_io, gate.clone()));
    let mut server = setup.acceptor(true).accept(io).await.unwrap();
    assert_eq!(read_early(&mut server, 13).await, b"early request");
    server.write_all(b"reply").await.unwrap();

    gate.close();
    let sent_before = gate.written();
    let mut cancelled = Box::pin(server.refresh_traffic_keys());
    assert!(poll_fn(|cx| Poll::Ready(cancelled.as_mut().poll(cx).is_pending())).await);
    assert_eq!(gate.written(), sent_before);
    drop(cancelled);

    // The output and handshake survive dropping the future while the
    // transport is blocked. A later refresh must still reach the peer.
    let mut refresh = Box::pin(server.refresh_traffic_keys());
    assert!(poll_fn(|cx| Poll::Ready(refresh.as_mut().poll(cx).is_pending())).await);
    gate.open();
    timeout(LIMIT, async {
        tokio::select! {
            biased;
            result = &mut refresh => {
                panic!("refresh returned before Finished: {result:?}")
            }
            () = receive_data(&mut client, &mut client_io, b"reply") => {}
        }
    })
    .await
    .expect("the blocked half-RTT reply did not reach the peer");
    send(&mut client, &mut client_io).await;
    timeout(LIMIT, refresh).await.unwrap().unwrap();
}
