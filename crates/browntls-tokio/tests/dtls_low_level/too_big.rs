//! A transport that refuses datagrams over a size as too big (`EMSGSIZE`):
//! the driver's handshake output backs off and the handshake completes,
//! while application data refused that way fails its operation and the
//! connection goes on.

use std::future::Future;
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use browntls_core::dtls::{ClientConnection, ServerConnection, is_datagram_too_big};
use browntls_tokio::dtls::low_level::{DatagramTransport, DtlsDriver};
use tokio::io::ReadBuf;
use tokio::time::timeout;

use super::cancel::cancel_pending;
use super::common::{Pki, localhost};
use super::net::{self, Link};
use super::{LIMIT, client_config, handshake, memory_pair, server_config};

/// The platform's `EMSGSIZE` (or `WSAEMSGSIZE`), as `is_datagram_too_big`
/// recognises it; `None` where it recognises none.
fn too_big_error() -> Option<io::Error> {
    (1..=10_040)
        .map(io::Error::from_raw_os_error)
        .find(is_datagram_too_big)
}

/// A link that refuses datagrams longer than `limit` with `EMSGSIZE`,
/// counting them in `refused`, holds back those longer than `held_over`,
/// and passes the others on.
struct Refusing {
    inner: Link,
    held_over: Arc<AtomicUsize>,
    limit: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
}

impl Refusing {
    fn new(inner: Link, limit: usize) -> Self {
        Self {
            inner,
            held_over: Arc::new(AtomicUsize::new(usize::MAX)),
            limit: Arc::new(AtomicUsize::new(limit)),
            refused: Arc::default(),
        }
    }
}

impl DatagramTransport for Refusing {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_recv(cx, buf)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        if datagram.len() > self.held_over.load(Ordering::SeqCst) {
            // The tests poll again: no wakeup.
            return Poll::Pending;
        }
        if datagram.len() > self.limit.load(Ordering::SeqCst) {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Poll::Ready(Err(too_big_error().expect("EMSGSIZE")));
        }
        self.inner.poll_send(cx, datagram)
    }
}

/// The server's flight (its certificate chain) exceeds what the link
/// takes, below the 1200-byte MTU it is configured with: refused, it backs
/// off to 548 bytes and the handshake completes.
#[tokio::test(start_paused = true)]
async fn a_handshake_too_big_for_the_link_backs_off_and_completes() {
    if too_big_error().is_none() {
        return;
    }
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_link, server_link) = net::pair();
        let server_link = Refusing::new(server_link, 600);
        let refused = server_link.refused.clone();
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        let mut client = DtlsDriver::new(conn, client_link);
        let conn = ServerConnection::new(server_config(&pki), b"in-memory peer").unwrap();
        let mut server = DtlsDriver::new(conn, server_link);
        assert_eq!(server.get_ref().1.mtu(), 1200);
        handshake(&mut client, &mut server).await;
        assert!(refused.load(Ordering::SeqCst) > 0, "nothing was refused");
        // The configured size stays; only handshake output backed off.
        assert_eq!(server.get_ref().1.mtu(), 1200);

        client.send(b"ping").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"ping");
        server.send(b"pong").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"pong");
    })
    .await
    .unwrap();
}

/// Application data over the limit fails its send (or, sealed by a
/// cancelled send, the next operation) and is dropped; the driver goes on.
#[tokio::test(start_paused = true)]
async fn application_data_too_big_fails_its_operation_and_the_driver_goes_on() {
    if too_big_error().is_none() {
        return;
    }
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client, mut server) = memory_pair(&pki);
        let parts = client.into_parts();
        let link = Refusing::new(parts.transport, usize::MAX);
        let (limit, refused) = (link.limit.clone(), link.refused.clone());
        let mut client = DtlsDriver::new(parts.connection, link);
        client.set_timeout(Some(LIMIT));
        handshake(&mut client, &mut server).await;
        client.send(b"settle").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"settle");
        assert_eq!(refused.load(Ordering::SeqCst), 0);

        // The send's own datagram: its error, and nothing stays pending.
        limit.store(200, Ordering::SeqCst);
        let err = client.send(&[7; 500]).await.unwrap_err();
        assert!(is_datagram_too_big(&err), "{err:?}");
        assert_eq!(refused.load(Ordering::SeqCst), 1);
        client.send(b"small").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"small");

        // A cancelled send's datagram fails the operation that sends it.
        let gate = client.get_ref().0.inner.gate.clone();
        limit.store(usize::MAX, Ordering::SeqCst);
        gate.close();
        cancel_pending(client.send(&[8; 500])).await;
        limit.store(200, Ordering::SeqCst);
        gate.open();
        let err = client.recv().await.unwrap_err();
        assert!(is_datagram_too_big(&err), "{err:?}");
        assert_eq!(refused.load(Ordering::SeqCst), 2);

        // Neither refused datagram arrives, and both directions still work.
        client.send(b"after").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"after");
        server.send(b"reply").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"reply");
        server.set_timeout(Some(Duration::from_millis(50)));
        let err = server.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    })
    .await
    .unwrap();
}

/// The connection's own output that waits for the transport while the MTU
/// shrinks, to the minimum here, and is then refused fails no operation: it
/// is written again at the new size.
#[tokio::test(start_paused = true)]
async fn output_from_before_a_smaller_mtu_is_written_again() {
    if too_big_error().is_none() {
        return;
    }
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_link, server_link) = net::pair();
        let server_link = Refusing::new(server_link, usize::MAX);
        let (limit, refused) = (server_link.limit.clone(), server_link.refused.clone());
        let held_over = server_link.held_over.clone();
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        let mut client = DtlsDriver::new(conn, client_link);
        let conn = ServerConnection::new(server_config(&pki), b"in-memory peer").unwrap();
        let mut server = DtlsDriver::new(conn, server_link);
        // The cookie exchange passes; the start of the flight that answers
        // the second ClientHello is held back.
        cancel_pending(client.complete_handshake()).await;
        cancel_pending(server.complete_handshake()).await;
        cancel_pending(client.complete_handshake()).await;
        held_over.store(1000, Ordering::SeqCst);
        cancel_pending(server.complete_handshake()).await;

        server.get_mut().1.set_mtu(256).unwrap();
        limit.store(256, Ordering::SeqCst);
        held_over.store(usize::MAX, Ordering::SeqCst);
        handshake(&mut client, &mut server).await;
        assert_eq!(refused.load(Ordering::SeqCst), 1);
    })
    .await
    .unwrap();
}

/// Under 256 bytes nothing smaller is left: the server's operation fails
/// with `EMSGSIZE` at once, without spinning, and keeps the connection;
/// later operations meet the same refusal until the retransmission limit
/// fails it.
#[tokio::test(start_paused = true)]
async fn output_with_nothing_smaller_left_fails_each_operation_until_the_limit() {
    if too_big_error().is_none() {
        return;
    }
    // Paused time: the retransmissions take about five minutes of it.
    timeout(Duration::from_secs(3600), async {
        let pki = Pki::new();
        let (client_link, server_link) = net::pair();
        let server_link = Refusing::new(server_link, usize::MAX);
        let (limit, refused) = (server_link.limit.clone(), server_link.refused.clone());
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        // Kept alive, so that the link stays open, but polled only for its
        // two ClientHellos.
        let mut client = DtlsDriver::new(conn, client_link);
        let conn = ServerConnection::new(server_config(&pki), b"in-memory peer").unwrap();
        let mut server = DtlsDriver::new(conn, server_link);
        // The cookie exchange passes; the flight that answers the second
        // ClientHello meets the limit.
        cancel_pending(client.complete_handshake()).await;
        cancel_pending(server.complete_handshake()).await;
        cancel_pending(client.complete_handshake()).await;
        limit.store(200, Ordering::SeqCst);

        // 1200, 548 and 256 bytes are refused within one poll.
        let mut cx = Context::from_waker(Waker::noop());
        let first = pin!(server.complete_handshake()).poll(&mut cx);
        match first {
            Poll::Ready(Err(err)) => assert!(is_datagram_too_big(&err), "{err:?}"),
            other => panic!("expected EMSGSIZE at once, got {other:?}"),
        }
        assert_eq!(refused.load(Ordering::SeqCst), 3);
        assert!(server.get_ref().1.is_handshaking());

        let mut refusals = 1;
        let end = loop {
            let err = server.complete_handshake().await.unwrap_err();
            if !is_datagram_too_big(&err) {
                break err;
            }
            refusals += 1;
            assert!(refusals < 1000, "the refusals never end");
        };
        assert!(refusals > 1, "no operation after the first was refused");
        // The retransmission limit failed the connection, for good.
        assert_eq!(end.kind(), io::ErrorKind::InvalidData, "{end:?}");
        let again = server.complete_handshake().await.unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::InvalidData);
        drop(client);
    })
    .await
    .unwrap();
}
