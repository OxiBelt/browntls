//! Cooperative scheduling of the unbuffered streams: with the `coop`
//! feature a task cannot keep a worker to itself through them, even over a
//! transport that is always ready and takes no part in Tokio's task budget.
//! Without the feature the same operations run on for as long as they are
//! ready. The counterpart of `coop.rs`, which covers the streams at the
//! crate root.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;

use browntls_core::server::UnbufferedAcceptor;
use browntls_tokio::unbuffered::{
    ClientTlsStream, LazyConfigAcceptor, ServerTlsStream, TlsAcceptor, TlsConnector,
};
use common::coop::{
    BUDGET, RawPipe, SMALL_RECORD, assert_budgeted, assert_budgeted_in_every_poll,
    count_reads_per_poll, drain_budget, raw_pair, read_filling,
};
use common::{Pki, localhost, pattern};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const VERSION: &browntls_core::SupportedProtocolVersion = &browntls_core::version::TLS13;

fn connector(pki: &Pki) -> TlsConnector {
    TlsConnector::from(Arc::new(pki.client_config(VERSION)))
}

fn acceptor(pki: &Pki) -> TlsAcceptor {
    TlsAcceptor::from(Arc::new(pki.server_config(VERSION)))
}

/// A connected unbuffered client and server over a [`RawPipe`] pair; the
/// client's transport reads return at most `max_read` bytes.
async fn tls_pair(max_read: usize) -> (ClientTlsStream<RawPipe>, ServerTlsStream<RawPipe>) {
    let pki = Pki::new();
    let (client_io, server_io) = raw_pair(max_read);
    let accept = tokio::spawn(acceptor(&pki).accept(server_io));
    let client = connector(&pki)
        .connect(localhost(), client_io)
        .await
        .unwrap();
    (client, accept.await.unwrap().unwrap())
}

/// Reads `len` bytes one at a time, in a task of its own. Returns the bytes
/// and how many reads completed in each poll of the task.
async fn read_bytewise<S>(mut stream: S, len: usize) -> (Vec<u8>, Vec<usize>)
where
    S: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut bytes = Vec::new();
        let mut counts = Vec::new();
        poll_fn(|cx| {
            let mut count = 0;
            let poll = loop {
                let mut byte = [0u8];
                let mut buf = ReadBuf::new(&mut byte);
                match Pin::new(&mut stream).poll_read(cx, &mut buf) {
                    Poll::Ready(result) => {
                        result.unwrap();
                        bytes.push(byte[0]);
                        count += 1;
                        if bytes.len() == len {
                            break Poll::Ready(());
                        }
                    }
                    Poll::Pending => break Poll::Pending,
                }
            };
            counts.push(count);
            poll
        })
        .await;
        (bytes, counts)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn reads_of_decrypted_plaintext_spend_the_budget() {
    const LEN: usize = 4096;
    let (client, mut server) = tls_pair(usize::MAX).await;
    // One record: the first read decrypts all of it, and the rest of the
    // reads never touch the transport.
    server.write_all(&pattern(LEN)).await.unwrap();
    server.flush().await.unwrap();

    let (bytes, counts) = read_bytewise(client, LEN).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&counts, BUDGET);
}

#[tokio::test]
async fn reads_of_a_read_half_spend_the_budget() {
    const LEN: usize = 4096;
    let (client, mut server) = tls_pair(usize::MAX).await;
    server.write_all(&pattern(LEN)).await.unwrap();
    server.flush().await.unwrap();

    let (read, _write) = client.into_split();
    let (bytes, counts) = read_bytewise(read, LEN).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&counts, BUDGET);
}

#[cfg(feature = "coop")]
#[tokio::test]
async fn an_unconstrained_task_reads_on() {
    const LEN: usize = 4096;
    let (mut client, mut server) = tls_pair(usize::MAX).await;
    server.write_all(&pattern(LEN)).await.unwrap();
    server.flush().await.unwrap();

    let reading = tokio::task::coop::unconstrained(async move {
        let mut count = 0;
        poll_fn(|cx| {
            for _ in 0..LEN {
                let mut byte = [0u8];
                let mut buf = ReadBuf::new(&mut byte);
                assert!(Pin::new(&mut client).poll_read(cx, &mut buf).is_ready());
                count += 1;
            }
            Poll::Ready(())
        })
        .await;
        count
    });
    assert_eq!(tokio::spawn(reading).await.unwrap(), LEN);
}

#[tokio::test]
async fn writes_spend_the_budget() {
    const WRITES: usize = 1000;
    let (mut client, _server) = tls_pair(usize::MAX).await;

    let counts = tokio::spawn(async move {
        let mut counts = Vec::new();
        let mut written = 0;
        poll_fn(|cx| {
            let mut count = 0;
            let poll = loop {
                match Pin::new(&mut client).poll_write(cx, b"x") {
                    Poll::Ready(result) => {
                        assert_eq!(result.unwrap(), 1);
                        written += 1;
                        count += 1;
                        if written == WRITES {
                            break Poll::Ready(());
                        }
                    }
                    Poll::Pending => break Poll::Pending,
                }
            };
            counts.push(count);
            poll
        })
        .await;
        counts
    })
    .await
    .unwrap();
    assert_eq!(counts.iter().sum::<usize>(), WRITES);
    assert_budgeted(&counts, BUDGET);
}

#[tokio::test]
async fn lent_reads_and_flushes_spend_the_budget_on_the_server() {
    const LEN: usize = 4096;
    const FLUSHES: usize = 1000;
    let (mut client, mut server) = tls_pair(usize::MAX).await;
    client.write_all(&pattern(LEN)).await.unwrap();
    client.flush().await.unwrap();

    let (bytes, reads, flushes) = tokio::spawn(async move {
        let mut bytes = Vec::new();
        let mut reads = Vec::new();
        poll_fn(|cx| {
            let mut count = 0;
            let poll = loop {
                match Pin::new(&mut server).poll_fill_buf(cx) {
                    Poll::Ready(chunk) => {
                        bytes.push(chunk.unwrap()[0]);
                        Pin::new(&mut server).consume(1);
                        count += 1;
                        if bytes.len() == LEN {
                            break Poll::Ready(());
                        }
                    }
                    Poll::Pending => break Poll::Pending,
                }
            };
            reads.push(count);
            poll
        })
        .await;

        let mut flushes = Vec::new();
        let mut flushed = 0;
        poll_fn(|cx| {
            let mut count = 0;
            let poll = loop {
                match Pin::new(&mut server).poll_flush(cx) {
                    Poll::Ready(result) => {
                        result.unwrap();
                        flushed += 1;
                        count += 1;
                        if flushed == FLUSHES {
                            break Poll::Ready(());
                        }
                    }
                    Poll::Pending => break Poll::Pending,
                }
            };
            flushes.push(count);
            poll
        })
        .await;
        (bytes, reads, flushes)
    })
    .await
    .unwrap();
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&reads, BUDGET);
    assert_budgeted(&flushes, BUDGET);
}

#[tokio::test]
async fn a_read_left_waiting_by_the_transport_takes_nothing_from_the_budget() {
    // A buffered server, whose connection writes a record by hand.
    let pki = Pki::new();
    let (client_io, server_io) = raw_pair(usize::MAX);
    let accept = tokio::spawn(pki.acceptor(VERSION).accept(server_io));
    let mut client = connector(&pki)
        .connect(localhost(), client_io)
        .await
        .unwrap();
    let server = accept.await.unwrap().unwrap();
    // A record the client receives in two parts.
    let (server_io, mut connection) = server.into_inner();
    std::io::Write::write_all(&mut connection.writer(), b"hello").unwrap();
    let mut record = Vec::new();
    while connection.wants_write() {
        connection.write_tls(&mut record).unwrap();
    }
    let rest = record.split_off(record.len() - 10);
    let deliver = |bytes: &[u8]| {
        let mut channel = server_io.outgoing.lock().unwrap();
        channel.bytes.extend(bytes);
        if let Some(waker) = channel.reader.take() {
            waker.wake();
        }
    };
    deliver(&record);

    let reads = client.get_ref().0.reads.clone();
    let (mut client, left) = tokio::spawn(async move {
        let left = poll_fn(|cx| {
            // The first transport read is free and returns what was
            // delivered. The second takes a unit, finds the transport not
            // ready and gives the unit back.
            let before = reads.load(Ordering::Relaxed);
            let mut byte = [0u8];
            let mut buf = ReadBuf::new(&mut byte);
            assert!(Pin::new(&mut client).poll_read(cx, &mut buf).is_pending());
            assert_eq!(reads.load(Ordering::Relaxed) - before, 1);
            Poll::Ready(drain_budget(cx))
        })
        .await;
        (client, left)
    })
    .await
    .unwrap();
    assert_eq!(left, BUDGET);

    deliver(&rest);
    let mut hello = [0; 5];
    client.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"hello");
}

/// Runs `check` in the first poll of a new task, once it took every unit
/// of the task's budget, and returns `state` once the spent budget
/// rescheduled the task.
#[cfg(feature = "coop")]
async fn with_spent_budget<S: Send + 'static>(
    mut state: S,
    check: impl FnOnce(&mut S, &mut std::task::Context<'_>) + Send + 'static,
) -> S {
    let task = tokio::spawn(async move {
        let mut check = Some(check);
        poll_fn(|cx| match check.take() {
            Some(check) => {
                assert_eq!(drain_budget(cx), BUDGET);
                check(&mut state, cx);
                Poll::Pending
            }
            // The spent budget rescheduled the task.
            None => Poll::Ready(()),
        })
        .await;
        state
    });
    tokio::time::timeout(std::time::Duration::from_secs(60), task)
        .await
        .expect("the spent budget did not reschedule the task")
        .unwrap()
}

/// How many bytes `io` wrote that its peer did not read yet.
#[cfg(feature = "coop")]
fn written(io: &RawPipe) -> usize {
    io.outgoing.lock().unwrap().bytes.len()
}

/// How many TLS bytes the stream holds unwritten, from its `Debug` output.
#[cfg(feature = "coop")]
fn unsent(stream: &impl std::fmt::Debug) -> usize {
    let debug = format!("{stream:?}");
    let rest = debug.split("unsent: ").nth(1).expect("an outgoing buffer");
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

#[cfg(feature = "coop")]
#[tokio::test]
async fn an_operation_started_without_budget_changes_nothing() {
    let (client, mut server) = tls_pair(usize::MAX).await;
    server.write_all(b"pong").await.unwrap();
    server.flush().await.unwrap();

    let mut client = with_spent_budget(client, |client, cx| {
        let reads = client.get_ref().0.reads.load(Ordering::Relaxed);
        let wrote = written(client.get_ref().0);
        let mut byte = [0u8];
        let mut buf = ReadBuf::new(&mut byte);
        assert!(Pin::new(&mut *client).poll_read(cx, &mut buf).is_pending());
        assert!(buf.filled().is_empty());
        assert!(Pin::new(&mut *client).poll_fill_buf(cx).is_pending());
        assert!(Pin::new(&mut *client).poll_write(cx, b"lost?").is_pending());
        let slices = [std::io::IoSlice::new(b"lo"), std::io::IoSlice::new(b"st?")];
        assert!(
            Pin::new(&mut *client)
                .poll_write_vectored(cx, &slices)
                .is_pending()
        );
        assert!(Pin::new(&mut *client).poll_flush(cx).is_pending());
        assert!(Pin::new(&mut *client).poll_shutdown(cx).is_pending());
        // Empty writes move nothing and complete, as at the crate root.
        let poll = Pin::new(&mut *client).poll_write(cx, b"");
        assert!(matches!(poll, Poll::Ready(Ok(0))), "{poll:?}");
        let empty = [std::io::IoSlice::new(b"")];
        let poll = Pin::new(&mut *client).poll_write_vectored(cx, &empty);
        assert!(matches!(poll, Poll::Ready(Ok(0))), "{poll:?}");
        // Each of these would complete at once if it went ahead: the
        // KeyUpdate queue step, a heartbeat request the connection refuses
        // (none was negotiated), and the outcome of an early phase there
        // never was.
        assert!(
            std::pin::pin!(client.refresh_traffic_keys())
                .poll(cx)
                .is_pending()
        );
        assert!(
            std::pin::pin!(client.send_heartbeat_request(b"beat", 16))
                .poll(cx)
                .is_pending()
        );
        assert!(
            std::pin::pin!(client.finish_early_data())
                .poll(cx)
                .is_pending()
        );
        // Nothing reached the transport or the connection.
        assert_eq!(client.get_ref().0.reads.load(Ordering::Relaxed), reads);
        assert_eq!(written(client.get_ref().0), wrote);
        assert_eq!(unsent(&*client), 0);
    })
    .await;

    // None of the refused operations left a trace.
    assert_eq!(unsent(&client), 0);
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut ping = [0; 4];
    server.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");
    let mut pong = [0; 4];
    client.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
}

#[cfg(feature = "coop")]
#[tokio::test]
async fn a_handshake_started_without_budget_changes_nothing() {
    let pki = Pki::new();
    let (client_io, server_io) = raw_pair(usize::MAX);
    let to_client = client_io.incoming.clone();

    // A connect: no ClientHello goes out.
    let connect = Box::pin(connector(&pki).connect(localhost(), client_io));
    let (mut connect, server_io) = with_spent_budget((connect, server_io), |state, cx| {
        let (connect, server_io) = state;
        assert!(connect.as_mut().poll(cx).is_pending());
        assert_eq!(server_io.incoming.lock().unwrap().bytes.len(), 0);
    })
    .await;
    assert!(poll_fn(|cx| Poll::Ready(connect.as_mut().poll(cx).is_pending())).await);
    let hello = server_io.incoming.lock().unwrap().bytes.len();
    assert!(hello > 0);

    // A lazy acceptor: the ClientHello is not read.
    let lazy = LazyConfigAcceptor::new(UnbufferedAcceptor::new(), server_io);
    let lazy = with_spent_budget(lazy, move |lazy, cx| {
        assert!(Pin::new(&mut *lazy).poll(cx).is_pending());
        let io = lazy.take_io().unwrap();
        assert_eq!(io.incoming.lock().unwrap().bytes.len(), hello);
        assert_eq!(io.reads.load(Ordering::Relaxed), 0);
        *lazy = LazyConfigAcceptor::new(UnbufferedAcceptor::new(), io);
    })
    .await;

    // An accept: the ClientHello is not answered.
    let start = lazy.await.unwrap();
    let accept = start.into_stream(Arc::new(pki.server_config(VERSION)));
    let accept = with_spent_budget(accept, move |accept, cx| {
        assert!(Pin::new(&mut *accept).poll(cx).is_pending());
        assert_eq!(to_client.lock().unwrap().bytes.len(), 0);
    })
    .await;

    let (client, server) = tokio::join!(connect, accept);
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut ping = [0; 4];
    server.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");
}

// In the tests below the transport hands the reader a little at a time
// and is always ready, so one poll would read on until the operation
// completed. A poll's first read is free and each later one takes a unit.

#[tokio::test]
async fn a_server_read_of_many_small_records_spends_the_budget() {
    const LEN: usize = 4096;
    let pki = Pki::new();
    let (server_io, client_io) = raw_pair(SMALL_RECORD);
    let reads = server_io.reads.clone();
    let accept = tokio::spawn(acceptor(&pki).accept(server_io));
    let mut client = connector(&pki)
        .connect(localhost(), client_io)
        .await
        .unwrap();
    let server = accept.await.unwrap().unwrap();
    for byte in pattern(LEN) {
        client.write_all(&[byte]).await.unwrap();
        client.flush().await.unwrap();
    }

    let (bytes, counts) = count_reads_per_poll(read_filling(server, LEN), reads).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted_in_every_poll(&counts);
}

#[tokio::test]
async fn a_read_of_many_small_records_spends_the_budget() {
    const LEN: usize = 4096;
    let (client, mut server) = tls_pair(SMALL_RECORD).await;
    for byte in pattern(LEN) {
        server.write_all(&[byte]).await.unwrap();
        server.flush().await.unwrap();
    }

    // Each transport read returns one record, which has plaintext for the
    // caller: reading on is what fills the caller's large buffer.
    let reads = client.get_ref().0.reads.clone();
    let (bytes, counts) = count_reads_per_poll(read_filling(client, LEN), reads).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted_in_every_poll(&counts);
}

#[tokio::test]
async fn a_lent_read_of_many_small_records_spends_the_budget() {
    const LEN: usize = 2000;
    let (mut client, mut server) = tls_pair(SMALL_RECORD).await;
    for byte in pattern(LEN) {
        server.write_all(&[byte]).await.unwrap();
        server.flush().await.unwrap();
    }

    // Each lent read takes one record in, with the poll's first transport
    // read free: it completes as one operation.
    let reads = client.get_ref().0.reads.clone();
    let read = async move {
        let mut bytes = Vec::new();
        poll_fn(|cx| {
            while bytes.len() < LEN {
                match Pin::new(&mut client).poll_fill_buf(cx) {
                    Poll::Ready(chunk) => {
                        let chunk = chunk.unwrap();
                        assert!(!chunk.is_empty(), "end of file");
                        let len = chunk.len();
                        bytes.extend_from_slice(chunk);
                        Pin::new(&mut client).consume(len);
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            Poll::Ready(())
        })
        .await;
        bytes
    };
    let (bytes, counts) = count_reads_per_poll(read, reads).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&counts, BUDGET);
}

#[tokio::test]
async fn a_read_that_needs_many_transport_reads_spends_the_budget() {
    const LEN: usize = 4096;
    let (client, mut server) = tls_pair(1).await;
    server.write_all(&pattern(LEN)).await.unwrap();
    server.flush().await.unwrap();

    let reads = client.get_ref().0.reads.clone();
    let (bytes, counts) = count_reads_per_poll(read_filling(client, LEN), reads).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&counts, 1 + BUDGET);
}

#[tokio::test]
async fn a_handshake_in_small_pieces_spends_the_budget() {
    let pki = Pki::new();
    let (client_io, server_io) = raw_pair(1);
    let reads = client_io.reads.clone();
    let accept = tokio::spawn(acceptor(&pki).accept(server_io));

    // The server writes its whole flight at once, so the client can read
    // it, a byte at a time, in one poll.
    let connect = connector(&pki).connect(localhost(), client_io);
    let (result, counts) = count_reads_per_poll(connect, reads).await;
    let mut client = result.unwrap();
    let mut server = accept.await.unwrap().unwrap();
    // The first read of every poll is free, not only of the first: the
    // polls that read before the last read 1 + BUDGET times each.
    assert_budgeted(&counts, 1 + BUDGET);
    if cfg!(feature = "coop") {
        let reading: Vec<usize> = counts.iter().copied().filter(|&n| n > 0).collect();
        let (_last, full) = reading.split_last().unwrap();
        assert!(full.len() > 1, "{counts:?}");
        assert!(full.iter().all(|&n| n == 1 + BUDGET), "{counts:?}");
    }

    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut ping = [0; 4];
    server.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");
}

#[tokio::test]
async fn a_client_hello_in_small_pieces_spends_the_budget() {
    let pki = Pki::new();
    let (server_io, client_io) = raw_pair(1);
    let reads = server_io.reads.clone();

    // The client's first poll writes its whole ClientHello into the pipe.
    let mut connect = Box::pin(connector(&pki).connect(localhost(), client_io));
    assert!(poll_fn(|cx| Poll::Ready(connect.as_mut().poll(cx).is_pending())).await);

    let lazy = LazyConfigAcceptor::new(UnbufferedAcceptor::new(), server_io);
    let (start, counts) = count_reads_per_poll(lazy, reads).await;
    let start = start.unwrap();
    assert_eq!(start.client_hello().server_name(), Some("localhost"));
    assert_budgeted(&counts, 1 + BUDGET);

    let config = Arc::new(pki.server_config(VERSION));
    let (client, server) = tokio::join!(connect, start.into_stream(config));
    client.unwrap();
    server.unwrap();
}

/// A server stream returned in its early phase over a transport whose
/// reads return one early data record each, with `len` one-byte records of
/// early data on their way, all but the first after the accept. Returns the
/// stream and the transport's read counter.
async fn early_server(
    setup: &common::server_early::Setup,
    len: usize,
) -> (
    ServerTlsStream<RawPipe>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::io::Write as _;

    setup.first_connection().await;
    let mut client = setup.manual_client(&[]);
    let mut early = client.early_data().unwrap();
    for byte in pattern(len) {
        early.write_all(&[byte]).unwrap();
    }
    let mut tls = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut tls).unwrap();
    }
    let rest = (len - 1) * SMALL_RECORD;
    let (server_io, mut client_io) = raw_pair(SMALL_RECORD);
    let reads = server_io.reads.clone();
    client_io.write_all(&tls[..tls.len() - rest]).await.unwrap();
    let server = setup
        .unbuffered_acceptor(false)
        .accept(server_io)
        .await
        .unwrap();
    assert!(server.get_ref().1.is_handshaking());
    client_io.write_all(&tls[tls.len() - rest..]).await.unwrap();
    (server, reads)
}

// An early data read returns once a record of early data arrived: each
// read completes as one operation, with its transport read free.

#[tokio::test]
async fn a_server_early_data_read_of_many_small_records_spends_the_budget() {
    const LEN: usize = 2000;
    let setup = common::server_early::Setup::new();
    let (mut server, reads) = early_server(&setup, LEN).await;

    let read = async move { read_filling(server.early_data_reader().unwrap(), LEN).await };
    let (bytes, counts) = count_reads_per_poll(read, reads).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&counts, BUDGET);
}

#[tokio::test]
async fn a_split_server_early_data_read_of_many_small_records_spends_the_budget() {
    const LEN: usize = 2000;
    let setup = common::server_early::Setup::new();
    let (server, reads) = early_server(&setup, LEN).await;

    let read = async move {
        let (mut read, _write) = server.into_split();
        let reader = read.early_data_reader().await.unwrap().unwrap();
        read_filling(reader, LEN).await
    };
    let (bytes, counts) = count_reads_per_poll(read, reads).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&counts, BUDGET);
}

#[tokio::test]
async fn a_lent_early_data_read_of_many_small_records_spends_the_budget() {
    const LEN: usize = 2000;
    let setup = common::server_early::Setup::new();
    let (mut server, reads) = early_server(&setup, LEN).await;

    let read = async move {
        let mut reader = server.early_data_reader().unwrap();
        let mut bytes = Vec::new();
        poll_fn(|cx| {
            while bytes.len() < LEN {
                match Pin::new(&mut reader).poll_fill_buf(cx) {
                    Poll::Ready(chunk) => {
                        let chunk = chunk.unwrap();
                        assert!(!chunk.is_empty(), "end of file");
                        let len = chunk.len();
                        bytes.extend_from_slice(chunk);
                        Pin::new(&mut reader).consume(len);
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            Poll::Ready(())
        })
        .await;
        bytes
    };
    let (bytes, counts) = count_reads_per_poll(read, reads).await;
    assert_eq!(bytes, pattern(LEN));
    assert_budgeted(&counts, BUDGET);
}
