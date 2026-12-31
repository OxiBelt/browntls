//! A peer that keeps asking for KeyUpdates while it reads nothing: the
//! answers wait for room on a full socket, and reading must stop once
//! they cost more than their budget, then go on once the peer reads.
//!
//! The peer is raw kernel TLS driven from here (with the crate's socket
//! calls), since a browntls connection would not ask again before its
//! earlier request was answered.
//!
//! Also a CertificateRequest made while the socket is full, which waits
//! with the stream and is sent once the client reads.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use browntls_core::kernel::KernelOutput;
use browntls_core::server::PostHandshakeAuthStatus;
use browntls_core::{
    ClientConnection, ProtocolVersion, ServerConfig, ServerConnection, SupportedCipherSuite,
};

use crate::common::{Pki, kernel_tls, localhost, offloadable_suites, tcp_pair};
use crate::{CryptoInfo, KtlsStream, sys};

/// The most KeyUpdate requests the peer sends, each followed by one byte
/// of data (which renews the server's budget of requests). A socket that
/// refused data once may still take small control records (over a
/// thousand answers here when it was not filled again, see [`fill`]), so
/// the peer asks well beyond the budget, or until its own socket has no
/// room.
const CYCLES: usize = 4000;

/// How long reading must make no progress to count as stopped.
const STOPPED: Duration = Duration::from_millis(500);

/// How many writes in a row must find no room for the socket to count as
/// full.
const FULL_AFTER: usize = 50;

/// How long a full socket is left alone before it is tried again: well
/// past the first runs of TCP's window probe timer.
const SETTLED: Duration = Duration::from_secs(1);

const LIMIT: Duration = Duration::from_secs(60);

/// The most outputs that may wait once reading stops: KeyUpdate answers
/// (a record and its transmit keys) up to just past the budget. Fewer
/// wait when the socket took some answers before it filled up.
fn most_waiting() -> usize {
    let answer = 2 * size_of::<KernelOutput>() + 5;
    2 * (crate::outputs::BUDGET / answer + 1)
}

/// Checks the server when its reading stopped after `before` of the
/// `sent` cycles, with `waiting` outputs held back.
fn check_stopped(before: usize, sent: usize, waiting: usize) {
    assert!(
        before < sent,
        "read all {sent} cycles without stopping ({waiting} outputs wait)"
    );
    assert!(
        (1..=most_waiting()).contains(&waiting),
        "{waiting} outputs wait after {before} cycles (at most {})",
        most_waiting()
    );
}

fn tls13_suite() -> Option<SupportedCipherSuite> {
    offloadable_suites()
        .into_iter()
        .find(|suite| suite.version().version == ProtocolVersion::TLSv1_3)
}

fn server_config(pki: &Pki, suite: SupportedCipherSuite) -> ServerConfig {
    let mut config = pki.server_config(suite);
    // Nothing for the raw peer to take in before its handover.
    config.send_tls13_tickets = 0;
    config
}

/// What the test tells the peer, and the peer tells the test.
struct Peer {
    /// How many cycles the peer sent, once it has.
    flooded: mpsc::Receiver<usize>,
    drain: mpsc::Sender<()>,
    handle: thread::JoinHandle<()>,
}

/// Completes a handshake on `tcp`, hands the client's transmit keys to the
/// kernel, then, once `start` fires, sends up to [`CYCLES`] KeyUpdate
/// requests each followed by one byte (fewer if its socket fills up first),
/// and reads nothing until told to drain (then discards what arrives until
/// `drain` is dropped).
fn peer(
    pki: &Pki,
    suite: SupportedCipherSuite,
    mut tcp: TcpStream,
    start: mpsc::Receiver<()>,
) -> Peer {
    let config = Arc::new(pki.client_config(suite));
    let (flooded_tx, flooded) = mpsc::channel();
    let (drain, drain_rx) = mpsc::channel::<()>();
    let handle = thread::spawn(move || {
        let mut conn = ClientConnection::new(config, localhost()).unwrap();
        while conn.is_handshaking() || conn.wants_write() {
            conn.complete_io(&mut tcp).unwrap();
        }
        let (secrets, mut kernel) = conn.dangerous_into_kernel_connection().unwrap();
        let fd = tcp.as_fd();
        sys::set_ulp_tls(fd).unwrap();
        let (seq, tx) = &secrets.tx;
        let info = CryptoInfo::new(ProtocolVersion::TLSv1_3, tx, *seq).unwrap();
        sys::set_crypto_info(fd, false, info.as_bytes()).unwrap();
        start.recv().unwrap();
        tcp.set_nonblocking(true).unwrap();
        let mut sent = 0;
        'flood: for _ in 0..CYCLES {
            // The connection rotates its transmit key; the record says
            // `update_requested` whatever it would have sent. No room
            // ends the flood: nothing more is sent after it.
            kernel.refresh_traffic_keys().unwrap();
            while let Some(output) = kernel.pop_output() {
                match output {
                    KernelOutput::Record { payload, .. } => {
                        assert_eq!(payload.first(), Some(&24), "a KeyUpdate");
                        match sys::send_record(fd, 22, &[24, 0, 0, 1, 1]) {
                            Ok(()) => {}
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break 'flood,
                            Err(err) => panic!("peer send: {err}"),
                        }
                    }
                    KernelOutput::TxKeys(secrets) => {
                        let info = CryptoInfo::new(ProtocolVersion::TLSv1_3, &secrets, 0).unwrap();
                        sys::set_crypto_info(fd, false, info.as_bytes()).unwrap();
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            match sys::send(fd, b"x") {
                Ok(1) => sent += 1,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                other => panic!("peer send: {other:?}"),
            }
        }
        flooded_tx.send(sent).unwrap();
        // Reading starts only when told; the raw bytes are discarded.
        drain_rx.recv().unwrap();
        tcp.set_nonblocking(false).unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut sink = vec![0; 1 << 16];
        loop {
            match tcp.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if matches!(drain_rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
                        break;
                    }
                }
                Err(err) => panic!("peer read: {err}"),
            }
        }
    });
    Peer {
        flooded,
        drain,
        handle,
    }
}

/// One read on the non-blocking `tls`: `None` when it would block.
fn read_once<S: AsFd, D: browntls_core::SideData>(tls: &mut KtlsStream<S, D>) -> Option<usize> {
    let mut buf = [0; 4096];
    match tls.read(&mut buf) {
        Ok(0) => panic!("unexpected end"),
        Ok(n) => Some(n),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => None,
        Err(err) => panic!("read: {err}"),
    }
}

/// Fills a socket whose peer reads nothing, through `write` (one
/// non-blocking write): large, then small, writes until [`FULL_AFTER`] in
/// a row find no room, retrying after a pause each time. Returns the bytes
/// written.
///
/// Each refused write is tried again: TCP goes on sending what is queued
/// as far as the peer's window allows, which leaves room behind the first
/// refusal, and small control records fit in it.
fn fill(mut write: impl FnMut(&[u8]) -> io::Result<usize>) -> usize {
    let chunk = vec![7; 1 << 16];
    let mut filled = 0;
    for len in [chunk.len(), 64] {
        let mut refused = 0;
        while refused < FULL_AFTER {
            match write(&chunk[..len]) {
                Ok(n) => {
                    filled += n;
                    refused = 0;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    refused += 1;
                    thread::sleep(Duration::from_millis(2));
                }
                Err(err) => panic!("{err}"),
            }
        }
    }
    filled
}

/// [`fill`] until the socket has no room for good. Without anyone reading,
/// room (32 KiB was measured on Linux 7.3) can still appear once after
/// `fill` has given up, about when TCP's window probe timer first runs out
/// (200 ms). So the socket is filled again after a longer pause, until
/// that finds no room.
fn fill_for_good(mut write: impl FnMut(&[u8]) -> io::Result<usize>) -> usize {
    let mut filled = 0;
    loop {
        let more = fill(&mut write);
        if more == 0 {
            return filled;
        }
        filled += more;
        thread::sleep(SETTLED);
    }
}

#[test]
fn ktls_stream_stops_reading_while_answers_wait() {
    if !kernel_tls() {
        return;
    }
    let Some(suite) = tls13_suite() else {
        return;
    };
    let pki = Pki::new();
    let (client_tcp, server_tcp) = tcp_pair();
    let (start, start_rx) = mpsc::channel();
    let peer = peer(&pki, suite, client_tcp, start_rx);

    let conn = ServerConnection::new(Arc::new(server_config(&pki, suite))).unwrap();
    let mut tls = KtlsStream::new(conn, server_tcp).unwrap();
    tls.get_ref().set_nonblocking(true).unwrap();
    let filled = fill(|data| tls.write(data));
    eprintln!("socket full after {filled} bytes");
    start.send(()).unwrap();
    let sent = peer.flooded.recv_timeout(LIMIT).unwrap();

    // Read until nothing more comes for a while.
    let mut before = 0;
    let mut since = Instant::now();
    while since.elapsed() < STOPPED {
        match read_once(&mut tls) {
            Some(n) => {
                before += n;
                since = Instant::now();
            }
            None => thread::sleep(Duration::from_millis(5)),
        }
    }
    check_stopped(before, sent, tls.waiting_len());

    // Once the peer reads, the answers go out and reading goes on.
    peer.drain.send(()).unwrap();
    let deadline = Instant::now() + LIMIT;
    let mut total = before;
    while total < sent {
        assert!(Instant::now() < deadline, "reading did not resume: {total}");
        match read_once(&mut tls) {
            Some(n) => total += n,
            None => thread::sleep(Duration::from_millis(1)),
        }
    }
    assert_eq!(total, sent);
    drop(peer.drain);
    drop(tls);
    peer.handle.join().unwrap();
}

#[cfg(feature = "tokio")]
#[test]
fn async_ktls_stream_stops_reading_while_answers_wait() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    if !kernel_tls() {
        return;
    }
    let Some(suite) = tls13_suite() else {
        return;
    };
    let pki = Pki::new();
    let (client_tcp, server_tcp) = tcp_pair();
    let (start, start_rx) = mpsc::channel();
    let peer = peer(&pki, suite, client_tcp, start_rx);
    let config = Arc::new(server_config(&pki, suite));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        server_tcp.set_nonblocking(true).unwrap();
        let tcp = tokio::net::TcpStream::from_std(server_tcp).unwrap();
        let stream = timeout(LIMIT, browntls_tokio::TlsAcceptor::from(config).accept(tcp))
            .await
            .unwrap()
            .unwrap();
        let mut tls = timeout(LIMIT, crate::AsyncKtlsStream::from_server(stream))
            .await
            .unwrap()
            .unwrap();
        // The peer reads nothing: write until a write stays pending.
        let chunk = vec![7; 1 << 16];
        let mut filled = 0;
        while let Ok(written) = timeout(Duration::from_millis(50), tls.write(&chunk)).await {
            filled += written.unwrap();
        }
        // A pending write waits for Tokio to report the socket writable,
        // which takes a third of its buffer free; it does not try again
        // when TCP has made less room by sending what is queued. Answers
        // would fit there, so the socket is filled up with sends of its
        // own, reported to the stream.
        filled += fill(|data| {
            let sent = sys::send(tls.get_ref().as_fd(), data)?;
            tls.records_sent(u64::try_from(sent.div_ceil(1 << 14)).unwrap())?;
            Ok(sent)
        });
        eprintln!("socket full after {filled} bytes");
        start.send(()).unwrap();
        let (peer, sent) = tokio::task::spawn_blocking(move || {
            let sent = peer.flooded.recv_timeout(LIMIT).unwrap();
            (peer, sent)
        })
        .await
        .unwrap();
        let mut buf = [0; 4096];
        let mut before = 0;
        loop {
            match timeout(STOPPED, tls.read(&mut buf)).await {
                Ok(Ok(0)) => panic!("unexpected end"),
                Ok(Ok(n)) => before += n,
                Ok(Err(err)) => panic!("read: {err}"),
                Err(_) => break,
            }
        }
        check_stopped(before, sent, tls.waiting_len());

        // Once the peer reads, the answers go out and reading goes on:
        // the read is woken by room to send, and the records the kernel
        // already holds are read without new arrivals.
        peer.drain.send(()).unwrap();
        let mut total = before;
        while total < sent {
            match timeout(LIMIT, tls.read(&mut buf)).await {
                Ok(Ok(0)) => panic!("unexpected end"),
                Ok(Ok(n)) => total += n,
                Ok(Err(err)) => panic!("read: {err}"),
                Err(_) => panic!("reading did not resume: {total}"),
            }
        }
        assert_eq!(total, sent);
        drop(peer.drain);
        drop(tls);
        peer.handle.join().unwrap();
    });
}

/// Reads `n` bytes on a thread of its own, then writes `reply`.
fn read_then_reply(
    mut client: KtlsStream<TcpStream, browntls_core::client::ClientConnectionData>,
    n: usize,
    reply: &'static [u8],
) -> thread::JoinHandle<()> {
    client.get_ref().set_read_timeout(Some(LIMIT)).unwrap();
    thread::spawn(move || {
        crate::common::read_n(&mut client, n).unwrap();
        client.write_all(reply).unwrap();
    })
}

/// A client that hands its connection over and gives it back.
fn offloaded_client(
    pki: &Pki,
    suite: SupportedCipherSuite,
    tcp: TcpStream,
) -> thread::JoinHandle<KtlsStream<TcpStream, browntls_core::client::ClientConnectionData>> {
    let config = Arc::new(pki.post_handshake_auth_client_config(suite));
    thread::spawn(move || {
        let conn = ClientConnection::new(config, localhost()).unwrap();
        KtlsStream::new(conn, tcp).unwrap()
    })
}

#[test]
fn a_certificate_request_waits_for_room() {
    if !kernel_tls() {
        return;
    }
    let Some(suite) = tls13_suite() else {
        return;
    };
    let pki = Pki::new();
    let (client_tcp, server_tcp) = tcp_pair();
    let client = offloaded_client(&pki, suite, client_tcp);
    let config = Arc::new(pki.deferred_client_auth_server_config(suite));
    let mut tls = KtlsStream::new(ServerConnection::new(config).unwrap(), server_tcp).unwrap();
    let client = client.join().unwrap();

    tls.get_ref().set_nonblocking(true).unwrap();
    let filled = fill_for_good(|data| tls.write(data));
    tls.request_client_auth().unwrap();
    assert_ne!(tls.waiting_len(), 0, "the request found room");
    let status = |tls: &KtlsStream<_, _>| tls.kernel_connection().post_handshake_auth_status();
    assert_eq!(status(&tls), Some(PostHandshakeAuthStatus::Requested));

    // Nothing overtakes the request: the client meets it before the byte.
    let client = read_then_reply(client, filled + 1, b"me");
    let deadline = Instant::now() + LIMIT;
    while let Err(err) = tls.write(b"?") {
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(Instant::now() < deadline, "the request did not go out");
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(tls.waiting_len(), 0);
    tls.get_ref().set_nonblocking(false).unwrap();
    tls.get_ref().set_read_timeout(Some(LIMIT)).unwrap();
    assert_eq!(crate::common::read_n(&mut tls, 2).unwrap(), b"me");
    assert_eq!(status(&tls), Some(PostHandshakeAuthStatus::Authenticated));
    client.join().unwrap();
}

#[cfg(feature = "tokio")]
#[test]
fn a_certificate_request_on_a_tokio_socket_waits_for_room() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    if !kernel_tls() {
        return;
    }
    let Some(suite) = tls13_suite() else {
        return;
    };
    let pki = Pki::new();
    let (client_tcp, server_tcp) = tcp_pair();
    let client = offloaded_client(&pki, suite, client_tcp);
    let config = Arc::new(pki.deferred_client_auth_server_config(suite));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        server_tcp.set_nonblocking(true).unwrap();
        let tcp = tokio::net::TcpStream::from_std(server_tcp).unwrap();
        let accept = browntls_tokio::TlsAcceptor::from(config).accept(tcp);
        let stream = timeout(LIMIT, accept).await.unwrap().unwrap();
        let handover = crate::AsyncKtlsStream::from_server(stream);
        let mut tls = timeout(LIMIT, handover).await.unwrap().unwrap();
        let client = client.join().unwrap();

        // Sends of the socket's own, as in the test above.
        let filled = fill_for_good(|data| {
            let sent = sys::send(tls.get_ref().as_fd(), data)?;
            tls.records_sent(u64::try_from(sent.div_ceil(1 << 14)).unwrap())?;
            Ok(sent)
        });
        tls.request_client_auth().unwrap();
        assert_ne!(tls.waiting_len(), 0, "the request found room");

        let client = read_then_reply(client, filled + 1, b"me");
        timeout(LIMIT, tls.flush()).await.unwrap().unwrap();
        assert_eq!(tls.waiting_len(), 0);
        timeout(LIMIT, tls.write_all(b"?")).await.unwrap().unwrap();
        let mut buf = [0; 2];
        let read = timeout(LIMIT, tls.read_exact(&mut buf)).await;
        assert_eq!(read.unwrap().unwrap(), 2);
        assert_eq!(&buf, b"me");
        assert_eq!(
            tls.kernel_connection().post_handshake_auth_status(),
            Some(PostHandshakeAuthStatus::Authenticated)
        );
        client.join().unwrap();
    });
}
