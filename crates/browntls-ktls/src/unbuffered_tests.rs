//! The drain of an unbuffered connection without a kernel: it completes
//! the handshake, takes the plaintext received on the way and reads up to
//! a record boundary and no further, which a peer that keeps sending makes
//! visible in the bytes left on the socket.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::Shutdown;
use std::sync::Arc;
use std::thread;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::{ServerConnection, StreamOwned};

use crate::common::{Pki, localhost, offloadable_suites, pattern, tcp_pair};
use crate::stream::Handover;
use crate::unbuffered::{UnbufferedParts, ready};

/// Reads whole records until the end of the stream; fails on a record
/// that starts or ends anywhere else.
fn whole_records(socket: &mut impl Read) -> usize {
    let mut rest = Vec::new();
    socket.read_to_end(&mut rest).unwrap();
    let mut records = 0;
    let mut at = 0;
    while at < rest.len() {
        let header = &rest[at..at + 5];
        assert!(
            matches!(header[0], 21..=23),
            "not a record header: {header:?}"
        );
        at += 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
        records += 1;
    }
    assert_eq!(at, rest.len(), "the stream ends inside a record");
    records
}

#[test]
fn the_drain_stops_at_a_record_boundary_for_every_suite() {
    let pki = Pki::new();
    for suite in offloadable_suites() {
        let (mut client_tcp, server_tcp) = tcp_pair();
        let sent = pattern(3 * 16_384 + 100, 7);
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let conn = ServerConnection::new(Arc::new(pki.server_config(suite))).unwrap();
                let mut tls = StreamOwned::new(conn, server_tcp);
                // Records of every size, then close_notify and FIN.
                for chunk in sent.chunks(9000) {
                    tls.write_all(chunk).unwrap();
                }
                tls.conn.send_close_notify();
                tls.flush().unwrap();
                tls.sock.shutdown(Shutdown::Write).unwrap();
                let mut rest = Vec::new();
                let _ = tls.sock.read_to_end(&mut rest);
            });
            let config = Arc::new(pki.client_config(suite));
            let mut conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
            let mut parts = UnbufferedParts::default();
            ready(&mut conn, &mut client_tcp, &mut parts).unwrap();
            assert!(conn.handoff_blocker().is_none(), "{suite:?}");
            assert!(parts.incoming_tls.is_empty() && parts.outgoing_tls.is_empty());

            // Part of the next record, as a driver that read ahead holds
            // it: the drain completes and processes that record only.
            let mut partial = [0; 7];
            client_tcp.read_exact(&mut partial).unwrap();
            parts.incoming_tls.extend_from_slice(&partial);
            ready(&mut conn, &mut client_tcp, &mut parts).unwrap();
            assert!(conn.handoff_blocker().is_none(), "{suite:?}");
            assert!(parts.incoming_tls.is_empty());
            assert!(parts.early_data.is_empty());
            assert!(sent.starts_with(&parts.plaintext), "{suite:?}");

            let left = whole_records(&mut client_tcp);
            if parts.plaintext.len() < sent.len() {
                assert!(left > 0, "{suite:?}");
            }
            client_tcp.shutdown(Shutdown::Both).unwrap();
            server.join().unwrap();
        });
    }
}

#[test]
fn a_peer_that_closes_inside_a_record_fails_the_drain() {
    let pki = Pki::new();
    let suite = offloadable_suites()[0];
    let (mut client_tcp, server_tcp) = tcp_pair();
    thread::scope(|scope| {
        scope.spawn(|| {
            let conn = ServerConnection::new(Arc::new(pki.server_config(suite))).unwrap();
            let mut tls = StreamOwned::new(conn, server_tcp);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            tls.sock.write_all(&[23, 3, 3, 0, 40, 1, 2]).unwrap();
            tls.sock.shutdown(Shutdown::Both).unwrap();
        });
        let config = Arc::new(pki.client_config(suite));
        let mut conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
        let mut parts = UnbufferedParts::default();
        let err = loop {
            // The handshake may end before the bytes arrive: the next
            // drain then finds them.
            match ready(&mut conn, &mut client_tcp, &mut parts) {
                Ok(()) => {
                    let mut byte = [0; 1];
                    let n = client_tcp.read(&mut byte).unwrap();
                    assert_eq!(n, 1, "the peer's bytes never came");
                    parts.incoming_tls.extend_from_slice(&byte);
                }
                Err(err) => break err,
            }
        };
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof, "{err}");
        assert_eq!(parts.incoming_tls, [23, 3, 3, 0, 40, 1, 2]);
    });
}

/// A retry after the drain saw the peer's close_notify, as when bytes
/// behind it arrive late, refuses without reading on: the connection
/// reports the close_notify only once, its state still tells.
#[test]
fn a_retry_after_close_notify_reads_nothing_more() {
    let pki = Pki::new();
    let suite = offloadable_suites()[0];
    let (mut client_tcp, server_tcp) = tcp_pair();
    client_tcp
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    thread::scope(|scope| {
        scope.spawn(|| {
            let conn = ServerConnection::new(Arc::new(pki.server_config(suite))).unwrap();
            let mut tls = StreamOwned::new(conn, server_tcp);
            tls.write_all(b"bye").unwrap();
            tls.conn.send_close_notify();
            tls.flush().unwrap();
            // Part of a record after the close_notify, the socket held
            // open: reading for the rest of it would wait.
            tls.sock.write_all(&[23, 3, 3, 0, 40, 1, 2]).unwrap();
            tls.sock
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut rest = Vec::new();
            let _ = tls.sock.read_to_end(&mut rest);
        });
        let config = Arc::new(pki.client_config(suite));
        let mut conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
        let mut parts = UnbufferedParts::default();
        let err = loop {
            match ready(&mut conn, &mut client_tcp, &mut parts) {
                Ok(()) => {
                    let mut byte = [0; 1];
                    let n = client_tcp.read(&mut byte).unwrap();
                    assert_eq!(n, 1, "the peer's bytes never came");
                    parts.incoming_tls.extend_from_slice(&byte);
                }
                Err(err) => break err,
            }
        };
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::Unsupported
            ),
            "{err}"
        );
        assert_eq!(parts.plaintext, b"bye");
        // Nothing read past what was handed in: the rest of the partial
        // record is still on the socket.
        let partial = [23, 3, 3, 0, 40, 1, 2];
        let held = parts.incoming_tls.len();
        assert_eq!(parts.incoming_tls, partial[..held]);
        let mut rest = vec![0; partial.len() - held];
        client_tcp.read_exact(&mut rest).unwrap();
        assert_eq!(rest, partial[held..]);
        client_tcp.shutdown(Shutdown::Both).unwrap();
    });
}
