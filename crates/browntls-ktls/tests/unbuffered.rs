//! Handovers of unbuffered connections (`KtlsStream::from_unbuffered`) to
//! the running kernel over loopback TCP: both ends offloaded, a kernel
//! server against a userspace client whose data travels with its Finished
//! or as 0-RTT data, a driver's buffers taken over with a partial record,
//! and refusals that return the parts.
//!
//! The tests that need kernel TLS are skipped without the `tls` module
//! unless `BROWNTLS_KTLS_REQUIRED=1`.

#![cfg(all(target_os = "linux", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::thread;

use browntls_core::client::{ClientConnectionData, UnbufferedClientConnection};
use browntls_core::server::{
    ServerConnectionData, ServerSessionMemoryCache, UnbufferedServerConnection,
};
use browntls_core::unbuffered::{
    ConnectionState, EncodeError, InsufficientSizeError, UnbufferedStatus,
};
use browntls_core::{
    ClientConnection, ProtocolVersion, ServerConnection, StreamOwned, SupportedCipherSuite,
};
use browntls_ktls::{KtlsStream, UnbufferedHandoffError, UnbufferedParts};
use common::*;

const LEN: usize = 200_000;

fn tls13(suite: SupportedCipherSuite) -> bool {
    suite.version().version == ProtocolVersion::TLSv1_3
}

fn unbuffered_client(
    pki: &Pki,
    suite: SupportedCipherSuite,
    tcp: TcpStream,
) -> KtlsStream<TcpStream, ClientConnectionData> {
    let config = Arc::new(pki.client_config(suite));
    let conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
    KtlsStream::from_unbuffered(conn, tcp, UnbufferedParts::default()).unwrap()
}

fn unbuffered_server(
    pki: &Pki,
    suite: SupportedCipherSuite,
    tcp: TcpStream,
) -> KtlsStream<TcpStream, ServerConnectionData> {
    let conn = UnbufferedServerConnection::new(Arc::new(pki.server_config(suite))).unwrap();
    KtlsStream::from_unbuffered(conn, tcp, UnbufferedParts::default()).unwrap()
}

#[test]
fn unbuffered_ends_offloaded_for_every_suite() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in offloadable_suites() {
        let (client_tcp, server_tcp) = tcp_pair();
        let up = pattern(LEN, 11);
        let down = pattern(LEN, 12);
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut tls = unbuffered_server(&pki, suite, server_tcp);
                assert_eq!(tls.early_data_len(), 0);
                assert_eq!(read_n(&mut tls, LEN).unwrap(), up, "{suite:?}");
                if tls13(suite) {
                    tls.refresh_traffic_keys().unwrap();
                }
                tls.write_all(&down).unwrap();
                let mut rest = Vec::new();
                tls.read_to_end(&mut rest).unwrap();
                assert!(rest.is_empty());
                tls.send_close_notify().unwrap();
            });
            let mut tls = unbuffered_client(&pki, suite, client_tcp);
            tls.write_all(&up).unwrap();
            assert_eq!(read_n(&mut tls, LEN).unwrap(), down, "{suite:?}");
            if tls13(suite) {
                assert!(tls.kernel_connection().tls13_tickets_received() > 0);
            }
            tls.send_close_notify().unwrap();
            let mut rest = Vec::new();
            tls.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
            server.join().unwrap();
        });
    }
}

/// A kernel server against a userspace client whose first data travels
/// with its Finished: the drain takes it, and the stream returns it first.
#[test]
fn unbuffered_server_returns_data_sent_with_the_finished() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in offloadable_suites() {
        let (client_tcp, server_tcp) = tcp_pair();
        let up = pattern(LEN, 13);
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut tls = unbuffered_server(&pki, suite, server_tcp);
                assert_eq!(read_n(&mut tls, LEN).unwrap(), up, "{suite:?}");
                tls.write_all(b"done").unwrap();
                tls.send_close_notify().unwrap();
            });
            let conn =
                ClientConnection::new(Arc::new(pki.client_config(suite)), localhost()).unwrap();
            let mut tls = StreamOwned::new(conn, client_tcp);
            // Queued during the handshake, sent right after Finished.
            tls.conn.writer().write_all(&up[..1000]).unwrap();
            tls.write_all(&up[1000..]).unwrap();
            assert_eq!(read_n(&mut tls, 4).unwrap(), b"done");
            server.join().unwrap();
            tls.sock.shutdown(Shutdown::Both).unwrap();
        });
    }
}

/// 0-RTT data a server accepted comes first out of the kernel stream,
/// which tells how much of it there is: for an unbuffered server through
/// the drain, for a buffered one through `KtlsStream::new`.
#[test]
fn accepted_early_data_comes_first_and_is_counted() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let Some(suite) = offloadable_suites().into_iter().find(|s| tls13(*s)) else {
        return;
    };
    for unbuffered in [true, false] {
        let mut client_config = pki.client_config(suite);
        client_config.enable_early_data = true;
        let client_config = Arc::new(client_config);
        let mut server_config = pki.server_config(suite);
        server_config.max_early_data_size = 1024;
        server_config.session_storage = ServerSessionMemoryCache::new(8);
        let server_config = Arc::new(server_config);

        // A first connection leaves the client a ticket.
        let (client_tcp, server_tcp) = tcp_pair();
        thread::scope(|scope| {
            scope.spawn(|| {
                let conn = ServerConnection::new(server_config.clone()).unwrap();
                let mut tls = StreamOwned::new(conn, server_tcp);
                tls.write_all(b"t").unwrap();
                tls.conn.send_close_notify();
                tls.flush().unwrap();
            });
            let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
            let mut tls = StreamOwned::new(conn, client_tcp);
            let mut got = Vec::new();
            tls.read_to_end(&mut got).unwrap();
            assert_eq!(got, b"t");
        });

        let (client_tcp, server_tcp) = tcp_pair();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut tls = if unbuffered {
                    let conn = UnbufferedServerConnection::new(server_config.clone()).unwrap();
                    KtlsStream::from_unbuffered(conn, server_tcp, UnbufferedParts::default())
                        .unwrap()
                } else {
                    let conn = ServerConnection::new(server_config.clone()).unwrap();
                    KtlsStream::new(conn, server_tcp).unwrap()
                };
                assert_eq!(tls.early_data_len(), b"early request".len());
                let expected = b"early request and more";
                assert_eq!(read_n(&mut tls, expected.len()).unwrap(), expected);
                tls.write_all(b"answer").unwrap();
                tls.send_close_notify().unwrap();
            });
            let mut conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
            conn.early_data()
                .expect("the ticket allows 0-RTT data")
                .write_all(b"early request")
                .unwrap();
            let mut tls = StreamOwned::new(conn, client_tcp);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            assert!(tls.conn.is_early_data_accepted());
            tls.write_all(b" and more").unwrap();
            assert_eq!(read_n(&mut tls, 6).unwrap(), b"answer");
            server.join().unwrap();
        });
    }
}

/// Copies the connection's queued records behind `out`.
fn encode_into(out: &mut Vec<u8>, mut encode: impl FnMut(&mut [u8]) -> Result<usize, EncodeError>) {
    let start = out.len();
    out.resize(start + 5, 0);
    let n = match encode(&mut out[start..]) {
        Ok(n) => n,
        Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
            out.resize(start + required_size, 0);
            encode(&mut out[start..]).unwrap()
        }
        Err(err) => panic!("{err:?}"),
    };
    out.truncate(start + n);
}

/// A client's own driver completes the handshake reading as much as the
/// socket gives (records behind the handshake too) and stops with part of
/// a record buffered, plaintext not read and its first data encrypted and
/// not yet written: the handover takes all of that over.
#[test]
fn a_drivers_buffers_are_taken_over() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in offloadable_suites() {
        let (mut client_tcp, server_tcp) = tcp_pair();
        let down = pattern(LEN, 14);
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let conn = ServerConnection::new(Arc::new(pki.server_config(suite))).unwrap();
                let mut tls = StreamOwned::new(conn, server_tcp);
                tls.write_all(&down).unwrap();
                assert_eq!(read_n(&mut tls, 2).unwrap(), b"go");
                tls.conn.send_close_notify();
                tls.flush().unwrap();
                let mut rest = Vec::new();
                tls.read_to_end(&mut rest).unwrap();
            });
            let config = Arc::new(pki.client_config(suite));
            let mut conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
            let mut parts = UnbufferedParts::default();
            // The driver: until the connection may write, then "go"
            // encrypted into the outgoing buffer and nothing written.
            loop {
                let UnbufferedStatus { discard, state } =
                    conn.process_tls_records(&mut parts.incoming_tls);
                match state.unwrap() {
                    ConnectionState::ReadTraffic(record) => {
                        parts.plaintext.extend_from_slice(record.payload());
                    }
                    ConnectionState::EncodeTlsData(mut encoder) => {
                        encode_into(&mut parts.outgoing_tls, |room| encoder.encode(room));
                    }
                    ConnectionState::TransmitTlsData(transmit) => {
                        client_tcp.write_all(&parts.outgoing_tls).unwrap();
                        parts.outgoing_tls.clear();
                        transmit.done();
                    }
                    ConnectionState::BlockedHandshake => {
                        let mut chunk = [0; 4096];
                        let n = client_tcp.read(&mut chunk).unwrap();
                        assert_ne!(n, 0);
                        parts.incoming_tls.extend_from_slice(&chunk[..n]);
                    }
                    ConnectionState::WriteTraffic(mut writer) => {
                        let start = parts.outgoing_tls.len();
                        parts.outgoing_tls.resize(start + 1024, 0);
                        let n = writer
                            .encrypt(b"go", &mut parts.outgoing_tls[start..])
                            .unwrap();
                        parts.outgoing_tls.truncate(start + n);
                        parts.incoming_tls.drain(..discard);
                        break;
                    }
                    other => panic!("{other:?}"),
                }
                parts.incoming_tls.drain(..discard);
            }
            // Read ahead into the next record, without processing it.
            let mut chunk = [0; 3];
            client_tcp.read_exact(&mut chunk).unwrap();
            parts.incoming_tls.extend_from_slice(&chunk);

            let mut tls = KtlsStream::from_unbuffered(conn, client_tcp, parts).unwrap();
            assert_eq!(read_n(&mut tls, LEN).unwrap(), down, "{suite:?}");
            let mut rest = Vec::new();
            tls.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
            tls.send_close_notify().unwrap();
            drop(tls);
            server.join().unwrap();
        });
    }
}

/// A connection that cannot be offloaded comes back before anything is
/// taken from it, with the parts as they were.
#[test]
fn a_refused_unbuffered_handover_returns_the_parts() {
    let pki = Pki::new();
    let suite = offloadable_suites()[0];
    let mut config = pki.client_config(suite);
    config.enable_secret_extraction = false;
    let conn = UnbufferedClientConnection::new(Arc::new(config), localhost()).unwrap();
    let (client_tcp, _server_tcp) = tcp_pair();
    let parts = UnbufferedParts {
        incoming_tls: vec![22, 3, 3],
        outgoing_tls: vec![1, 2],
        plaintext: b"plain".to_vec(),
        early_data: Vec::new(),
    };
    match KtlsStream::from_unbuffered(conn, client_tcp, parts) {
        Err(UnbufferedHandoffError::Refused { parts, error, .. }) => {
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
            assert_eq!(parts.incoming_tls, [22, 3, 3]);
            assert_eq!(parts.outgoing_tls, [1, 2]);
            assert_eq!(parts.plaintext, b"plain");
        }
        other => panic!("{other:?}"),
    }
}

/// A peer that fails the handshake: the drain writes its alert and the
/// connection's error comes back with the connection.
#[test]
fn a_failed_handshake_is_refused_with_the_error() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let other = Pki::new();
    let suite = offloadable_suites()[0];
    let (client_tcp, server_tcp) = tcp_pair();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let conn = ServerConnection::new(Arc::new(other.server_config(suite))).unwrap();
            let mut tls = StreamOwned::new(conn, server_tcp);
            let mut rest = Vec::new();
            assert!(tls.read_to_end(&mut rest).is_err());
        });
        let config = Arc::new(pki.client_config(suite));
        let conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
        match KtlsStream::from_unbuffered(conn, client_tcp, UnbufferedParts::default()) {
            Err(UnbufferedHandoffError::Refused { error, socket, .. }) => {
                assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
                assert!(
                    error
                        .get_ref()
                        .is_some_and(|inner| inner.is::<browntls_core::Error>())
                );
                socket.shutdown(Shutdown::Both).unwrap();
            }
            other => panic!("{other:?}"),
        }
        server.join().unwrap();
    });
}
