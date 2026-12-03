//! TLS 1.3 0-RTT data on the unbuffered server through
//! `unbuffered::TlsAcceptor::early_data`: an accept that returns before the
//! handshake completes, the early data reader, 0.5-RTT answers, and what a
//! handshake failure in that phase does.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{self, Read as _, Write as _};
use std::time::Duration;

use browntls_core::server::UnbufferedAcceptor;
use browntls_tokio::unbuffered::{self, LazyConfigAcceptor};
use common::server_early::*;
use common::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

/// Reads what `client` has decrypted, receiving more until `len` bytes came
/// (tickets may come in records of their own, ahead of the data).
async fn client_reads(
    client: &mut browntls_core::ClientConnection,
    c: &mut tokio::io::DuplexStream,
    len: usize,
) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < len {
        let mut chunk = vec![0; len - got.len()];
        match client.reader().read(&mut chunk) {
            Ok(n) => got.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => receive(client, c).await,
            Err(err) => panic!("{err}"),
        }
    }
    got
}

#[tokio::test]
async fn early_data_is_read_and_answered_before_the_clients_finished() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    // The ClientHello and the early data; the client then stays silent.
    send(&mut client, &mut c).await;

    let test = async {
        let mut server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        assert!(server.get_ref().1.is_early_data_accepted());
        assert_eq!(
            read_early_unbuffered(&mut server, 13).await,
            b"early request"
        );
        assert!(server.early_data().is_empty());

        // 0.5-RTT data: written while the client's Finished is still out.
        server.write_all(b"reply").await.unwrap();
        assert!(server.get_ref().1.is_handshaking());

        // The client has the answer before it sent its Finished.
        receive(&mut client, &mut c).await;
        assert!(!client.is_handshaking());
        assert!(client.is_early_data_accepted());
        assert_eq!(client_reads(&mut client, &mut c, 5).await, b"reply");

        // The client's EndOfEarlyData and Finished end the early data.
        client.writer().write_all(b"after").unwrap();
        client.send_close_notify();
        send(&mut client, &mut c).await;
        let mut rest = Vec::new();
        let mut reader = server.early_data_reader().unwrap();
        reader.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        assert!(!server.get_ref().1.is_handshaking());

        // Ordinary reads see only the 1-RTT data.
        let mut after = Vec::new();
        server.read_to_end(&mut after).await.unwrap();
        assert_eq!(after, b"after");
        // The early data reader stays, at end of file.
        let mut rest = Vec::new();
        let mut reader = server.early_data_reader().unwrap();
        reader.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        server.shutdown().await.unwrap();
    };
    timeout(LIMIT, test).await.expect("timed out");
}

#[tokio::test]
async fn an_unbuffered_client_gets_the_answer_to_its_early_data() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (c, s) = duplex(64 * 1024);
    let client_side = async {
        let connector =
            unbuffered::TlsConnector::from(setup.client_config.clone()).early_data(true);
        let mut client = connector.connect(localhost(), c).await.unwrap();
        client.write_all(b"GET /early").await.unwrap();
        let mut reply = [0; 13];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"0.5-RTT reply");
        assert!(client.get_ref().1.is_early_data_accepted());
        client.shutdown().await.unwrap();
        client
    };
    let server_side = async {
        let mut server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        // A request read by its own framing, answered at once.
        let mut reader = server.early_data_reader().unwrap();
        let request = reader.fill_buf().await.unwrap().to_vec();
        assert!(b"GET /early".starts_with(&request) && !request.is_empty());
        reader.consume(request.len());
        let mut rest = vec![0; 10 - request.len()];
        reader.read_exact(&mut rest).await.unwrap();
        server.write_all(b"0.5-RTT reply").await.unwrap();
        server.flush().await.unwrap();
        assert!(!server.get_ref().1.is_handshaking());
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    };
    timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("timed out");
}

#[tokio::test]
async fn without_half_rtt_a_write_waits_for_the_handshake() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;

    let test = async {
        let mut server = setup.unbuffered_acceptor(false).accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        assert_eq!(
            read_early_unbuffered(&mut server, 13).await,
            b"early request"
        );

        // The write cannot go out yet: it is still waiting when the client
        // has the whole server flight, and no answer with it.
        let mut write = Box::pin(server.write_all(b"reply"));
        let client_side = async {
            receive(&mut client, &mut c).await;
            assert!(!client.is_handshaking());
            assert!(matches!(
                client.reader().read(&mut [0; 8]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock
            ));
        };
        tokio::select! {
            biased;
            result = &mut write => panic!("the write did not wait: {result:?}"),
            () = client_side => {}
        }
        send(&mut client, &mut c).await;
        write.await.unwrap();
        assert!(!server.get_ref().1.is_handshaking());
        server.flush().await.unwrap();
        assert_eq!(client_reads(&mut client, &mut c, 5).await, b"reply");
    };
    timeout(LIMIT, test).await.expect("timed out");
}

#[tokio::test]
async fn a_flush_sends_half_rtt_data_before_it_waits_for_the_handshake() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;

    let test = async {
        // A transport that holds what it is given until it is flushed.
        let s = tokio::io::BufWriter::with_capacity(32 * 1024, s);
        let mut server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        assert_eq!(
            read_early_unbuffered(&mut server, 13).await,
            b"early request"
        );
        server.write_all(b"reply").await.unwrap();

        let mut flush = Box::pin(server.flush());
        let client_side = async {
            // The server's flight, which `accept` flushed, then the answer.
            assert_eq!(client_reads(&mut client, &mut c, 5).await, b"reply");
        };
        tokio::select! {
            biased;
            result = &mut flush => panic!("the flush did not wait: {result:?}"),
            () = client_side => {}
        }
        send(&mut client, &mut c).await;
        flush.await.unwrap();
        assert!(!server.get_ref().1.is_handshaking());
    };
    timeout(LIMIT, test).await.expect("timed out");
}

#[tokio::test]
async fn reading_early_data_to_the_end_waits_for_the_handshake() {
    let setup = Setup::new();
    setup.first_connection().await;

    let data = pattern(ALLOWANCE as usize);
    let (c, s) = duplex(64 * 1024);
    let client_side = async {
        let mut client = setup.connector.connect(localhost(), c).await.unwrap();
        client.write_all(&data).await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        assert!(client.get_ref().1.is_early_data_accepted());
        client.write_all(b"after").await.unwrap();
        client.shutdown().await.unwrap();
        client
    };
    let server_side = async {
        let mut server = setup.unbuffered_acceptor(false).accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        let mut early = Vec::new();
        let mut reader = server.early_data_reader().unwrap();
        reader.read_to_end(&mut early).await.unwrap();
        assert!(early == data, "early data differs");
        assert!(!server.get_ref().1.is_handshaking());
        server.write_all(b"reply").await.unwrap();
        server.flush().await.unwrap();
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"after");
    };
    timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("timed out");
}

#[tokio::test]
async fn an_ordinary_read_completes_the_handshake_and_skips_early_data() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (c, s) = duplex(64 * 1024);
    let client_side = async {
        let mut client = setup.connector.connect(localhost(), c).await.unwrap();
        client.write_all(b"early request").await.unwrap();
        client.flush().await.unwrap();
        client.write_all(b"after").await.unwrap();
        client.shutdown().await.unwrap();
        client
    };
    let server_side = async {
        let mut server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"after");
        assert!(!server.get_ref().1.is_handshaking());
        // Still there, for the reader and for `take_early_data`.
        assert_eq!(server.early_data(), b"early request");
        let mut early = [0; 6];
        let mut reader = server.early_data_reader().unwrap();
        reader.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"early ");
        assert_eq!(server.take_early_data(), b"request");
        assert!(server.early_data().is_empty());
    };
    timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("timed out");
}

#[tokio::test]
async fn a_flush_or_a_shutdown_completes_the_handshake() {
    for half_rtt in [false, true] {
        for shutdown in [false, true] {
            let setup = Setup::new();
            setup.first_connection().await;

            let (c, s) = duplex(64 * 1024);
            let client_side = async {
                let mut client = setup.connector.connect(localhost(), c).await.unwrap();
                client.write_all(b"early request").await.unwrap();
                let mut reply = Vec::new();
                if shutdown {
                    client.read_to_end(&mut reply).await.unwrap();
                } else {
                    reply.resize(5, 0);
                    client.read_exact(&mut reply).await.unwrap();
                }
                assert_eq!(reply, b"reply");
                client
            };
            let server_side = async {
                let acceptor = setup.unbuffered_acceptor(half_rtt);
                let mut server = acceptor.accept(s).await.unwrap();
                assert!(server.get_ref().1.is_handshaking());
                if half_rtt {
                    server.write_all(b"reply").await.unwrap();
                    assert!(server.get_ref().1.is_handshaking());
                }
                if shutdown {
                    if !half_rtt {
                        server.write_all(b"reply").await.unwrap();
                    }
                    server.shutdown().await.unwrap();
                } else {
                    server.flush().await.unwrap();
                    assert!(!server.get_ref().1.is_handshaking());
                    if !half_rtt {
                        server.write_all(b"reply").await.unwrap();
                        server.flush().await.unwrap();
                    }
                }
                assert!(!server.get_ref().1.is_handshaking());
                assert_eq!(
                    read_early_unbuffered(&mut server, 13).await,
                    b"early request"
                );
                server
            };
            timeout(LIMIT, async { tokio::join!(client_side, server_side) })
                .await
                .expect("timed out");
        }
    }
}

#[tokio::test]
async fn declined_or_without_the_option_accept_waits_for_the_handshake() {
    for (allowance, option) in [(0, true), (ALLOWANCE, false)] {
        let setup = Setup::new();
        setup.first_connection().await;

        let (c, s) = duplex(64 * 1024);
        let client_side = async {
            let mut client = setup.connector.connect(localhost(), c).await.unwrap();
            client.write_all(b"early request").await.unwrap();
            if allowance == 0 {
                assert!(client.flush().await.is_err());
                assert_eq!(client.acknowledge_rejected_early_data(), Some(13));
                client.write_all(b"early request").await.unwrap();
            }
            client.shutdown().await.unwrap();
            client
        };
        let server_side = async {
            let acceptor = unbuffered::TlsAcceptor::from(setup.server_config(allowance, true))
                .early_data(option);
            let mut server = acceptor.accept(s).await.unwrap();
            assert!(!server.get_ref().1.is_handshaking());
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            if allowance == 0 {
                assert!(server.early_data_reader().is_none());
                assert_eq!(got, b"early request");
            } else {
                // Everything arrived during the handshake.
                assert!(got.is_empty());
                let mut early = Vec::new();
                let mut reader = server.early_data_reader().unwrap();
                reader.read_to_end(&mut early).await.unwrap();
                assert_eq!(early, b"early request");
            }
        };
        timeout(LIMIT, async { tokio::join!(client_side, server_side) })
            .await
            .expect("timed out");
    }
}

#[tokio::test]
async fn the_lazy_acceptor_returns_early_with_the_option() {
    for (half_rtt, option) in [(false, true), (true, true), (true, false)] {
        let setup = Setup::new();
        setup.first_connection().await;

        let (mut c, s) = duplex(64 * 1024);
        let mut client = setup.manual_client(b"early request");
        // The ClientHello and the early data arrive together, so the lazy
        // acceptor reads both; the client then stays silent.
        send(&mut client, &mut c).await;

        let test = async {
            let start = LazyConfigAcceptor::new(UnbufferedAcceptor::default(), s)
                .await
                .unwrap();
            let mut accept = Box::pin(
                start
                    .early_data(option)
                    .into_stream(setup.server_config(ALLOWANCE, half_rtt)),
            );
            if !option {
                // Waits for a Finished the client has not sent.
                assert!(
                    timeout(Duration::from_millis(200), &mut accept)
                        .await
                        .is_err()
                );
                receive(&mut client, &mut c).await;
                send(&mut client, &mut c).await;
            }
            let mut server = accept.await.unwrap();
            assert_eq!(server.get_ref().1.is_handshaking(), option);
            assert_eq!(
                read_early_unbuffered(&mut server, 13).await,
                b"early request"
            );
            if !option {
                return;
            }
            if half_rtt {
                server.write_all(b"reply").await.unwrap();
                assert!(server.get_ref().1.is_handshaking());
            }
            receive(&mut client, &mut c).await;
            assert!(client.is_early_data_accepted());
            send(&mut client, &mut c).await;
            server.flush().await.unwrap();
            assert!(!server.get_ref().1.is_handshaking());
        };
        timeout(LIMIT, test).await.expect("timed out");
    }
}

#[tokio::test]
async fn the_early_phase_survives_a_choppy_transport() {
    for half_rtt in [false, true] {
        let setup = Setup::new();
        setup.first_connection().await;

        let data = pattern(ALLOWANCE as usize);
        let reply = pattern(40_000);
        let (c, s) = duplex(4096);
        let client_side = async {
            let mut client = setup
                .connector
                .connect(localhost(), Choppy::new(c, 97))
                .await
                .unwrap();
            client.write_all(&data).await.unwrap();
            let mut got = vec![0; reply.len()];
            client.read_exact(&mut got).await.unwrap();
            assert!(got == reply, "reply differs");
            assert!(client.get_ref().1.is_early_data_accepted());
            client.write_all(b"after").await.unwrap();
            client.shutdown().await.unwrap();
            client
        };
        let server_side = async {
            let mut server = setup
                .unbuffered_acceptor(half_rtt)
                .accept(Choppy::new(s, 61))
                .await
                .unwrap();
            assert!(server.get_ref().1.is_handshaking());
            // A reader that takes the early data a few bytes at a time.
            let mut early = Vec::new();
            let mut reader = server.early_data_reader().unwrap();
            let mut chunk = [0; 113];
            while early.len() < data.len() {
                let n = reader.read(&mut chunk).await.unwrap();
                assert!(n > 0, "early data ended at {}", early.len());
                early.extend_from_slice(&chunk[..n]);
            }
            assert!(early == data, "early data differs");
            server.write_all(&reply).await.unwrap();
            server.flush().await.unwrap();
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"after");
        };
        timeout(LIMIT, async { tokio::join!(client_side, server_side) })
            .await
            .expect("timed out");
    }
}

#[tokio::test]
async fn a_failed_handshake_ends_the_early_data_and_every_later_operation() {
    // Whether the transport ends or carries bytes that are no TLS record,
    // and whether the early data reader or a flush meets the failure first.
    let cases = [false, true]
        .into_iter()
        .flat_map(|garbage| [false, true].map(|half_rtt| (garbage, half_rtt)))
        .flat_map(|(garbage, half_rtt)| [false, true].map(|flush| (garbage, half_rtt, flush)));
    for (garbage, half_rtt, flush_first) in cases {
        let setup = Setup::new();
        setup.first_connection().await;

        let (mut c, s) = duplex(64 * 1024);
        let mut client = setup.manual_client(b"early request");
        send(&mut client, &mut c).await;
        let acceptor = setup.unbuffered_acceptor(half_rtt);
        let mut server = acceptor.accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());

        let _open = if garbage {
            c.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await
                .unwrap();
            // Stays open: only the TLS state ends the operations.
            Some(c)
        } else {
            drop(c);
            None
        };
        let expect = |err: &io::Error| {
            if garbage {
                assert!(tls_error(err).is_some(), "{err:?}");
            } else {
                assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{err:?}");
            }
        };

        if flush_first {
            let err = timeout(LIMIT, server.flush()).await.unwrap().unwrap_err();
            expect(&err);
        }
        // The early data that arrived is read; then the failure.
        let mut early = Vec::new();
        let mut reader = server.early_data_reader().unwrap();
        let err = timeout(LIMIT, reader.read_to_end(&mut early))
            .await
            .unwrap()
            .unwrap_err();
        expect(&err);
        assert_eq!(early, b"early request", "garbage: {garbage}");

        for _ in 0..2 {
            let mut reader = server.early_data_reader().unwrap();
            let err = timeout(LIMIT, reader.read(&mut [0; 4]))
                .await
                .unwrap()
                .unwrap_err();
            expect(&err);
            let err = timeout(LIMIT, server.read(&mut [0; 4]))
                .await
                .unwrap()
                .unwrap_err();
            expect(&err);
            let err = timeout(LIMIT, server.write(b"more"))
                .await
                .unwrap()
                .unwrap_err();
            expect(&err);
            // A write of nothing too, plain or vectored.
            let err = timeout(LIMIT, server.write(&[]))
                .await
                .unwrap()
                .unwrap_err();
            expect(&err);
            let empty = [io::IoSlice::new(b"")];
            let err = timeout(LIMIT, server.write_vectored(&empty))
                .await
                .unwrap()
                .unwrap_err();
            expect(&err);
            let err = timeout(LIMIT, server.flush()).await.unwrap().unwrap_err();
            expect(&err);
        }
        let err = timeout(LIMIT, server.shutdown())
            .await
            .unwrap()
            .unwrap_err();
        expect(&err);
    }
}

#[tokio::test]
async fn a_replayed_first_flight_is_not_accepted_early() {
    let setup = Setup::new();
    setup.first_connection().await;

    let mut client = setup.manual_client(b"early request");
    let mut first_flight = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut first_flight).unwrap();
    }

    // The genuine attempt: the session leaves the storage, and the early
    // data is read before the handshake completes.
    let (mut c, s) = duplex(64 * 1024);
    c.write_all(&first_flight).await.unwrap();
    let mut server = timeout(LIMIT, setup.unbuffered_acceptor(true).accept(s))
        .await
        .unwrap()
        .unwrap();
    assert!(server.get_ref().1.is_handshaking());
    assert_eq!(
        read_early_unbuffered(&mut server, 13).await,
        b"early request"
    );

    // The same bytes again, to a server sharing the storage: no session,
    // so no early data, and no stream before a handshake that the replay
    // cannot complete.
    let (mut c, s) = duplex(64 * 1024);
    c.write_all(&first_flight).await.unwrap();
    let mut accept = setup.unbuffered_acceptor(true).accept(s);
    assert!(
        timeout(Duration::from_millis(300), &mut accept)
            .await
            .is_err(),
        "a stream was handed out for a replayed flight"
    );
    // The server answered with a full handshake's flight and waits.
    let mut flight = vec![0; 32 * 1024];
    assert!(c.read(&mut flight).await.unwrap() > 0);
    drop(c);
    let err = timeout(LIMIT, accept).await.unwrap().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{err:?}");
}

#[cfg(feature = "tls12")]
#[tokio::test]
async fn a_tls12_connection_is_accepted_after_its_handshake() {
    let setup = Setup::new();
    let version = &browntls_core::version::TLS12;
    let mut config = setup.pki.server_config(version);
    config.max_early_data_size = ALLOWANCE;
    config.send_half_rtt_data = true;
    let acceptor = unbuffered::TlsAcceptor::from(std::sync::Arc::new(config)).early_data(true);

    let (c, s) = duplex(64 * 1024);
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(
            setup.pki.connector(version).connect(localhost(), c),
            acceptor.accept(s)
        )
    })
    .await
    .expect("timed out");
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert!(!server.get_ref().1.is_handshaking());
    assert!(server.early_data_reader().is_none());
    client.write_all(b"plain").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"plain");
}

#[tokio::test]
async fn buffered_reads_and_vectored_writes_work_in_the_early_phase() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (c, s) = duplex(64 * 1024);
    let client_side = async {
        let mut client = setup.connector.connect(localhost(), c).await.unwrap();
        client.write_all(b"early request").await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"half reply");
        client.write_all(b"after").await.unwrap();
        client.shutdown().await.unwrap();
        client
    };
    let server_side = async {
        let mut server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        let bufs = [io::IoSlice::new(b"half "), io::IoSlice::new(b"reply")];
        assert_eq!(server.write_vectored(&bufs).await.unwrap(), 10);
        assert!(server.get_ref().1.is_handshaking());
        // The buffered read completes the handshake and skips early data.
        let chunk = server.fill_buf().await.unwrap().to_vec();
        assert!(!server.get_ref().1.is_handshaking());
        assert!(
            b"after".starts_with(&chunk) && !chunk.is_empty(),
            "{chunk:?}"
        );
        assert_eq!(
            read_early_unbuffered(&mut server, 13).await,
            b"early request"
        );
    };
    timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("timed out");
}

const SECRET_TOKEN: &str = "server-early-data-debug-secret";
const SECRET_REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nAuthorization: Bearer server-early-data-debug-secret\r\n\r\n";

#[tokio::test]
async fn debug_output_omits_early_data() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(SECRET_REQUEST);
    send(&mut client, &mut c).await;
    let acceptor = setup.unbuffered_acceptor(true);
    assert!(format!("{acceptor:?}").contains("early_data: true"));
    let mut server = acceptor.accept(s).await.unwrap();
    assert!(server.get_ref().1.is_handshaking());
    // Let the early data arrive without reading it.
    server
        .early_data_reader()
        .unwrap()
        .fill_buf()
        .await
        .unwrap();
    assert!(!server.early_data().is_empty());

    let numbers: String = SECRET_REQUEST.iter().map(|b| format!("{b}, ")).collect();
    let reveals = |debug: &str| debug.contains(SECRET_TOKEN) || debug.contains(numbers.trim_end());
    for debug in [format!("{server:?}"), format!("{server:#?}")] {
        assert!(!reveals(&debug), "{debug}");
        assert!(debug.contains("early_phase: true"), "{debug}");
    }
    let reader = server.early_data_reader().unwrap();
    assert!(!reveals(&format!("{reader:?}")));
    let parts = server.into_parts();
    assert!(!reveals(&format!("{parts:?}")));
    assert_eq!(parts.early_data, SECRET_REQUEST);
}

#[tokio::test]
async fn a_key_update_completes_the_handshake_first() {
    for half_rtt in [false, true] {
        let setup = Setup::new();
        setup.first_connection().await;

        let (c, s) = duplex(64 * 1024);
        let client_side = async {
            let mut client = setup.connector.connect(localhost(), c).await.unwrap();
            client.write_all(b"early request").await.unwrap();
            let mut reply = [0; 5];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply");
            client.write_all(b"after").await.unwrap();
            client.flush().await.unwrap();
            client
        };
        let server_side = async {
            let mut server = setup.unbuffered_acceptor(half_rtt).accept(s).await.unwrap();
            assert!(server.get_ref().1.is_handshaking());
            // A KeyUpdate needs the client's Finished, 0.5-RTT data or not.
            server.refresh_traffic_keys().await.unwrap();
            assert!(!server.get_ref().1.is_handshaking());
            assert_eq!(server.take_early_data(), b"early request");
            server.write_all(b"reply").await.unwrap();
            server.flush().await.unwrap();
            let mut after = [0; 5];
            server.read_exact(&mut after).await.unwrap();
            assert_eq!(&after, b"after");
        };
        timeout(LIMIT, async { tokio::join!(client_side, server_side) })
            .await
            .expect("timed out");
    }
}
