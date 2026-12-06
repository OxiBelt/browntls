//! `unbuffered::ServerTlsStream::into_split`: the halves of an unbuffered
//! server stream, in an ordinary connection and in the early phase that
//! `unbuffered::TlsAcceptor::early_data` opens (early data read through the
//! read half, 0.5-RTT answers from the write half, a handshake failure).

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{self, Read as _, Write as _};
use std::time::Duration;

use browntls_core::version::TLS13;
use browntls_tokio::unbuffered::{TlsAcceptor, TlsConnector};
use common::server_early::*;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_halves_carry_both_directions_and_reunite() {
    let pki = Pki::new();
    let connector = TlsConnector::from(std::sync::Arc::new(pki.client_config(&TLS13)));
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(pki.server_config(&TLS13)));
    let (c, s) = duplex(4096);
    let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
    let (mut client, server) = (client.unwrap(), server.unwrap());

    let (mut read, mut write) = server.into_split();
    assert!(read.is_pair_of(&write));
    assert!(write.is_pair_of(&read));
    // No early data on this connection.
    assert!(read.early_data_reader().await.unwrap().is_none());

    // More than the transport holds, both ways at once: neither direction
    // may wait for the other.
    let data = pattern(256 * 1024);
    let reader = tokio::spawn(async move {
        let mut got = vec![0; 256 * 1024];
        read.read_exact(&mut got).await.unwrap();
        (read, got)
    });
    let expected = data.clone();
    let writer = tokio::spawn(async move {
        write.write_all(&expected).await.unwrap();
        write.flush().await.unwrap();
        write
    });
    let (mut client_read, mut client_write) = client.into_split();
    let to_server = data.clone();
    let client_writer = tokio::spawn(async move {
        client_write.write_all(&to_server).await.unwrap();
        client_write.flush().await.unwrap();
        client_write
    });
    let mut from_server = vec![0; data.len()];
    timeout(LIMIT, client_read.read_exact(&mut from_server))
        .await
        .unwrap()
        .unwrap();
    assert!(from_server == data);
    let (read, got) = timeout(LIMIT, reader).await.unwrap().unwrap();
    assert!(got == data);
    let mut write = timeout(LIMIT, writer).await.unwrap().unwrap();
    let client_write = timeout(LIMIT, client_writer).await.unwrap().unwrap();
    client = client_read.reunite(client_write).unwrap();

    // The halves reach the stream's own methods.
    let handshaking = write
        .with_stream(|stream| stream.get_ref().1.is_handshaking())
        .await
        .unwrap();
    assert!(!handshaking);

    let mut server = read.reunite(write).unwrap();
    server.write_all(b"whole").await.unwrap();
    server.shutdown().await.unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"whole");
}

#[tokio::test]
async fn halves_of_two_streams_do_not_reunite() {
    let pki = Pki::new();
    let connector = TlsConnector::from(std::sync::Arc::new(pki.client_config(&TLS13)));
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(pki.server_config(&TLS13)));
    let mut servers = Vec::new();
    let mut clients = Vec::new();
    for _ in 0..2 {
        let (c, s) = duplex(4096);
        let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
        clients.push(client.unwrap());
        servers.push(server.unwrap());
    }
    let (read_a, write_a) = servers.remove(0).into_split();
    let (read_b, write_b) = servers.remove(0).into_split();
    assert!(!read_a.is_pair_of(&write_b));
    let err = read_a.reunite(write_b).unwrap_err();
    assert!(err.to_string().contains("not the two halves"));
    let browntls_tokio::ReuniteError(read_a, write_b) = err;
    read_a.reunite(write_a).unwrap();
    read_b.reunite(write_b).unwrap();
}

/// The read half reads the early data while the write half answers it as
/// 0.5-RTT data; the write half's flush completes the handshake, which
/// ends the early data of the reader waiting on another task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_data_is_read_by_the_read_half_and_answered_by_the_write_half() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;
    let server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
    assert!(server.get_ref().1.is_handshaking());

    let (mut read, mut write) = server.into_split();
    let reader = tokio::spawn(async move {
        let mut early = read
            .early_data_reader()
            .await?
            .expect("early data accepted");
        let _ = format!("{early:?}");
        let mut request = [0; 13];
        early.read_exact(&mut request).await?;
        assert_eq!(&request, b"early request");
        // Reading to the end waits for the handshake.
        let mut rest = Vec::new();
        early.read_to_end(&mut rest).await?;
        assert!(rest.is_empty());
        let handshaking = read
            .with_stream(|stream| stream.get_ref().1.is_handshaking())
            .await?;
        assert!(!handshaking, "the early data ended during the handshake");
        io::Result::Ok(read)
    });

    // 0.5-RTT data: written while the client's Finished is still out.
    write.write_all(b"reply").await.unwrap();
    let handshaking = write
        .with_stream(|stream| stream.get_ref().1.is_handshaking())
        .await
        .unwrap();
    assert!(handshaking);
    assert_eq!(client_reads(&mut client, &mut c, 5).await, b"reply");
    assert!(!client.is_handshaking());
    assert!(client.is_early_data_accepted());

    // The flush waits for the client's Finished, on this task, while the
    // reader waits on the other.
    let writer = tokio::spawn(async move {
        write.flush().await?;
        io::Result::Ok(write)
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.writer().write_all(b"after").unwrap();
    send(&mut client, &mut c).await;

    let mut write = timeout(LIMIT, writer)
        .await
        .expect("the writer was never woken")
        .unwrap()
        .unwrap();
    let mut read = timeout(LIMIT, reader)
        .await
        .expect("the reader was never woken")
        .unwrap()
        .unwrap();
    let handshaking = read
        .with_stream(|stream| stream.get_ref().1.is_handshaking())
        .await
        .unwrap();
    assert!(!handshaking);

    // Ordinary reads see only the 1-RTT data.
    let mut got = [0; 5];
    timeout(LIMIT, read.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"after");
    // The reader still exists after the handshake, and is at its end.
    let mut early = read.early_data_reader().await.unwrap().unwrap();
    assert_eq!(early.read(&mut [0; 4]).await.unwrap(), 0);

    write.write_all(b"1-rtt").await.unwrap();
    write.flush().await.unwrap();
    assert_eq!(client_reads(&mut client, &mut c, 5).await, b"1-rtt");
    let server = read.reunite(write).unwrap();
    assert!(server.early_data().is_empty());
}

/// Early data the read half's reader does not read stays in the stream,
/// and an ordinary read of the read half completes the handshake.
#[tokio::test]
async fn unread_early_data_stays_in_the_stream() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;
    let server = setup.unbuffered_acceptor(false).accept(s).await.unwrap();
    let (mut read, mut write) = server.into_split();

    let mut early = read.early_data_reader().await.unwrap().unwrap();
    let mut first = [0; 6];
    early.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"early ");
    // A read of nothing returns at once.
    assert_eq!(early.read(&mut []).await.unwrap(), 0);

    // Without 0.5-RTT data the write waits for the handshake: the client
    // sends its Finished once it has the server's flight.
    receive(&mut client, &mut c).await;
    client.writer().write_all(b"after").unwrap();
    send(&mut client, &mut c).await;
    let mut got = [0; 5];
    timeout(LIMIT, read.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"after");
    write.write_all(b"reply").await.unwrap();
    write.flush().await.unwrap();
    assert_eq!(client_reads(&mut client, &mut c, 5).await, b"reply");

    let rest = read
        .with_stream(|stream| stream.take_early_data())
        .await
        .unwrap();
    assert_eq!(rest, b"request");
    read.reunite(write).unwrap();
}

/// The halves of a stream whose handshake fails in the early phase: the
/// reader returns the early data that arrived, then the failure, and so
/// does every later operation of either half.
#[tokio::test]
async fn a_failed_handshake_ends_both_halves() {
    for garbage in [false, true] {
        let setup = Setup::new();
        setup.first_connection().await;

        let (mut c, s) = duplex(64 * 1024);
        let mut client = setup.manual_client(b"early request");
        send(&mut client, &mut c).await;
        let server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
        let (mut read, mut write) = server.into_split();

        let _open = if garbage {
            c.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await
                .unwrap();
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

        let mut early = Vec::new();
        let mut reader = read.early_data_reader().await.unwrap().unwrap();
        let err = timeout(LIMIT, reader.read_to_end(&mut early))
            .await
            .unwrap()
            .unwrap_err();
        expect(&err);
        assert_eq!(early, b"early request", "garbage: {garbage}");

        let mut reader = read.early_data_reader().await.unwrap().unwrap();
        let err = timeout(LIMIT, reader.read(&mut [0; 4]))
            .await
            .unwrap()
            .unwrap_err();
        expect(&err);
        let err = timeout(LIMIT, read.read(&mut [0; 4]))
            .await
            .unwrap()
            .unwrap_err();
        expect(&err);
        let err = timeout(LIMIT, write.flush()).await.unwrap().unwrap_err();
        expect(&err);
        let err = timeout(LIMIT, write.refresh_traffic_keys())
            .await
            .unwrap()
            .unwrap_err();
        expect(&err);
        let err = timeout(LIMIT, write.shutdown()).await.unwrap().unwrap_err();
        expect(&err);
    }
}

/// `split_halves_waiting_for_the_handshake_are_both_woken` of
/// `unbuffered_server_early_wakeups`, with this crate's halves: two tasks
/// wait for the handshake, the second taking over the transport
/// registration of the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn halves_waiting_for_the_handshake_are_both_woken() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;
    let server = setup.unbuffered_acceptor(false).accept(s).await.unwrap();
    assert!(server.get_ref().1.is_handshaking());

    let (mut rd, mut wr) = server.into_split();
    let reader = tokio::spawn(async move {
        let mut got = [0; 5];
        rd.read_exact(&mut got).await.map(|_| got)
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let writer = tokio::spawn(async move {
        wr.write_all(b"reply").await?;
        wr.flush().await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    receive(&mut client, &mut c).await;
    client.writer().write_all(b"after").unwrap();
    send(&mut client, &mut c).await;

    let got = timeout(Duration::from_secs(10), reader)
        .await
        .expect("the reader was never woken")
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"after");
    timeout(Duration::from_secs(10), writer)
        .await
        .expect("the writer was never woken")
        .unwrap()
        .unwrap();
}

/// A write half dropped while it drove the handshake leaves the read half's
/// early data reader, waiting on another task, its wakeup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_flush_leaves_a_waiting_early_reader_its_wakeup() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;
    let server = setup.unbuffered_acceptor(true).accept(s).await.unwrap();
    let (mut rd, mut wr) = server.into_split();

    let reader = tokio::spawn(async move {
        let mut early = rd.early_data_reader().await?.expect("early data accepted");
        let mut all = Vec::new();
        early.read_to_end(&mut all).await?;
        io::Result::Ok(all)
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The flush drives the handshake, taking over the reader's
    // registration in the transport, and is dropped; its task lives on.
    let writer = tokio::spawn(async move {
        let cancelled = timeout(Duration::from_millis(100), wr.flush()).await;
        assert!(cancelled.is_err(), "the flush did not wait");
        tokio::time::sleep(Duration::from_secs(20)).await;
        wr
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    receive(&mut client, &mut c).await;
    send(&mut client, &mut c).await;

    let all = timeout(Duration::from_secs(10), reader)
        .await
        .expect("the reader was never woken")
        .unwrap()
        .unwrap();
    assert_eq!(all, b"early request");
    writer.abort();
}

/// Early data that arrives after the split reaches the read half's reader,
/// which drives the handshake by itself and reaches end of file only once
/// the handshake is complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_split_reader_takes_later_early_data_and_ends_with_the_handshake() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;
    let server = setup.unbuffered_acceptor(false).accept(s).await.unwrap();
    let (mut read, write) = server.into_split();

    let reader = tokio::spawn(async move {
        let mut early = read
            .early_data_reader()
            .await?
            .expect("early data accepted");
        let mut all = Vec::new();
        early.read_to_end(&mut all).await?;
        let handshaking = read
            .with_stream(|stream| stream.get_ref().1.is_handshaking())
            .await?;
        io::Result::Ok((read, all, handshaking))
    });
    client
        .early_data()
        .expect("still in the early phase")
        .write_all(b" second")
        .unwrap();
    send(&mut client, &mut c).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !reader.is_finished(),
        "the early data ended before the handshake"
    );

    receive(&mut client, &mut c).await;
    send(&mut client, &mut c).await;
    let (read, all, handshaking) = timeout(LIMIT, reader)
        .await
        .expect("the reader was never woken")
        .unwrap()
        .unwrap();
    assert_eq!(all, b"early request second");
    assert!(!handshaking);
    read.reunite(write).unwrap();
}

/// The split version of
/// `unbuffered_server_early_wakeups::a_dropped_early_data_read_leaves_a_waiting_write_its_wakeup`:
/// the read half's early data reader drives the handshake on one task,
/// taking over the registration of a write waiting on another, and is
/// cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_early_read_leaves_a_waiting_write_its_wakeup() {
    let setup = Setup::new();
    setup.first_connection().await;

    let (mut c, s) = duplex(64 * 1024);
    let mut client = setup.manual_client(b"early request");
    send(&mut client, &mut c).await;
    let server = setup.unbuffered_acceptor(false).accept(s).await.unwrap();
    let (mut rd, mut wr) = server.into_split();

    // Without 0.5-RTT data the write waits for the handshake.
    let writer = tokio::spawn(async move { wr.write_all(b"reply").await.map(|()| wr) });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let reader = tokio::spawn(async move {
        let mut early = rd.early_data_reader().await.unwrap().unwrap();
        let mut all = Vec::new();
        let cancelled = timeout(Duration::from_millis(100), early.read_to_end(&mut all)).await;
        assert!(cancelled.is_err(), "the early read did not wait");
        assert_eq!(all, b"early request");
        tokio::time::sleep(Duration::from_secs(20)).await;
        rd
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    receive(&mut client, &mut c).await;
    send(&mut client, &mut c).await;

    timeout(Duration::from_secs(10), writer)
        .await
        .expect("the writer was never woken")
        .unwrap()
        .unwrap();
    reader.abort();
}
