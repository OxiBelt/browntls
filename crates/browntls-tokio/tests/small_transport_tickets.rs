//! A TLS 1.3 server's tickets over transports smaller than they are, with
//! the default `send_tls13_tickets`: the client writes first (a request)
//! and reads only once its request is written. `accept` must not wait for
//! the tickets to be written, or both peers wait to write.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::{HandshakeKind, SupportedProtocolVersion};
use browntls_tokio::unbuffered;
use common::server_early;
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

/// Transport capacities to try: all but the last smaller than the
/// server's tickets.
const CAPACITIES: [usize; 8] = [1, 2, 5, 16, 64, 128, 255, 4096];

const REQUEST_LEN: usize = 300;

/// The client side of a request and its reply: the request is written
/// and flushed before anything is read. Returns the tickets received.
async fn client_requests<S>(mut client: S, tickets: fn(&S) -> u32) -> u32
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(&pattern(REQUEST_LEN)).await.unwrap();
    client.flush().await.unwrap();
    let mut reply = [0; 5];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
    tickets(&client)
}

/// The server side: reads the whole request, then replies.
async fn server_replies<S>(mut server: S) -> S
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = vec![0; REQUEST_LEN];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(request, pattern(REQUEST_LEN));
    server.write_all(b"reply").await.unwrap();
    server.flush().await.unwrap();
    server
}

/// Tickets are expected only from a TLS 1.3 server.
fn check_tickets(version: &'static SupportedProtocolVersion, tickets: u32) {
    if version.version == browntls_core::ProtocolVersion::TLSv1_3 {
        assert!(tickets > 0, "the tickets reached the client");
    }
}

#[tokio::test]
async fn client_writes_first_over_transports_smaller_than_the_tickets() {
    let pki = Pki::new();
    for version in versions() {
        for capacity in CAPACITIES {
            let (c, s) = duplex(capacity);
            let connector = pki.connector(version);
            let acceptor = pki.acceptor(version);
            let tickets = timeout(LIMIT, async {
                let client_side = async {
                    let client = connector.connect(localhost(), c).await.unwrap();
                    client_requests(client, |c| c.get_ref().1.tls13_tickets_received()).await
                };
                let server_side = async { server_replies(acceptor.accept(s).await.unwrap()).await };
                tokio::join!(client_side, server_side).0
            })
            .await
            .unwrap_or_else(|_| panic!("{:?} over {capacity} bytes stalled", version.version));
            check_tickets(version, tickets);
        }
    }
}

#[tokio::test]
async fn unbuffered_client_writes_first_over_transports_smaller_than_the_tickets() {
    let pki = Pki::new();
    for version in versions() {
        for capacity in CAPACITIES {
            let (c, s) = duplex(capacity);
            let connector = unbuffered::TlsConnector::from(Arc::new(pki.client_config(version)));
            let acceptor = unbuffered::TlsAcceptor::from(Arc::new(pki.server_config(version)));
            let tickets = timeout(LIMIT, async {
                let client_side = async {
                    let client = connector.connect(localhost(), c).await.unwrap();
                    client_requests(client, |c| c.get_ref().1.tls13_tickets_received()).await
                };
                let server_side = async { server_replies(acceptor.accept(s).await.unwrap()).await };
                tokio::join!(client_side, server_side).0
            })
            .await
            .unwrap_or_else(|_| panic!("{:?} over {capacity} bytes stalled", version.version));
            check_tickets(version, tickets);
        }
    }
}

/// A server that only reads: its reads write the tickets `accept` left,
/// as the transport takes them. The client reads (giving up after a short
/// while, as nothing but tickets comes) until they are there, then sends
/// what the server waits for.
async fn tickets_go_out_through_reads<C, S>(mut client: C, mut server: S, tickets: fn(&C) -> u32)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let client_side = async {
        client.write_all(b"first").await.unwrap();
        client.flush().await.unwrap();
        while tickets(&client) == 0 {
            let mut byte = [0; 1];
            let read = timeout(Duration::from_millis(20), client.read(&mut byte)).await;
            assert!(read.is_err(), "the server sent no data");
        }
        client.write_all(b"second").await.unwrap();
        client.flush().await.unwrap();
        client
    };
    let server_side = async {
        let mut got = [0; 11];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"firstsecond");
        server
    };
    timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("the tickets went out through the server's reads");
}

#[tokio::test]
async fn reads_write_the_tickets_accept_left() {
    let pki = Pki::new();
    let version = &browntls_core::version::TLS13;
    for capacity in [1, 16, 128] {
        let (c, s) = duplex(capacity);
        let connector = pki.connector(version);
        let acceptor = pki.acceptor(version);
        let (client, server) = timeout(LIMIT, async {
            let (client, server) =
                tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
            (client.unwrap(), server.unwrap())
        })
        .await
        .unwrap();
        tickets_go_out_through_reads(client, server, |c| c.get_ref().1.tls13_tickets_received())
            .await;
    }
}

#[tokio::test]
async fn unbuffered_reads_write_the_tickets_accept_left() {
    let pki = Pki::new();
    let version = &browntls_core::version::TLS13;
    for capacity in [1, 16, 128] {
        let (c, s) = duplex(capacity);
        let connector = unbuffered::TlsConnector::from(Arc::new(pki.client_config(version)));
        let acceptor = unbuffered::TlsAcceptor::from(Arc::new(pki.server_config(version)));
        let (client, server) = timeout(LIMIT, async {
            let (client, server) =
                tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
            (client.unwrap(), server.unwrap())
        })
        .await
        .unwrap();
        tickets_go_out_through_reads(client, server, |c| c.get_ref().1.tls13_tickets_received())
            .await;
    }
}

/// How much early data the servers below take: most of the request
/// follows the handshake.
const EARLY_LIMIT: u32 = 16;

/// A full handshake over a roomy transport that leaves the client of
/// `setup` a ticket allowing [`EARLY_LIMIT`] bytes of early data.
async fn first_connection(setup: &server_early::Setup) {
    let (c, s) = duplex(64 * 1024);
    let acceptor = browntls_tokio::TlsAcceptor::from(setup.server_config(EARLY_LIMIT, false));
    let (client, server) =
        tokio::join!(setup.connector.connect(localhost(), c), acceptor.accept(s));
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    server.write_all(b"t").await.unwrap();
    server.flush().await.unwrap();
    client.read_exact(&mut [0; 1]).await.unwrap();
    assert!(client.get_ref().1.tls13_tickets_received() > 0);
}

/// The rest of the request, read by ordinary reads once the early data
/// (read to its end, which completes the handshake) is in; then the reply.
async fn server_reads_the_rest<S>(mut server: S, early: Vec<u8>) -> S
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    assert_eq!(early.len(), EARLY_LIMIT as usize);
    let mut rest = vec![0; REQUEST_LEN - early.len()];
    server.read_exact(&mut rest).await.unwrap();
    assert_eq!([early, rest].concat(), pattern(REQUEST_LEN));
    server.write_all(b"reply").await.unwrap();
    server.flush().await.unwrap();
    server
}

/// A server stream returned early for 0-RTT data: reading the early data
/// to its end completes the handshake, and the ordinary reads that follow
/// leave the tickets to later operations too.
#[tokio::test]
async fn early_phase_leaves_the_tickets() {
    let setup = server_early::Setup::new();
    first_connection(&setup).await;
    for capacity in CAPACITIES {
        let (c, s) = duplex(capacity);
        let acceptor = browntls_tokio::TlsAcceptor::from(setup.server_config(EARLY_LIMIT, false))
            .early_data(true);
        let tickets = timeout(LIMIT, async {
            let client_side = async {
                let client = setup.connector.connect(localhost(), c).await.unwrap();
                client_requests(client, |c| c.get_ref().1.tls13_tickets_received()).await
            };
            let server_side = async {
                let mut server = acceptor.accept(s).await.unwrap();
                let mut early = Vec::new();
                let mut reader = server.early_data().expect("early data accepted");
                reader.read_to_end(&mut early).await.unwrap();
                let server = server_reads_the_rest(server, early).await;
                assert_eq!(
                    server.get_ref().1.handshake_kind(),
                    Some(HandshakeKind::Resumed)
                );
            };
            tokio::join!(client_side, server_side).0
        })
        .await
        .unwrap_or_else(|_| panic!("over {capacity} bytes stalled"));
        assert!(tickets > 0);
    }
}

/// [`early_phase_leaves_the_tickets`] over the unbuffered streams.
#[tokio::test]
async fn unbuffered_early_phase_leaves_the_tickets() {
    let setup = server_early::Setup::new();
    first_connection(&setup).await;
    let connector = unbuffered::TlsConnector::from(setup.client_config.clone()).early_data(true);
    for capacity in CAPACITIES {
        let (c, s) = duplex(capacity);
        let acceptor =
            unbuffered::TlsAcceptor::from(setup.server_config(EARLY_LIMIT, false)).early_data(true);
        let tickets = timeout(LIMIT, async {
            let client_side = async {
                let client = connector.connect(localhost(), c).await.unwrap();
                client_requests(client, |c| c.get_ref().1.tls13_tickets_received()).await
            };
            let server_side = async {
                let mut server = acceptor.accept(s).await.unwrap();
                let mut early = Vec::new();
                let mut reader = server.early_data_reader().expect("early data accepted");
                reader.read_to_end(&mut early).await.unwrap();
                let server = server_reads_the_rest(server, early).await;
                assert_eq!(
                    server.get_ref().1.handshake_kind(),
                    Some(HandshakeKind::Resumed)
                );
            };
            tokio::join!(client_side, server_side).0
        })
        .await
        .unwrap_or_else(|_| panic!("over {capacity} bytes stalled"));
        assert!(tickets > 0);
    }
}
