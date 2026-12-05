//! Handshakes over transports that hold only a few bytes at a time: both
//! peers then have records queued that the transport cannot take, and each
//! must go on reading the other's while its own wait.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::server::ServerSessionMemoryCache;
use browntls_core::{HandshakeKind, SupportedProtocolVersion};
use browntls_tokio::{TlsAcceptor, TlsConnector};
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

/// Transport capacities to try: each smaller than the six-byte
/// ChangeCipherSpec record a TLS 1.3 client sends while the server's
/// flight is still arriving, and a few larger ones.
const CAPACITIES: [usize; 8] = [1, 2, 3, 4, 5, 6, 7, 16];

/// An acceptor that sends no TLS 1.3 tickets: this file is about the
/// handshake; `small_transport_tickets.rs` covers the tickets.
fn acceptor(pki: &Pki, version: &'static SupportedProtocolVersion) -> TlsAcceptor {
    let mut config = pki.server_config(version);
    config.send_tls13_tickets = 0;
    TlsAcceptor::from(Arc::new(config))
}

/// Echoes `len` bytes from the client through the server and back, both
/// directions at once.
async fn echo<C, S>(client: &mut C, server: &mut S, len: usize)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let sent: Vec<u8> = (0..len).map(|i| i as u8).collect();
    let client_side = async {
        let (mut read, mut write) = tokio::io::split(client);
        let mut back = vec![0; len];
        let (written, got) = tokio::join!(
            async {
                write.write_all(&sent).await?;
                write.flush().await
            },
            read.read_exact(&mut back),
        );
        written.unwrap();
        got.unwrap();
        assert_eq!(back, sent);
    };
    let server_side = async {
        let (mut read, mut write) = tokio::io::split(server);
        tokio::io::copy(&mut (&mut read).take(len as u64), &mut write)
            .await
            .unwrap();
        write.flush().await.unwrap();
    };
    tokio::join!(client_side, server_side);
}

#[tokio::test]
async fn handshake_and_echo_over_transports_holding_a_few_bytes() {
    let pki = Pki::new();
    for version in versions() {
        for capacity in CAPACITIES {
            let (c, s) = duplex(capacity);
            let connector = pki.connector(version);
            let acceptor = acceptor(&pki, version);
            timeout(LIMIT, async {
                let (client, server) =
                    tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
                let (mut client, mut server) = (client.unwrap(), server.unwrap());
                echo(&mut client, &mut server, 300).await;
            })
            .await
            .unwrap_or_else(|_| panic!("{:?} over {capacity} bytes stalled", version.version));
        }
    }
}

#[tokio::test]
async fn handshake_over_small_transports_handing_partial_reads_and_writes() {
    let pki = Pki::new();
    for version in versions() {
        for capacity in CAPACITIES {
            let (c, s) = duplex(capacity);
            let connector = pki.connector(version);
            let acceptor = acceptor(&pki, version);
            timeout(LIMIT, async {
                let (client, server) = tokio::join!(
                    connector.connect(localhost(), Choppy::new(c, 3)),
                    acceptor.accept(Choppy::new(s, 2)),
                );
                let (mut client, mut server) = (client.unwrap(), server.unwrap());
                echo(&mut client, &mut server, 100).await;
            })
            .await
            .unwrap_or_else(|_| panic!("{:?} over {capacity} bytes stalled", version.version));
        }
    }
}

/// The server speaks first: the client reads the tickets before the
/// greeting, whether `accept` or the greeting's write wrote them.
#[tokio::test]
async fn tickets_reach_a_client_that_reads_first() {
    let pki = Pki::new();
    let version = &browntls_core::version::TLS13;
    for capacity in CAPACITIES {
        let (c, s) = duplex(capacity);
        let connector = pki.connector(version);
        let acceptor = pki.acceptor(version);
        timeout(LIMIT, async {
            let client_side = async {
                let mut client = connector.connect(localhost(), c).await.unwrap();
                let mut greeting = [0; 5];
                client.read_exact(&mut greeting).await.unwrap();
                assert_eq!(&greeting, b"hello");
                assert!(client.get_ref().1.tls13_tickets_received() > 0);
            };
            let server_side = async {
                let mut server = acceptor.accept(s).await.unwrap();
                server.write_all(b"hello").await.unwrap();
                server.flush().await.unwrap();
                server
            };
            tokio::join!(client_side, server_side)
        })
        .await
        .unwrap_or_else(|_| panic!("over {capacity} bytes stalled"));
    }
}

/// Resumption with 0-RTT data larger than the transport holds: the
/// client's early data and the server's flight are both queued at once.
#[tokio::test]
async fn early_data_over_transports_holding_a_few_bytes() {
    let pki = Pki::new();
    let mut client_config = pki.client_config(&browntls_core::version::TLS13);
    client_config.enable_early_data = true;
    let connector = TlsConnector::from(Arc::new(client_config)).early_data(true);
    let mut server_config = pki.server_config(&browntls_core::version::TLS13);
    server_config.max_early_data_size = 1024;
    server_config.session_storage = ServerSessionMemoryCache::new(8);
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let request: Vec<u8> = (0..200).map(|i| i as u8).collect();

    // A full handshake over a roomy transport leaves a ticket; each
    // resumption below leaves the next.
    let (c, s) = duplex(64 * 1024);
    let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    server.write_all(b"t").await.unwrap();
    server.flush().await.unwrap();
    client.read_exact(&mut [0; 1]).await.unwrap();

    for capacity in CAPACITIES {
        let (c, s) = duplex(capacity);
        timeout(LIMIT, async {
            let client_side = async {
                let mut client = connector.connect(localhost(), c).await.unwrap();
                client.write_all(&request).await.unwrap();
                client.flush().await.unwrap();
                let mut reply = [0; 5];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"reply");
                assert_eq!(
                    client.get_ref().1.handshake_kind(),
                    Some(HandshakeKind::Resumed)
                );
                assert!(client.get_ref().1.is_early_data_accepted());
            };
            let server_side = async {
                let mut server = acceptor.accept(s).await.unwrap();
                let mut early = Vec::new();
                std::io::Read::read_to_end(
                    &mut server.get_mut().1.early_data().expect("early data"),
                    &mut early,
                )
                .unwrap();
                assert_eq!(early, request);
                server.write_all(b"reply").await.unwrap();
                server.flush().await.unwrap();
                server
            };
            tokio::join!(client_side, server_side)
        })
        .await
        .unwrap_or_else(|_| panic!("over {capacity} bytes stalled"));
    }
}

/// A client that sends its ClientHello and closes its side: the server
/// still writes its whole flight through the small transport, reading the
/// end of the client's input meanwhile, and only then reports it.
#[tokio::test]
async fn the_flight_goes_out_before_the_peer_end_is_reported() {
    let pki = Pki::new();
    for version in versions() {
        for capacity in CAPACITIES {
            let mut client = browntls_core::ClientConnection::new(
                Arc::new(pki.client_config(version)),
                localhost(),
            )
            .unwrap();
            let mut hello = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut hello).unwrap();
            }
            let (mut c, s) = duplex(capacity);
            let acceptor = acceptor(&pki, version);
            let (accepted, flight) = timeout(LIMIT, async {
                tokio::join!(acceptor.accept(s), async {
                    c.write_all(&hello).await.unwrap();
                    c.shutdown().await.unwrap();
                    let mut flight = Vec::new();
                    c.read_to_end(&mut flight).await.unwrap();
                    flight
                })
            })
            .await
            .unwrap_or_else(|_| panic!("{:?} over {capacity} bytes stalled", version.version));
            let err = accepted.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            // The flight is whole: the client answers it with its own.
            client.read_tls(&mut flight.as_slice()).unwrap();
            client.process_new_packets().unwrap();
            assert!(client.wants_write(), "{:?}", version.version);
        }
    }
}
