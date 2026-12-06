//! `AsyncKtlsStream::from_unbuffered_client` and `from_unbuffered_server`
//! against the running kernel over loopback TCP: both ends unbuffered and
//! offloaded for every suite, data in the stream's buffers at the
//! handover, a KeyUpdate in flight, accepted 0-RTT data, and refusals.
//!
//! The tests that need kernel TLS are skipped without the `tls` module
//! unless `BROWNTLS_KTLS_REQUIRED=1`.

#![cfg(all(
    target_os = "linux",
    feature = "tokio",
    any(feature = "native", feature = "rustcrypto")
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::client::ClientConnectionData;
use browntls_core::server::{ServerConnectionData, ServerSessionMemoryCache};
use browntls_core::{ProtocolVersion, SupportedCipherSuite};
use browntls_ktls::{AsyncKtlsStream, StreamHandoffError};
use browntls_tokio::unbuffered::{ClientTlsStream, ServerTlsStream, TlsAcceptor, TlsConnector};
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const LEN: usize = 200_000;
const LIMIT: Duration = Duration::from_secs(60);

fn tls13(suite: SupportedCipherSuite) -> bool {
    suite.version().version == ProtocolVersion::TLSv1_3
}

fn to_tokio(tcp: std::net::TcpStream) -> TcpStream {
    tcp.set_nonblocking(true).unwrap();
    TcpStream::from_std(tcp).unwrap()
}

/// A handshake between unbuffered streams over loopback TCP.
async fn unbuffered_pair(
    pki: &Pki,
    suite: SupportedCipherSuite,
) -> (ClientTlsStream<TcpStream>, ServerTlsStream<TcpStream>) {
    let (client_tcp, server_tcp) = tcp_pair();
    let (client, server) = tokio::join!(
        TlsConnector::from(Arc::new(pki.client_config(suite)))
            .connect(localhost(), to_tokio(client_tcp)),
        TlsAcceptor::from(Arc::new(pki.server_config(suite))).accept(to_tokio(server_tcp)),
    );
    (client.unwrap(), server.unwrap())
}

async fn read_n_async<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Vec<u8> {
    let mut buf = vec![0; n];
    timeout(LIMIT, r.read_exact(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();
    buf
}

async fn write_all_async<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) {
    timeout(LIMIT, w.write_all(data))
        .await
        .expect("write timed out")
        .unwrap();
}

async fn client_kernel(
    stream: ClientTlsStream<TcpStream>,
) -> AsyncKtlsStream<ClientConnectionData> {
    timeout(LIMIT, AsyncKtlsStream::from_unbuffered_client(stream))
        .await
        .expect("handover timed out")
        .unwrap()
}

async fn server_kernel(
    stream: ServerTlsStream<TcpStream>,
) -> AsyncKtlsStream<ServerConnectionData> {
    timeout(LIMIT, AsyncKtlsStream::from_unbuffered_server(stream))
        .await
        .expect("handover timed out")
        .unwrap()
}

#[tokio::test]
async fn unbuffered_ends_offloaded_for_every_suite() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in offloadable_suites() {
        let (client, server) = unbuffered_pair(&pki, suite).await;
        let (mut client, mut server) = tokio::join!(client_kernel(client), server_kernel(server));
        assert_eq!(server.early_data_len(), 0);
        let up = pattern(LEN, 21);
        let down = pattern(LEN, 22);
        let server_side = async {
            assert_eq!(read_n_async(&mut server, LEN).await, up, "{suite:?}");
            if tls13(suite) {
                server.refresh_traffic_keys().unwrap();
            }
            write_all_async(&mut server, &down).await;
            timeout(LIMIT, server.shutdown()).await.unwrap().unwrap();
        };
        let client_side = async {
            write_all_async(&mut client, &up).await;
            assert_eq!(read_n_async(&mut client, LEN).await, down, "{suite:?}");
            let mut rest = Vec::new();
            timeout(LIMIT, client.read_to_end(&mut rest))
                .await
                .unwrap()
                .unwrap();
            assert!(rest.is_empty());
            timeout(LIMIT, client.shutdown()).await.unwrap().unwrap();
        };
        tokio::join!(server_side, client_side);
    }
}

/// The client read ahead: several records sit in the unbuffered stream's
/// receive buffer, part of one of them read, when it is handed over; the
/// server is a userspace unbuffered stream that updates its keys after.
/// Every byte comes back in order, first from what the handover took.
#[tokio::test]
async fn data_in_the_streams_buffers_comes_first() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in offloadable_suites() {
        let (mut client, mut server) = unbuffered_pair(&pki, suite).await;
        let down = pattern(LEN, 23);
        for part in down[..60_000].chunks(7000) {
            write_all_async(&mut server, part).await;
        }
        timeout(LIMIT, server.flush()).await.unwrap().unwrap();
        let first = read_n_async(&mut client, 10).await;
        let mut client = client_kernel(client).await;
        let server_side = async {
            if tls13(suite) {
                timeout(LIMIT, server.refresh_traffic_keys())
                    .await
                    .unwrap()
                    .unwrap();
            }
            write_all_async(&mut server, &down[60_000..]).await;
            assert_eq!(read_n_async(&mut server, 5).await, b"thank");
            timeout(LIMIT, server.shutdown()).await.unwrap().unwrap();
        };
        let client_side = async {
            let rest = read_n_async(&mut client, LEN - 10).await;
            assert_eq!([&first[..], &rest].concat(), down, "{suite:?}");
            write_all_async(&mut client, b"thank").await;
            let mut end = Vec::new();
            timeout(LIMIT, client.read_to_end(&mut end))
                .await
                .unwrap()
                .unwrap();
            assert!(end.is_empty());
            timeout(LIMIT, client.shutdown()).await.unwrap().unwrap();
        };
        tokio::join!(server_side, client_side);
    }
}

/// 0-RTT data an unbuffered server accepted comes first out of the kernel
/// stream, which tells how much of it there is, also from a stream
/// returned before its handshake completed.
#[tokio::test]
async fn accepted_early_data_comes_first() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let Some(suite) = offloadable_suites().into_iter().find(|s| tls13(*s)) else {
        return;
    };
    let mut server_config = pki.server_config(suite);
    server_config.max_early_data_size = 1024;
    server_config.session_storage = ServerSessionMemoryCache::new(8);
    let server_config = Arc::new(server_config);

    for early_phase in [false, true] {
        // A fresh client, so that its first connection is not resumed: its
        // 0-RTT handshake would stall the joined accept.
        let mut client_config = pki.client_config(suite);
        client_config.enable_early_data = true;
        let connector =
            browntls_tokio::TlsConnector::from(Arc::new(client_config)).early_data(true);
        // A first connection leaves the client a ticket.
        let (client_tcp, server_tcp) = tcp_pair();
        let (client, server) = tokio::join!(
            connector.connect(localhost(), to_tokio(client_tcp)),
            TlsAcceptor::from(server_config.clone()).accept(to_tokio(server_tcp)),
        );
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        write_all_async(&mut server, b"t").await;
        timeout(LIMIT, server.shutdown()).await.unwrap().unwrap();
        let mut got = Vec::new();
        timeout(LIMIT, client.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"t");

        let (client_tcp, server_tcp) = tcp_pair();
        let client_side = async {
            let mut client = connector
                .connect(localhost(), to_tokio(client_tcp))
                .await
                .unwrap();
            write_all_async(&mut client, b"early request").await;
            timeout(LIMIT, client.flush()).await.unwrap().unwrap();
            assert!(client.get_ref().1.is_early_data_accepted());
            write_all_async(&mut client, b" and more").await;
            timeout(LIMIT, client.flush()).await.unwrap().unwrap();
            assert_eq!(read_n_async(&mut client, 6).await, b"answer");
            client
        };
        let server_side = async {
            let acceptor = TlsAcceptor::from(server_config.clone()).early_data(early_phase);
            let server = acceptor.accept(to_tokio(server_tcp)).await.unwrap();
            let mut tls = server_kernel(server).await;
            assert_eq!(tls.early_data_len(), b"early request".len());
            let expected = b"early request and more";
            assert_eq!(read_n_async(&mut tls, expected.len()).await, expected);
            write_all_async(&mut tls, b"answer").await;
            timeout(LIMIT, tls.shutdown()).await.unwrap().unwrap();
        };
        let (_client, ()) = tokio::join!(client_side, server_side);
    }
}

/// Without secret extraction the stream comes back before anything is
/// taken from it, kernel or no kernel, and goes on in userspace.
#[tokio::test]
async fn a_refused_unbuffered_stream_comes_back_whole() {
    let pki = Pki::new();
    let suite = offloadable_suites()[0];
    let (client_tcp, server_tcp) = tcp_pair();
    let mut client_config = pki.client_config(suite);
    client_config.enable_secret_extraction = false;
    let (client, server) = tokio::join!(
        TlsConnector::from(Arc::new(client_config)).connect(localhost(), to_tokio(client_tcp)),
        TlsAcceptor::from(Arc::new(pki.server_config(suite))).accept(to_tokio(server_tcp)),
    );
    let (client, mut server) = (client.unwrap(), server.unwrap());
    write_all_async(&mut server, b"still in userspace").await;
    timeout(LIMIT, server.flush()).await.unwrap().unwrap();

    match AsyncKtlsStream::from_unbuffered_client(client).await {
        Err(StreamHandoffError::Refused {
            mut stream,
            received,
            early_data_len,
            error,
        }) => {
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
            assert!(received.is_empty());
            assert_eq!(early_data_len, 0);
            assert_eq!(read_n_async(&mut stream, 18).await, b"still in userspace");
            write_all_async(&mut stream, b"and back").await;
            timeout(LIMIT, stream.flush()).await.unwrap().unwrap();
            assert_eq!(read_n_async(&mut server, 8).await, b"and back");
        }
        other => panic!("{other:?}"),
    }
}
