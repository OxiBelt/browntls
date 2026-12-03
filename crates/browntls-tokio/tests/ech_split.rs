//! The client-facing server of ECH split mode (RFC 9849 §7.1) over Tokio
//! transports: connections forwarded to a back-end server through the
//! relay, connections completed locally on buffered and unbuffered streams,
//! and the refusals.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::ech::split::ClientFacing;
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::{
    ClientConfig, ClientConnection, Error, HandshakeKind, InvalidMessage, NoKeyLog, ServerConfig,
};
use browntls_tokio::ech_split::{ClientFacingAcceptor, Decide, Decided};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::{Choppy, Pki, localhost, tls_error};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(10);
/// The public name; the test certificate is for `localhost`, which is also
/// the inner name, so that both the back-end server and the local server
/// can authenticate.
const PUBLIC_NAME: &str = "localhost";

fn keys(config_id: u8) -> Arc<EchServerConfig> {
    let key = EchServerKey::generate(config_id, PUBLIC_NAME, 32, ALL_SUPPORTED_SUITES).unwrap();
    Arc::new(EchServerConfig::new(vec![key]).unwrap())
}

fn client_config(pki: &Pki, mode: Option<EchMode>) -> Arc<ClientConfig> {
    let mut config = pki.client_config(&browntls_core::version::TLS13);
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.ech_mode = mode;
    Arc::new(config)
}

fn enabled(list: &[u8]) -> Option<EchMode> {
    Some(EchMode::Enable(
        EchConfig::new(list, ALL_SUPPORTED_SUITES).unwrap(),
    ))
}

fn grease() -> Option<EchMode> {
    Some(EchMode::Grease(
        EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap(),
    ))
}

fn server_config(pki: &Pki) -> ServerConfig {
    let mut config = pki.server_config(&browntls_core::version::TLS13);
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

/// The back-end server; with `hrr`, its only group is one the client sends
/// no key share for, so that it answers with a HelloRetryRequest. Over
/// transports smaller than its session tickets it sends none: its accept
/// future resolves once they are written, and the tests read nothing on
/// the client's side until both handshakes resolved.
fn backend(pki: &Pki, hrr: bool, capacity: usize) -> TlsAcceptor {
    let mut config = server_config(pki);
    if hrr {
        let mut provider = (*common::provider()).clone();
        provider.kx_groups = vec![browntls_core::crypto::native::kx_group::SECP384R1];
        config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&browntls_core::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(pki.server_chain.clone(), pki.server_key())
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    config.ech_backend = true;
    if capacity < 4096 {
        config.send_tls13_tickets = 0;
    }
    TlsAcceptor::from(Arc::new(config))
}

/// The local server of the client-facing server: the same keys, for the
/// retry configurations.
fn local_config(pki: &Pki, keys: &Arc<EchServerConfig>) -> Arc<ServerConfig> {
    let mut config = server_config(pki);
    config.ech = Some(keys.clone());
    Arc::new(config)
}

/// Exchanges data both ways and closes, client first. Each step reads on
/// one side while the other writes, as transports of any capacity need.
async fn exchange<C, S>(client: &mut C, server: &mut S)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    // More than the transports and the relay hold at once.
    let data = common::pattern(40_000);
    let mut got = vec![0; data.len()];
    let (sent, received) = tokio::join!(
        async {
            client.write_all(&data).await?;
            client.flush().await
        },
        server.read_exact(&mut got),
    );
    sent.unwrap();
    received.unwrap();
    assert_eq!(got, data);

    let mut got = [0; 5];
    let (sent, received) = tokio::join!(
        async {
            server.write_all(b"reply").await?;
            server.flush().await
        },
        client.read_exact(&mut got),
    );
    sent.unwrap();
    received.unwrap();
    assert_eq!(&got, b"reply");

    let mut rest = Vec::new();
    let (closed, received) = tokio::join!(client.shutdown(), server.read_to_end(&mut rest));
    closed.unwrap();
    received.unwrap();
    assert!(rest.is_empty());
    let (closed, received) = tokio::join!(server.shutdown(), client.read_to_end(&mut rest));
    closed.unwrap();
    received.unwrap();
    assert!(rest.is_empty());
}

/// A client with `mode`, a client-facing server and a back-end server, with
/// transports of `capacity` bytes, the client's handing `chunk` bytes per
/// call when given.
async fn forwarded(
    pki: &Pki,
    keys: &Arc<EchServerConfig>,
    hrr: bool,
    capacity: usize,
    chunk: Option<usize>,
) {
    let connector = TlsConnector::from(client_config(pki, enabled(keys.ech_config_list())));
    let front = ClientFacingAcceptor::new(keys.clone()).with_key_log(Arc::new(NoKeyLog));
    let backend = backend(pki, hrr, capacity);
    let (client_io, front_io) = duplex(capacity);
    let (to_backend, backend_io) = duplex(capacity);

    let client = async {
        let tls = match chunk {
            Some(chunk) => {
                let io = Choppy::new(client_io, chunk);
                let tls = connector.connect(localhost(), io).await.unwrap();
                either::Either::Left(tls)
            }
            None => {
                let tls = connector.connect(localhost(), client_io).await.unwrap();
                either::Either::Right(tls)
            }
        };
        let conn = match &tls {
            either::Either::Left(t) => t.get_ref().1,
            either::Either::Right(t) => t.get_ref().1,
        };
        assert_eq!(conn.ech_status(), EchStatus::Accepted);
        let kind = if hrr {
            HandshakeKind::FullWithHelloRetryRequest
        } else {
            HandshakeKind::Full
        };
        assert_eq!(conn.handshake_kind(), Some(kind));
        tls
    };
    let relay = async {
        let Decided::Forward(forward) = front.accept(front_io).await.unwrap() else {
            panic!("not forwarded");
        };
        assert_eq!(forward.server_name(), Some("localhost"));
        assert_eq!(forward.ech_status(), EchStatus::Accepted);
        assert!(!forward.client_facing().is_relaying());
        let relay = forward.relay(to_backend);
        assert!(!relay.is_relaying());
        relay.await.unwrap()
    };
    let server = async {
        let tls = backend.accept(backend_io).await.unwrap();
        assert_eq!(tls.get_ref().1.ech_status(), EchStatus::Accepted);
        assert_eq!(tls.get_ref().1.server_name(), Some("localhost"));
        tls
    };
    timeout(LIMIT, async {
        let ((), (up, down)) = tokio::join!(
            async {
                let (mut client, mut server) = tokio::join!(client, server);
                exchange(&mut client, &mut server).await;
            },
            relay
        );
        assert!(up > 40_000 && down > 5, "{up} {down}");
    })
    .await
    .unwrap();
}

/// Either of two streams, as one type.
mod either {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    pub(crate) enum Either<L, R> {
        Left(L),
        Right(R),
    }

    impl<L, R> AsyncRead for Either<L, R>
    where
        L: AsyncRead + Unpin,
        R: AsyncRead + Unpin,
    {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Left(l) => Pin::new(l).poll_read(cx, buf),
                Self::Right(r) => Pin::new(r).poll_read(cx, buf),
            }
        }
    }

    impl<L, R> AsyncWrite for Either<L, R>
    where
        L: AsyncWrite + Unpin,
        R: AsyncWrite + Unpin,
    {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.get_mut() {
                Self::Left(l) => Pin::new(l).poll_write(cx, buf),
                Self::Right(r) => Pin::new(r).poll_write(cx, buf),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Left(l) => Pin::new(l).poll_flush(cx),
                Self::Right(r) => Pin::new(r).poll_flush(cx),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Left(l) => Pin::new(l).poll_shutdown(cx),
                Self::Right(r) => Pin::new(r).poll_shutdown(cx),
            }
        }
    }
}

#[tokio::test]
async fn an_accepted_offer_is_relayed_to_the_backend() {
    let pki = Pki::new();
    let keys = keys(7);
    forwarded(&pki, &keys, false, 4096, None).await;
    // A HelloRetryRequest from the back-end server: the second
    // ClientHelloOuter is decrypted and its inner ClientHello forwarded.
    forwarded(&pki, &keys, true, 4096, None).await;
    // Every partial read and write, byte by byte on the client's side.
    forwarded(&pki, &keys, true, 4096, Some(1)).await;
    forwarded(&pki, &keys, false, 4096, Some(7)).await;
    // Small transports, which fill up at every step.
    forwarded(&pki, &keys, false, 16, None).await;
    forwarded(&pki, &keys, true, 16, Some(3)).await;
}

/// Which stream completes a local connection.
#[derive(Clone, Copy, Debug)]
enum Stream {
    Buffered,
    Unbuffered,
}

/// Runs a client with `mode` against a client-facing server that completes
/// the connection locally on `kind`, exchanging data unless the client is
/// to fail; returns the client's result and the local server's ECH status.
async fn local(
    pki: &Pki,
    keys: &Arc<EchServerConfig>,
    mode: Option<EchMode>,
    kind: Stream,
) -> (io::Result<()>, EchStatus) {
    let fails = matches!(mode, Some(EchMode::Enable(_)));
    let connector = TlsConnector::from(client_config(pki, mode));
    let front = ClientFacingAcceptor::new(keys.clone());
    let config = local_config(pki, keys);
    let (client_io, front_io) = duplex(4096);
    let client = async {
        let mut tls = connector.connect(localhost(), client_io).await?;
        tls.write_all(b"to the public name").await?;
        tls.flush().await?;
        let mut got = [0; 5];
        tls.read_exact(&mut got).await?;
        assert_eq!(&got, b"reply");
        Ok(())
    };
    let server = async {
        let Decided::Local(local) = front.accept(front_io).await.unwrap() else {
            panic!("not local");
        };
        assert_eq!(local.server_name(), Some("localhost"));
        let status = local.ech_status();
        assert!(!local.client_facing().is_relaying());
        let mut got = [0; 18];
        match kind {
            Stream::Buffered => {
                let acceptor = TlsAcceptor::from(config.clone());
                let mut called = false;
                let accepted = local
                    .into_stream_with(&acceptor, |conn| {
                        assert_eq!(conn.server_name(), None);
                        called = true;
                    })
                    .await;
                assert!(called);
                if fails {
                    assert!(accepted.is_err());
                    return status;
                }
                let mut tls = accepted.unwrap();
                assert_eq!(tls.get_ref().1.ech_status(), status);
                tls.read_exact(&mut got).await.unwrap();
                tls.write_all(b"reply").await.unwrap();
                tls.flush().await.unwrap();
            }
            Stream::Unbuffered => {
                let acceptor = unbuffered::TlsAcceptor::from(config.clone());
                let accepted = local.into_unbuffered_stream(&acceptor).await;
                if fails {
                    assert!(accepted.is_err());
                    return status;
                }
                let mut tls = accepted.unwrap();
                assert_eq!(tls.get_ref().1.ech_status(), status);
                tls.read_exact(&mut got).await.unwrap();
                tls.write_all(b"reply").await.unwrap();
                tls.flush().await.unwrap();
            }
        }
        assert_eq!(&got, b"to the public name");
        status
    };
    timeout(LIMIT, async { tokio::join!(client, server) })
        .await
        .unwrap()
}

#[tokio::test]
async fn grease_and_plain_clients_are_completed_locally() {
    let pki = Pki::new();
    let keys = keys(3);
    for kind in [Stream::Buffered, Stream::Unbuffered] {
        for (mode, status) in [
            (grease(), EchStatus::Rejected),
            (None, EchStatus::NotOffered),
        ] {
            let (client, server) = local(&pki, &keys, mode, kind).await;
            client.unwrap();
            assert_eq!(server, status, "{kind:?}");
        }
    }
}

#[tokio::test]
async fn a_stale_configuration_gets_retry_configurations_locally() {
    let pki = Pki::new();
    let stale = keys(1);
    let keys = keys(2);
    for kind in [Stream::Buffered, Stream::Unbuffered] {
        let (client, server) = local(&pki, &keys, enabled(stale.ech_config_list()), kind).await;
        assert_eq!(server, EchStatus::Rejected);
        let err = client.unwrap_err();
        let Some(Error::RejectedEch(rejected)) = tls_error(&err) else {
            panic!("{err:?}");
        };
        assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));
        // The retry configurations reach the back-end server.
        forwarded(&pki, &keys, false, 4096, None).await;
    }
}

#[tokio::test]
async fn a_malformed_client_hello_is_refused_with_an_alert() {
    let keys = keys(4);
    let front = ClientFacingAcceptor::new(keys);
    let (mut client, front_io) = duplex(4096);
    // A ClientHello followed by more handshake data in its record.
    client
        .write_all(&[22, 3, 1, 0, 5, 1, 0, 0, 0, 9])
        .await
        .unwrap();
    let err = timeout(LIMIT, front.accept(front_io))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        tls_error(&err),
        Some(&Error::InvalidMessage(InvalidMessage::TrailingData(
            "ClientHello"
        )))
    );
    let mut alert = Vec::new();
    client.read_to_end(&mut alert).await.unwrap();
    assert_eq!(&alert[..5], &[21, 3, 3, 0, 2]);
    assert_eq!(alert.len(), 7);
}

#[tokio::test]
async fn a_client_that_closes_early_is_an_unexpected_end() {
    let keys = keys(4);
    let (mut client, front_io) = duplex(4096);
    client.write_all(&[22, 3, 1, 0, 40, 1, 0]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut decide = Decide::new(ClientFacing::new(keys), front_io);
    assert!(decide.get_ref().is_some());
    assert!(decide.get_mut().is_some());
    let err = timeout(LIMIT, &mut decide).await.unwrap().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    assert!(decide.get_ref().is_none());
    let _ = format!("{decide:?}");
}

#[tokio::test]
async fn a_bad_second_client_hello_ends_the_relay_with_an_alert() {
    let pki = Pki::new();
    let keys = keys(5);
    let mut client = ClientConnection::new(
        client_config(&pki, enabled(keys.ech_config_list())),
        localhost(),
    )
    .unwrap();
    let mut first = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut first).unwrap();
    }
    let front = ClientFacingAcceptor::new(keys);
    let backend = backend(&pki, true, 64 * 1024);
    let (mut client_io, front_io) = duplex(64 * 1024);
    let (to_backend, backend_io) = duplex(64 * 1024);
    client_io.write_all(&first).await.unwrap();

    let relay = async {
        let Decided::Forward(forward) = front.accept(front_io).await.unwrap() else {
            panic!("not forwarded");
        };
        let mut relay = forward.relay(to_backend);
        let _ = format!("{relay:?}");
        let _ = relay.get_ref();
        let _ = relay.get_mut();
        relay.await
    };
    let peer = async {
        // The back-end server's HelloRetryRequest reaches the client...
        let mut hrr = [0; 5];
        client_io.read_exact(&mut hrr).await.unwrap();
        assert_eq!(hrr[0], 22);
        let mut body = vec![0; usize::from(u16::from_be_bytes([hrr[3], hrr[4]]))];
        client_io.read_exact(&mut body).await.unwrap();
        // ...which answers with a handshake message that is no ClientHello.
        client_io
            .write_all(&[22, 3, 3, 0, 4, 2, 0, 0, 0])
            .await
            .unwrap();
        let mut rest = Vec::new();
        client_io.read_to_end(&mut rest).await.unwrap();
        rest
    };
    let server = async { backend.accept(backend_io).await };
    let (relayed, rest, server) = timeout(LIMIT, async { tokio::join!(relay, peer, server) })
        .await
        .unwrap();
    let err = relayed.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(
        matches!(tls_error(&err), Some(Error::InvalidMessage(_))),
        "{err:?}"
    );
    // The plaintext alert, possibly after a change_cipher_spec.
    assert_eq!(&rest[rest.len() - 7..rest.len() - 2], &[21, 3, 3, 0, 2]);
    // The back-end server saw its transport end.
    assert!(server.is_err());
}

#[tokio::test]
async fn a_local_error_is_reported_without_waiting_for_the_client() {
    let pki = Pki::new();
    let keys = keys(6);
    let config = local_config(&pki, &keys);
    // Records the local server refuses: application data first
    // (unexpected_message), and a handshake message that is no ClientHello
    // (decode_error).
    for (first, description) in [
        (&[23, 3, 3, 0, 1, 0][..], 10),
        (&[22, 3, 1, 0, 4, 2, 0, 0, 0][..], 50),
    ] {
        for kind in [Stream::Buffered, Stream::Unbuffered] {
            let front = ClientFacingAcceptor::new(keys.clone());
            // The client keeps its write side open.
            let (mut client, front_io) = duplex(4096);
            client.write_all(first).await.unwrap();
            let Decided::Local(local) = timeout(LIMIT, front.accept(front_io))
                .await
                .unwrap()
                .unwrap()
            else {
                panic!("not local");
            };
            let err = match kind {
                Stream::Buffered => {
                    let acceptor = TlsAcceptor::from(config.clone());
                    timeout(LIMIT, local.into_stream(&acceptor))
                        .await
                        .expect("waited for the client")
                        .map(drop)
                }
                Stream::Unbuffered => {
                    let acceptor = unbuffered::TlsAcceptor::from(config.clone());
                    timeout(LIMIT, local.into_unbuffered_stream(&acceptor))
                        .await
                        .expect("waited for the client")
                        .map(drop)
                }
            }
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{kind:?}");
            assert!(tls_error(&err).is_some(), "{err:?}");
            // The plaintext alert went out first.
            let mut alert = [0; 7];
            client.read_exact(&mut alert).await.unwrap();
            assert_eq!(alert, [21, 3, 3, 0, 2, 2, description], "{kind:?}");
        }
    }
}

#[tokio::test]
async fn a_record_the_client_never_completes_is_dropped_at_its_end() {
    let pki = Pki::new();
    let keys = keys(7);
    let mut client = ClientConnection::new(
        client_config(&pki, enabled(keys.ech_config_list())),
        localhost(),
    )
    .unwrap();
    let mut first = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut first).unwrap();
    }
    let front = ClientFacingAcceptor::new(keys);
    let backend = backend(&pki, false, 64 * 1024);
    let (mut client_io, front_io) = duplex(64 * 1024);
    let (to_backend, backend_io) = duplex(64 * 1024);
    // The ClientHello, the start of a record, and the end of the input: the
    // client-facing server holds the partial record until the back-end
    // server answers, after the back-end server's write side was shut down.
    client_io.write_all(&first).await.unwrap();
    client_io.write_all(&[23, 3, 3, 0, 10, 1, 2]).await.unwrap();
    client_io.shutdown().await.unwrap();

    let relay = async {
        let Decided::Forward(forward) = front.accept(front_io).await.unwrap() else {
            panic!("not forwarded");
        };
        forward.relay(to_backend).await
    };
    let peer = async {
        let mut rest = Vec::new();
        client_io.read_to_end(&mut rest).await.unwrap();
        rest
    };
    let server = async { backend.accept(backend_io).await };
    let (relayed, rest, server) = timeout(LIMIT, async { tokio::join!(relay, peer, server) })
        .await
        .unwrap();
    let (up, down) = relayed.unwrap();
    // The ClientHello went up, the back-end server's flight came down.
    assert!(up > 0 && down > 0 && rest.len() as u64 == down);
    // The back-end server saw its transport end before a Finished.
    assert!(server.is_err());
}
