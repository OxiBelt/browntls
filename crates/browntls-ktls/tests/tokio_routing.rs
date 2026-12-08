//! `browntls-tokio` streams, over buffered and unbuffered connections,
//! placed by the load-aware routing
//! (`browntls_ktls::routing::AsyncRoutedStream`): in userspace while kernel
//! TLS is not in the order, with the kernel while it is, back in userspace
//! when the kernel cannot take them or the routing keeps them there, timed
//! in both places, and placed in their 0-RTT phase.
//!
//! The routing's state is process-wide, so everything runs in one test
//! function (each integration test file is its own process). The parts
//! that need kernel TLS are skipped without the `tls` module unless
//! `BROWNTLS_KTLS_REQUIRED=1`.

#![cfg(all(target_os = "linux", feature = "native", feature = "tokio"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::native::accel::load::{self, Config, Phase, kernel};
use browntls_core::kernel::KernelHandoffBlocker;
use browntls_core::server::{PostHandshakeAuthStatus, ServerSessionMemoryCache};
use browntls_core::{ProtocolVersion, SupportedCipherSuite};
use browntls_ktls::StreamHandoffError;
use browntls_ktls::routing::{self, AsyncOffload, AsyncRoutedStream, Place, Records};
use browntls_tokio::{TlsAcceptor, TlsConnector, client, server, unbuffered};
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// One full record per write, so that every write is long enough to time.
const WRITE: usize = 16384;
const LIMIT: Duration = Duration::from_secs(60);

/// What became of one end of a connection.
#[derive(Debug)]
struct End {
    place: Place,
    /// The kind of the kernel's refusal, for an end that was placed with
    /// the kernel and stayed in userspace.
    refusal: Option<io::ErrorKind>,
}

impl End {
    fn of<T: AsyncOffload>(tls: &AsyncRoutedStream<T>) -> Self {
        Self {
            place: tls.place(),
            refusal: match tls {
                AsyncRoutedStream::Kernel(_) => None,
                AsyncRoutedStream::Userspace(stream) => {
                    stream.kernel_refusal().map(io::Error::kind)
                }
            },
        }
    }
}

/// The connections under the streams of a connection's ends.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// `browntls_tokio::{client, server}::TlsStream`.
    Buffered,
    /// `browntls_tokio::unbuffered::{ClientTlsStream, ServerTlsStream}`.
    Unbuffered,
}

const KINDS: [Kind; 2] = [Kind::Buffered, Kind::Unbuffered];

/// A stream the routing places, by the constructor for its type.
trait Routable: AsyncOffload + Send + 'static {
    // The error hands the stream back.
    #[allow(clippy::result_large_err)]
    fn route(
        self,
    ) -> impl Future<Output = Result<AsyncRoutedStream<Self>, StreamHandoffError<Self>>> + Send;

    /// Reads the 0-RTT data a server accepted to its end (servers only).
    fn read_early(&mut self) -> impl Future<Output = Vec<u8>> + Send {
        async { unreachable!("a client reads no early data") }
    }
}

macro_rules! routable {
    ($stream:ty, $route:ident $(, $early:ident)?) => {
        impl Routable for $stream {
            fn route(
                self,
            ) -> impl Future<Output = Result<AsyncRoutedStream<Self>, StreamHandoffError<Self>>> + Send
            {
                AsyncRoutedStream::$route(self)
            }

            $(
                async fn read_early(&mut self) -> Vec<u8> {
                    read_to_end_async(&mut self.$early().unwrap()).await
                }
            )?
        }
    };
}

routable!(client::TlsStream<TcpStream>, from_client);
routable!(server::TlsStream<TcpStream>, from_server, early_data);
routable!(
    unbuffered::ClientTlsStream<TcpStream>,
    from_unbuffered_client
);
routable!(
    unbuffered::ServerTlsStream<TcpStream>,
    from_unbuffered_server,
    early_data_reader
);

/// A connected loopback pair of Tokio sockets: (client, server).
fn tokio_pair() -> (TcpStream, TcpStream) {
    let (client, server) = tcp_pair();
    let tokio = |tcp: std::net::TcpStream| {
        tcp.set_nonblocking(true).unwrap();
        TcpStream::from_std(tcp).unwrap()
    };
    (tokio(client), tokio(server))
}

async fn read_n_async<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Vec<u8> {
    let mut buf = vec![0; n];
    timeout(LIMIT, r.read_exact(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();
    buf
}

async fn read_to_end_async<R: AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
    let mut buf = Vec::new();
    timeout(LIMIT, r.read_to_end(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();
    buf
}

/// Writes `data` one record at a time, and flushes.
async fn write_records<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) {
    timeout(LIMIT, async {
        for chunk in data.chunks(WRITE) {
            w.write_all(chunk).await.unwrap();
        }
        w.flush().await.unwrap();
    })
    .await
    .expect("write timed out");
}

async fn shutdown_async<W: AsyncWrite + Unpin>(w: &mut W) {
    timeout(LIMIT, w.shutdown())
        .await
        .expect("shutdown timed out")
        .unwrap();
}

/// Runs one connection with `suite` over loopback between streams of
/// `kind`, both ends placed after the handshake, the server's on another
/// task: `writes` records of data in each direction and an orderly close.
/// Returns what became of the client's and the server's end.
async fn connection(
    pki: &Pki,
    suite: SupportedCipherSuite,
    kind: Kind,
    writes: usize,
    extraction: bool,
) -> [End; 2] {
    connection_with_server_limit(pki, suite, kind, writes, extraction, None).await
}

async fn connection_with_server_limit(
    pki: &Pki,
    suite: SupportedCipherSuite,
    kind: Kind,
    writes: usize,
    extraction: bool,
    server_limit: Option<u16>,
) -> [End; 2] {
    let mut client_config = pki.client_config(suite);
    client_config.enable_secret_extraction = extraction;
    let mut server_config = pki.server_config(suite);
    server_config.enable_secret_extraction = extraction;
    if let Some(limit) = server_limit {
        server_config.record_size_limit = Some(limit);
    }
    let (client_config, server_config) = (Arc::new(client_config), Arc::new(server_config));
    let (client_tcp, server_tcp) = tokio_pair();
    let up = Arc::new(pattern(writes * WRITE, 1));
    let down = Arc::new(pattern(writes * WRITE, 2));
    match kind {
        Kind::Buffered => {
            let (client, server) = tokio::join!(
                TlsConnector::from(client_config).connect(localhost(), client_tcp),
                TlsAcceptor::from(server_config).accept(server_tcp),
            );
            exchange(client.unwrap(), server.unwrap(), up, down, suite).await
        }
        Kind::Unbuffered => {
            let (client, server) = tokio::join!(
                unbuffered::TlsConnector::from(client_config).connect(localhost(), client_tcp),
                unbuffered::TlsAcceptor::from(server_config).accept(server_tcp),
            );
            exchange(client.unwrap(), server.unwrap(), up, down, suite).await
        }
    }
}

/// Places both ends of a connection, sends `up` and `down` through them
/// and closes it.
async fn exchange<C: Routable, S: Routable>(
    client: C,
    server: S,
    up: Arc<Vec<u8>>,
    down: Arc<Vec<u8>>,
    suite: SupportedCipherSuite,
) -> [End; 2] {
    let (sent, expected) = (down.clone(), up.clone());
    let server = tokio::spawn(async move {
        let mut tls = timeout(LIMIT, server.route())
            .await
            .expect("placement timed out")
            .unwrap();
        let end = End::of(&tls);
        assert_eq!(read_n_async(&mut tls, expected.len()).await, *expected);
        write_records(&mut tls, &sent).await;
        // The client's close_notify.
        assert!(read_to_end_async(&mut tls).await.is_empty());
        shutdown_async(&mut tls).await;
        end
    });
    let mut tls = timeout(LIMIT, client.route())
        .await
        .expect("placement timed out")
        .unwrap();
    let end = End::of(&tls);
    write_records(&mut tls, &up).await;
    assert_eq!(read_n_async(&mut tls, down.len()).await, *down, "{suite:?}");
    shutdown_async(&mut tls).await;
    assert!(read_to_end_async(&mut tls).await.is_empty(), "{suite:?}");
    [end, server.await.unwrap()]
}

/// Runs one resumed connection with the TLS 1.3 `suite` between streams of
/// `kind` whose ends are placed in their 0-RTT phase: the client before it
/// has sent anything (it has no cipher suite yet), the server before the
/// client's Finished. The early data reaches the server once and in
/// front, wherever the ends went. Returns what became of the client's and
/// the server's end.
async fn early_connection(pki: &Pki, suite: SupportedCipherSuite, kind: Kind) -> [End; 2] {
    let mut client_config = pki.client_config(suite);
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);
    let mut server_config = pki.server_config(suite);
    server_config.max_early_data_size = 1024;
    server_config.session_storage = ServerSessionMemoryCache::new(8);
    let server_config = Arc::new(server_config);
    match kind {
        Kind::Buffered => {
            let connector = TlsConnector::from(client_config).early_data(true);
            let acceptor = TlsAcceptor::from(server_config).early_data(true);
            // A first connection leaves the client a ticket.
            let (client_tcp, server_tcp) = tokio_pair();
            let (client, server) = tokio::join!(
                connector.connect(localhost(), client_tcp),
                acceptor.accept(server_tcp),
            );
            let (mut client, mut server) = (client.unwrap(), server.unwrap());
            server.write_all(b"t").await.unwrap();
            shutdown_async(&mut server).await;
            assert_eq!(read_to_end_async(&mut client).await, b"t");
            assert!(client.get_ref().1.tls13_tickets_received() > 0);

            let (client_tcp, server_tcp) = tokio_pair();
            let server = tokio::spawn(async move {
                let server = timeout(LIMIT, acceptor.accept(server_tcp))
                    .await
                    .expect("accept timed out")
                    .unwrap();
                assert!(server.get_ref().1.is_handshaking());
                early_server(server).await
            });
            let client = connector.connect(localhost(), client_tcp).await.unwrap();
            assert!(client.get_ref().1.is_handshaking());
            assert!(client.get_ref().1.negotiated_cipher_suite().is_none());
            [early_client(client).await, server.await.unwrap()]
        }
        Kind::Unbuffered => {
            let connector = unbuffered::TlsConnector::from(client_config).early_data(true);
            let acceptor = unbuffered::TlsAcceptor::from(server_config).early_data(true);
            let (client_tcp, server_tcp) = tokio_pair();
            let (client, server) = tokio::join!(
                connector.connect(localhost(), client_tcp),
                acceptor.accept(server_tcp),
            );
            let (mut client, mut server) = (client.unwrap(), server.unwrap());
            server.write_all(b"t").await.unwrap();
            shutdown_async(&mut server).await;
            assert_eq!(read_to_end_async(&mut client).await, b"t");
            assert!(client.get_ref().1.tls13_tickets_received() > 0);

            let (client_tcp, server_tcp) = tokio_pair();
            let server = tokio::spawn(async move {
                let server = timeout(LIMIT, acceptor.accept(server_tcp))
                    .await
                    .expect("accept timed out")
                    .unwrap();
                assert!(server.get_ref().1.is_handshaking());
                early_server(server).await
            });
            let client = connector.connect(localhost(), client_tcp).await.unwrap();
            assert!(client.get_ref().1.is_handshaking());
            assert!(client.get_ref().1.negotiated_cipher_suite().is_none());
            [early_client(client).await, server.await.unwrap()]
        }
    }
}

const EARLY: &[u8] = b"early request";
const ALL: &[u8] = b"early request and more";

/// The client's end of [`early_connection`]: sends the early data, then
/// places the stream.
async fn early_client<C: Routable>(mut client: C) -> End {
    client.write_all(EARLY).await.unwrap();
    let mut tls = timeout(LIMIT, client.route())
        .await
        .expect("placement timed out")
        .unwrap();
    let end = End::of(&tls);
    write_records(&mut tls, &ALL[EARLY.len()..]).await;
    assert_eq!(read_n_async(&mut tls, 5).await, b"reply");
    shutdown_async(&mut tls).await;
    assert!(read_to_end_async(&mut tls).await.is_empty());
    end
}

/// The server's end of [`early_connection`], placed before the client's
/// Finished.
async fn early_server<S: Routable>(server: S) -> End {
    let mut tls = timeout(LIMIT, server.route())
        .await
        .expect("placement timed out")
        .unwrap();
    let end = End::of(&tls);
    let mut got = Vec::new();
    match &mut tls {
        // The handover completed the handshake and took the early data,
        // which the stream returns first.
        AsyncRoutedStream::Kernel(stream) => {
            assert_eq!(stream.early_data_len(), EARLY.len());
        }
        // Nothing was taken out of the stream: its early data is where it
        // was, and ends with the handshake.
        AsyncRoutedStream::Userspace(stream) => {
            assert_eq!(stream.early_data_len(), 0);
            assert!(stream.received().is_empty());
            got = stream.get_mut().read_early().await;
            assert!(got.starts_with(EARLY));
        }
    }
    got.extend(read_n_async(&mut tls, ALL.len() - got.len()).await);
    assert_eq!(got, ALL);
    write_records(&mut tls, b"reply").await;
    assert!(read_to_end_async(&mut tls).await.is_empty());
    shutdown_async(&mut tls).await;
    end
}

/// What the peer of [`peer_limit_connection`] sends first.
const GREETING: &[u8] = b"greeting from a peer that takes small records";

/// What became of the routed client of [`peer_limit_connection`]: its
/// end, the kernel's refusal, and what the handover had taken out of the
/// stream.
type PeerLimit = (End, Option<String>, Vec<u8>);

/// Runs one connection with `suite` whose server is a buffered Tokio peer
/// that asked for records of at most 1000 bytes and sends its greeting
/// first, and whose client, of `kind`, is placed by the routing after
/// reading the greeting's first byte: the rest is in the stream for the
/// handover to take before it asks whether the kernel can make such
/// records. The peer refuses larger records.
async fn peer_limit_connection(pki: &Pki, suite: SupportedCipherSuite, kind: Kind) -> PeerLimit {
    let client_config = Arc::new(pki.client_config(suite));
    let mut server_config = pki.server_config(suite);
    server_config.record_size_limit = Some(1000);
    let server_config = Arc::new(server_config);
    let (client_tcp, server_tcp) = tokio_pair();
    let up = Arc::new(pattern(3 * WRITE, 1));
    let down = Arc::new(pattern(3 * WRITE, 2));
    let (expected, sent) = (up.clone(), down.clone());
    let peer = tokio::spawn(async move {
        let mut tls = timeout(LIMIT, TlsAcceptor::from(server_config).accept(server_tcp))
            .await
            .expect("handshake timed out")
            .unwrap();
        write_records(&mut tls, GREETING).await;
        assert_eq!(read_n_async(&mut tls, expected.len()).await, *expected);
        write_records(&mut tls, &sent).await;
        // The client's close_notify.
        assert!(read_to_end_async(&mut tls).await.is_empty());
        shutdown_async(&mut tls).await;
    });
    let routed = match kind {
        Kind::Buffered => {
            let connect = TlsConnector::from(client_config).connect(localhost(), client_tcp);
            limited_client(connect.await.unwrap(), &up, &down).await
        }
        Kind::Unbuffered => {
            let connector = unbuffered::TlsConnector::from(client_config);
            let connect = connector.connect(localhost(), client_tcp);
            limited_client(connect.await.unwrap(), &up, &down).await
        }
    };
    peer.await.unwrap();
    routed
}

/// The client's end of [`peer_limit_connection`].
async fn limited_client<C: Routable>(mut client: C, up: &[u8], down: &[u8]) -> PeerLimit {
    assert_eq!(read_n_async(&mut client, 1).await, GREETING[..1]);
    let mut tls = timeout(LIMIT, client.route())
        .await
        .expect("placement timed out")
        .unwrap();
    let end = End::of(&tls);
    let (refusal, taken) = match &tls {
        AsyncRoutedStream::Kernel(_) => (None, Vec::new()),
        AsyncRoutedStream::Userspace(stream) => (
            stream.kernel_refusal().map(ToString::to_string),
            stream.received().to_vec(),
        ),
    };
    // Wherever the rest of the greeting is, it comes first.
    assert_eq!(
        read_n_async(&mut tls, GREETING.len() - 1).await,
        GREETING[1..]
    );
    write_records(&mut tls, up).await;
    assert_eq!(read_n_async(&mut tls, down.len()).await, down);
    shutdown_async(&mut tls).await;
    assert!(read_to_end_async(&mut tls).await.is_empty());
    (end, refusal, taken)
}

/// A server stream that asks its client for a certificate after the
/// handshake.
trait AuthServer: Routable {
    fn request_client_auth(&mut self);
    fn blocker(&self) -> Option<KernelHandoffBlocker>;
    fn authenticated(&self) -> bool;
}

macro_rules! auth_server {
    ($stream:ty) => {
        impl AuthServer for $stream {
            fn request_client_auth(&mut self) {
                self.get_mut().1.request_client_auth().unwrap();
            }

            fn blocker(&self) -> Option<KernelHandoffBlocker> {
                self.get_ref().1.kernel_handoff_blocker()
            }

            fn authenticated(&self) -> bool {
                self.get_ref().1.post_handshake_auth_status()
                    == Some(PostHandshakeAuthStatus::Authenticated)
            }
        }
    };
}

auth_server!(server::TlsStream<TcpStream>);
auth_server!(unbuffered::ServerTlsStream<TcpStream>);

/// What the server of [`awaiting_answer`] sends once it is placed.
const ASKED: &[u8] = b"asked for a certificate";

/// What the client of [`awaiting_answer`] sends once it answered.
const ANSWERED: &[u8] = b"answered";

/// Places a server stream of `kind`, with the TLS 1.3 `suite`, that asked
/// its client for a certificate after the handshake and checks it for
/// revocation, before the client answered. The routing does not wait for
/// the answer, which the kernel cannot check, and leaves the stream in
/// userspace untouched, with the reason; the stream then takes the answer.
/// (A routing that waited would read the answer, which the client sends as
/// soon as it reads the request, and hand the stream to the kernel.)
async fn awaiting_answer(pki: &Pki, suite: SupportedCipherSuite, kind: Kind) {
    let client_config = Arc::new(pki.post_handshake_auth_client_config(suite));
    let server_config = Arc::new(pki.post_handshake_auth_server_config(suite));
    let (client_tcp, server_tcp) = tokio_pair();
    let client = tokio::spawn(async move {
        let connect = TlsConnector::from(client_config).connect(localhost(), client_tcp);
        let mut tls = timeout(LIMIT, connect)
            .await
            .expect("handshake timed out")
            .unwrap();
        // Reading answers the CertificateRequest in front of the data.
        assert_eq!(read_n_async(&mut tls, ASKED.len()).await, ASKED);
        write_records(&mut tls, ANSWERED).await;
        // The server's close_notify.
        assert!(read_to_end_async(&mut tls).await.is_empty());
        shutdown_async(&mut tls).await;
    });
    match kind {
        Kind::Buffered => {
            let accept = TlsAcceptor::from(server_config).accept(server_tcp);
            awaiting_server(accept.await.unwrap()).await;
        }
        Kind::Unbuffered => {
            let accept = unbuffered::TlsAcceptor::from(server_config).accept(server_tcp);
            awaiting_server(accept.await.unwrap()).await;
        }
    }
    client.await.unwrap();
}

/// The server's end of [`awaiting_answer`].
async fn awaiting_server<S: AuthServer>(mut server: S) {
    server.request_client_auth();
    // The CertificateRequest goes out.
    timeout(LIMIT, server.flush()).await.unwrap().unwrap();
    assert_eq!(
        server.blocker(),
        Some(KernelHandoffBlocker::RevocationPending)
    );
    let tls = timeout(Duration::from_secs(5), server.route())
        .await
        .expect("placement timed out")
        .unwrap();
    let AsyncRoutedStream::Userspace(mut stream) = tls else {
        panic!("handed over with the client's answer outstanding");
    };
    let refusal = stream.kernel_refusal().unwrap();
    assert_eq!(refusal.kind(), io::ErrorKind::Unsupported, "{refusal}");
    assert_eq!(
        refusal.to_string(),
        KernelHandoffBlocker::RevocationPending.to_string()
    );
    assert!(stream.received().is_empty());
    write_records(&mut stream, ASKED).await;
    assert_eq!(read_n_async(&mut stream, ANSWERED.len()).await, ANSWERED);
    assert!(stream.get_ref().authenticated());
    assert_eq!(stream.get_ref().blocker(), None);
    shutdown_async(&mut stream).await;
    assert!(read_to_end_async(&mut stream).await.is_empty());
}

/// The stream that places connections with `suite`, by the suite's name.
fn records_of(suite: SupportedCipherSuite) -> Option<Records> {
    let name = format!("{:?}", suite.suite());
    if name.contains("AES_128_GCM") {
        Some(Records::Aes128Gcm)
    } else if name.contains("AES_256_GCM") {
        Some(Records::Aes256Gcm)
    } else if name.contains("CHACHA20_POLY1305") {
        Some(Records::ChaCha20Poly1305)
    } else {
        None
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streams_go_where_the_routing_places_them() {
    let pki = Pki::new();
    let suites = offloadable_suites();
    let has_kernel_tls = kernel_tls();
    let routed: Vec<(SupportedCipherSuite, Records)> = suites
        .iter()
        .filter_map(|suite| Some((*suite, records_of(*suite)?)))
        .collect();
    assert!(routed.len() >= 3, "{suites:?}");
    assert!(
        routed.len() < suites.len(),
        "AES-CCM has no stream: {suites:?}"
    );
    let tls13 = routed
        .iter()
        .map(|(suite, _)| *suite)
        .find(|suite| suite.version().version == ProtocolVersion::TLSv1_3)
        .unwrap();

    // Kernel TLS is not in the order: every stream stays in userspace and
    // the kernel is not asked, with routing off or on.
    assert!(!routing::is_active());
    for enabled in [false, true] {
        if enabled {
            load::enable(Config::DEFAULT).unwrap();
        }
        for kind in KINDS {
            for suite in &suites {
                for end in connection(&pki, *suite, kind, 2, true).await {
                    assert_eq!(
                        (end.place, end.refusal),
                        (Place::Userspace, None),
                        "{suite:?} {kind:?}"
                    );
                }
            }
            for end in early_connection(&pki, tls13, kind).await {
                assert_eq!(
                    (end.place, end.refusal),
                    (Place::Userspace, None),
                    "{kind:?}"
                );
            }
        }
        assert_eq!(kernel::status_all().count(), 0);
    }
    load::disable();

    // Activating asks the running kernel, which may load the `tls` module
    // for it.
    let has_kernel_tls = match routing::activate() {
        Ok(()) => true,
        Err(err) => {
            assert!(!has_kernel_tls && !routing::is_active(), "{err}");
            // Put it in the order all the same: a kernel that refuses.
            kernel::activate();
            false
        }
    };
    assert!(routing::is_active());
    for kind in KINDS {
        let [_, server] =
            connection_with_server_limit(&pki, tls13, kind, 1, true, Some(1000)).await;
        assert_eq!(
            (server.place, server.refusal),
            (Place::Userspace, Some(io::ErrorKind::Unsupported)),
            "{kind:?}"
        );
    }

    // A peer that asked for smaller records than the protocol's largest
    // needs a kernel that can be told to make them (Linux 6.19). An older
    // one refuses the stream only after the handover took the data
    // received first, which the stream in userspace returns first. (The
    // peer refuses larger records.)
    let newer_kernel = tx_max_payload_len_kernel();
    for kind in KINDS {
        for suite in &suites {
            let (end, refusal, taken) = peer_limit_connection(&pki, *suite, kind).await;
            let (place, kind_of) = (end.place, end.refusal);
            if has_kernel_tls && place == Place::Kernel {
                assert_eq!(kind_of, None, "{suite:?} {kind:?}");
            } else if has_kernel_tls {
                assert!(!newer_kernel, "a newer kernel refused: {refusal:?}");
                assert_eq!(
                    (place, kind_of),
                    (Place::Userspace, Some(io::ErrorKind::Unsupported)),
                    "{suite:?} {kind:?}"
                );
                let refusal = refusal.unwrap();
                assert!(refusal.contains("TLS_TX_MAX_PAYLOAD_LEN"), "{refusal}");
                assert_eq!(taken, GREETING[1..], "{suite:?} {kind:?}");
            } else {
                // Without the module nothing is taken.
                assert_eq!(place, Place::Userspace, "{suite:?} {kind:?}");
                assert!(kind_of.is_some(), "{suite:?} {kind:?}");
                assert!(taken.is_empty(), "{suite:?} {kind:?}");
            }
        }
        // A server that waits for its client's answer to a post-handshake
        // CertificateRequest is not waited for.
        awaiting_answer(&pki, tls13, kind).await;
    }

    // In the order: every stream goes to the kernel, or stays in userspace
    // with the kernel's refusal when it cannot go.
    for kind in KINDS {
        for suite in &suites {
            for end in connection(&pki, *suite, kind, 2, true).await {
                if has_kernel_tls {
                    let (place, refusal) = (end.place, end.refusal);
                    assert_eq!(
                        (place, refusal),
                        (Place::Kernel, None),
                        "{suite:?} {kind:?}"
                    );
                } else {
                    assert_eq!(end.place, Place::Userspace, "{suite:?} {kind:?}");
                    assert!(end.refusal.is_some(), "{suite:?} {kind:?}");
                }
            }
            // A stream without a kernel form is refused before the kernel
            // is asked.
            for end in connection(&pki, *suite, kind, 1, false).await {
                assert_eq!(
                    (end.place, end.refusal),
                    (Place::Userspace, Some(io::ErrorKind::Unsupported)),
                    "{suite:?} {kind:?}"
                );
            }
        }
        // So do streams in their 0-RTT phase: the handover completes the
        // handshake, and a refusal leaves them in the phase.
        for end in early_connection(&pki, tls13, kind).await {
            if has_kernel_tls {
                assert_eq!((end.place, end.refusal), (Place::Kernel, None), "{kind:?}");
            } else {
                assert_eq!(end.place, Place::Userspace, "{kind:?}");
                assert!(end.refusal.is_some(), "{kind:?}");
            }
        }
    }

    // With load-aware routing the writes are timed where they happen.
    load::enable(Config::DEFAULT).unwrap();
    // The streams whose kernel channel has a cost: it is kept when the
    // share changes, and two suites may share a stream.
    let mut kernel_timed = Vec::new();
    // Unbuffered streams first: the first suite of each stream of records
    // shows that they are timed on their own.
    let kinds = [Kind::Unbuffered, Kind::Buffered];
    for (suite, records) in &routed {
        // Kept in userspace by the routing: the kernel is not asked.
        kernel::set_fixed(*records, 100).unwrap();
        for kind in kinds {
            for end in connection(&pki, *suite, kind, 400, true).await {
                assert_eq!(
                    (end.place, end.refusal),
                    (Place::Userspace, None),
                    "{suite:?} {kind:?}"
                );
            }
            let s = kernel::status(*records).unwrap();
            println!("{kind:?}: {s}");
            assert_eq!((s.phase, s.shifted_percent), (Phase::Fixed, 100));
            assert!(s.alternate_cost.is_some_and(|ps| ps > 0), "{s}");
            assert_eq!(
                s.primary_cost.is_some(),
                kernel_timed.contains(records),
                "{s}"
            );
        }

        // All with the kernel.
        kernel::set_fixed(*records, 0).unwrap();
        for kind in kinds {
            let ends = connection(&pki, *suite, kind, 400, true).await;
            let s = kernel::status(*records).unwrap();
            println!("{kind:?}: {s}");
            for end in ends {
                if has_kernel_tls {
                    let (place, refusal) = (end.place, end.refusal);
                    assert_eq!(
                        (place, refusal),
                        (Place::Kernel, None),
                        "{suite:?} {kind:?}"
                    );
                    assert!(s.primary_cost.is_some_and(|ps| ps > 0), "{s}");
                    kernel_timed.push(*records);
                } else {
                    // Refused streams are timed as what they are.
                    assert_eq!(end.place, Place::Userspace, "{suite:?} {kind:?}");
                    assert!(end.refusal.is_some(), "{suite:?} {kind:?}");
                    assert_eq!(s.primary_cost, None, "{s}");
                }
            }
        }

        // Half and half: ends in different places talk to each other.
        kernel::set_fixed(*records, 50).unwrap();
        let mut kept = 0;
        for round in 0..16 {
            let kind = KINDS[round % 2];
            for end in connection(&pki, *suite, kind, 2, true).await {
                if end.refusal.is_none() && end.place == Place::Userspace {
                    kept += 1;
                } else {
                    let kernel = end.place == Place::Kernel;
                    assert_eq!(kernel, has_kernel_tls, "{suite:?} {kind:?}");
                }
            }
        }
        assert!((1..32).contains(&kept), "{suite:?}: {kept} of 32 ends");
        kernel::clear_fixed(*records);
    }
    // A suite without a stream follows the order.
    for suite in suites.iter().filter(|suite| records_of(**suite).is_none()) {
        for kind in KINDS {
            for end in connection(&pki, *suite, kind, 2, true).await {
                let kernel = end.place == Place::Kernel;
                assert_eq!(kernel, has_kernel_tls, "{suite:?} {kind:?}");
            }
        }
    }

    // Out of the order again.
    routing::deactivate();
    assert!(!routing::is_active());
    for (suite, _) in &routed {
        for kind in KINDS {
            for end in connection(&pki, *suite, kind, 2, true).await {
                assert_eq!(
                    (end.place, end.refusal),
                    (Place::Userspace, None),
                    "{suite:?} {kind:?}"
                );
            }
        }
    }
    load::disable();
}
