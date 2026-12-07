//! `browntls-tokio` clients placed by the load-aware routing
//! (`browntls_ktls::routing::AsyncRoutedStream`) in their 0-RTT phase,
//! before their handshake chose a cipher suite. The kernel is asked about
//! the suite the handshake chose once the handover has completed it, so
//! a client ends where a client that already had that suite ends: with
//! the kernel, or in userspace when the kernel does not take its cipher.
//! A cipher the kernel lacks keeps only the clients that end with it in
//! userspace, not every client in its 0-RTT phase.
//!
//! On a kernel that takes every cipher, every client goes to the kernel;
//! a kernel without one (no `chacha20poly1305` module, say) checks the
//! rest. The routing's state is process-wide, so everything runs in one
//! test function. Without the `tls` module everything stays in userspace,
//! which `BROWNTLS_KTLS_REQUIRED=1` makes a failure.

#![cfg(all(target_os = "linux", feature = "native", feature = "tokio"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::SupportedCipherSuite;
use browntls_core::crypto::native::accel::load::kernel;
use browntls_core::server::ServerSessionMemoryCache;
use browntls_ktls::StreamHandoffError;
use browntls_ktls::routing::{self, AsyncOffload, AsyncRoutedStream, Place};
use browntls_tokio::{TlsAcceptor, TlsConnector, client, unbuffered};
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(60);

/// What a client sends in its 0-RTT phase, when it has one.
const EARLY: &[u8] = b"early request";
/// What it sends once it is placed.
const LATER: &[u8] = b" and more";
const REPLY: &[u8] = b"reply";

/// What became of a client.
#[derive(Debug, PartialEq)]
struct End {
    place: Place,
    /// The kind of the kernel's refusal, for a client that was placed with
    /// the kernel and stayed in userspace.
    refusal: Option<io::ErrorKind>,
}

/// A client stream the routing places.
trait Routable: AsyncOffload + Send + 'static {
    // The error hands the stream back.
    #[allow(clippy::result_large_err)]
    fn route(
        self,
    ) -> impl Future<Output = Result<AsyncRoutedStream<Self>, StreamHandoffError<Self>>> + Send;

    fn suite(&self) -> Option<SupportedCipherSuite>;
}

macro_rules! routable {
    ($stream:ty, $route:ident) => {
        impl Routable for $stream {
            fn route(
                self,
            ) -> impl Future<Output = Result<AsyncRoutedStream<Self>, StreamHandoffError<Self>>> + Send
            {
                AsyncRoutedStream::$route(self)
            }

            fn suite(&self) -> Option<SupportedCipherSuite> {
                self.get_ref().1.negotiated_cipher_suite()
            }
        }
    };
}

routable!(client::TlsStream<TcpStream>, from_client);
routable!(
    unbuffered::ClientTlsStream<TcpStream>,
    from_unbuffered_client
);

/// The connections under the client streams.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Buffered,
    Unbuffered,
}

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

/// A buffered server that accepts 0-RTT data: it reads what the client
/// sends, `EARLY` (as 0-RTT data when `early`) and `LATER`, replies and
/// waits for the client's `close_notify`.
async fn serve(acceptor: TlsAcceptor, tcp: TcpStream, early: bool) {
    let mut tls = timeout(LIMIT, acceptor.accept(tcp))
        .await
        .expect("accept timed out")
        .unwrap();
    let mut got = match tls.early_data() {
        Some(mut early_data) => read_to_end_async(&mut early_data).await,
        None => Vec::new(),
    };
    assert_eq!(got.starts_with(EARLY), early);
    let want = EARLY.len() + LATER.len();
    got.extend(read_n_async(&mut tls, want - got.len()).await);
    assert_eq!(got, [EARLY, LATER].concat());
    tls.write_all(REPLY).await.unwrap();
    tls.flush().await.unwrap();
    assert!(read_to_end_async(&mut tls).await.is_empty());
    tls.shutdown().await.unwrap();
}

/// Places a client of `kind` with the TLS 1.3 `suite`, which talks to a
/// [`serve`]r: in its 0-RTT phase, with no suite yet and 0-RTT data sent,
/// when `early`, otherwise after its handshake.
async fn placed(pki: &Pki, suite: SupportedCipherSuite, kind: Kind, early: bool) -> End {
    let mut client_config = pki.client_config(suite);
    client_config.enable_early_data = early;
    let client_config = Arc::new(client_config);
    let mut server_config = pki.server_config(suite);
    server_config.max_early_data_size = 1024;
    server_config.session_storage = ServerSessionMemoryCache::new(8);
    let acceptor = TlsAcceptor::from(Arc::new(server_config)).early_data(true);
    match kind {
        Kind::Buffered => {
            let connector = TlsConnector::from(client_config).early_data(early);
            let connect = move |tcp| connector.connect(localhost(), tcp);
            run(acceptor, connect, early).await
        }
        Kind::Unbuffered => {
            let connector = unbuffered::TlsConnector::from(client_config).early_data(early);
            let connect = move |tcp| connector.connect(localhost(), tcp);
            run(acceptor, connect, early).await
        }
    }
}

/// [`placed`] with the client's `connect`.
async fn run<C, F>(acceptor: TlsAcceptor, connect: impl Fn(TcpStream) -> F, early: bool) -> End
where
    C: Routable,
    F: Future<Output = io::Result<C>>,
{
    if early {
        // A first connection leaves the client a ticket.
        let (client_tcp, server_tcp) = tokio_pair();
        let (client, server) = tokio::join!(connect(client_tcp), acceptor.accept(server_tcp));
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        server.write_all(b"t").await.unwrap();
        server.shutdown().await.unwrap();
        assert_eq!(read_to_end_async(&mut client).await, b"t");
    }
    let (client_tcp, server_tcp) = tokio_pair();
    let server = tokio::spawn(serve(acceptor, server_tcp, early));
    let mut client = timeout(LIMIT, connect(client_tcp))
        .await
        .expect("connect timed out")
        .unwrap();
    if early {
        assert_eq!(client.suite(), None, "no 0-RTT phase");
        client.write_all(EARLY).await.unwrap();
    }
    let mut tls = timeout(LIMIT, client.route())
        .await
        .expect("placement timed out")
        .unwrap();
    let end = End {
        place: tls.place(),
        refusal: match &tls {
            AsyncRoutedStream::Kernel(_) => None,
            AsyncRoutedStream::Userspace(stream) => stream.kernel_refusal().map(io::Error::kind),
        },
    };
    if !early {
        tls.write_all(EARLY).await.unwrap();
    }
    tls.write_all(LATER).await.unwrap();
    tls.flush().await.unwrap();
    assert_eq!(read_n_async(&mut tls, REPLY.len()).await, REPLY);
    tls.shutdown().await.unwrap();
    assert!(read_to_end_async(&mut tls).await.is_empty());
    server.await.unwrap();
    end
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_in_its_0rtt_phase_ends_where_its_suite_takes_it() {
    let pki = Pki::new();
    let has_kernel_tls = kernel_tls();
    if let Err(err) = routing::activate() {
        assert!(!has_kernel_tls, "{err}");
        // Put it in the order all the same: a kernel that refuses.
        kernel::activate();
    }
    assert!(routing::is_active());
    let suites: Vec<_> = offloadable_suites()
        .into_iter()
        .filter(|suite| suite.tls13().is_some())
        .collect();
    assert!(suites.len() >= 3, "{suites:?}");
    let mut refused = Vec::new();
    for suite in &suites {
        for kind in [Kind::Buffered, Kind::Unbuffered] {
            let after = placed(&pki, *suite, kind, false).await;
            let early = placed(&pki, *suite, kind, true).await;
            assert_eq!(early, after, "{suite:?} {kind:?}");
            if after.place == Place::Userspace {
                assert!(after.refusal.is_some(), "{suite:?} {kind:?}");
                if has_kernel_tls {
                    refused.push(suite.suite());
                }
            }
        }
    }
    // A kernel that refuses one cipher still takes the clients of the
    // others, also in their 0-RTT phase.
    eprintln!("refused by the kernel: {refused:?}");
    if has_kernel_tls {
        assert!(refused.len() < 2 * suites.len(), "{refused:?}");
    }
}
