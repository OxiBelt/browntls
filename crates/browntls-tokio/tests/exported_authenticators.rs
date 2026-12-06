//! Exported authenticators (RFC 9261) through the asynchronous streams: the
//! buffered and the unbuffered client and server streams, the unified
//! stream, and the read and write halves of each split stream (through
//! `with_stream`). Every sequence of RFC 9261 §3 in TLS 1.3 and TLS 1.2,
//! the messages carried over the TLS connection itself by two tasks, and
//! streams returned before their handshake completed (0-RTT), which need a
//! flush before they can export.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::exported_authenticator::{
    AuthenticatorRequestExtensions, authenticator_context,
};
use browntls_core::pki_types::CertificateDer;
use browntls_core::server::{UnbufferedServerConnection, WebPkiClientVerifier};
use browntls_core::sign::CertifiedKey;
use browntls_core::{
    ClientConfig, ClientConnection, Error, ProtocolVersion, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};
use browntls_tokio::{ReadHalf, TlsStream, WriteHalf, client, server, unbuffered};
use common::server_early::{self, Setup as EarlySetup};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::oneshot;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

type Chain = Vec<CertificateDer<'static>>;

// ------------------------------------------------- the connections' methods

/// The client methods of RFC 9261, which the buffered and the unbuffered
/// client connections both have.
trait ClientMethods {
    fn request(&mut self, context: &[u8]) -> Result<Vec<u8>, Error>;
    fn answer(&mut self, request: &[u8], key: Option<&CertifiedKey>) -> Result<Vec<u8>, Error>;
    fn validate(&mut self, request: Option<&[u8]>, auth: &[u8]) -> Result<Option<Chain>, Error>;
}

/// The server methods of RFC 9261, likewise.
trait ServerMethods {
    fn request(&mut self, context: &[u8]) -> Result<Vec<u8>, Error>;
    fn answer(
        &mut self,
        request: Option<&[u8]>,
        key: Option<&CertifiedKey>,
    ) -> Result<Vec<u8>, Error>;
    fn validate(&mut self, request: &[u8], auth: &[u8]) -> Result<Option<Chain>, Error>;
}

macro_rules! client_methods {
    ($conn:ty) => {
        impl ClientMethods for $conn {
            fn request(&mut self, context: &[u8]) -> Result<Vec<u8>, Error> {
                self.request_authenticator(context, &AuthenticatorRequestExtensions::default())
            }

            fn answer(
                &mut self,
                request: &[u8],
                key: Option<&CertifiedKey>,
            ) -> Result<Vec<u8>, Error> {
                self.authenticator(request, key)
            }

            fn validate(
                &mut self,
                request: Option<&[u8]>,
                auth: &[u8],
            ) -> Result<Option<Chain>, Error> {
                self.validate_authenticator(request, auth)
            }
        }
    };
}

macro_rules! server_methods {
    ($conn:ty) => {
        impl ServerMethods for $conn {
            fn request(&mut self, context: &[u8]) -> Result<Vec<u8>, Error> {
                self.request_authenticator(context, &AuthenticatorRequestExtensions::default())
            }

            fn answer(
                &mut self,
                request: Option<&[u8]>,
                key: Option<&CertifiedKey>,
            ) -> Result<Vec<u8>, Error> {
                self.authenticator(request, key)
            }

            fn validate(&mut self, request: &[u8], auth: &[u8]) -> Result<Option<Chain>, Error> {
                self.validate_authenticator(request, auth)
            }
        }
    };
}

client_methods!(ClientConnection);
client_methods!(UnbufferedClientConnection);
server_methods!(ServerConnection);
server_methods!(UnbufferedServerConnection);

// ------------------------------------------- the ways to reach a connection

/// A client end: a stream, or one half of a split stream (holding the other
/// half, so that the connection stays open).
#[allow(clippy::large_enum_variant)]
enum ClientEnd {
    Buffered(client::TlsStream<DuplexStream>),
    Unbuffered(unbuffered::ClientTlsStream<DuplexStream>),
    Unified(TlsStream<DuplexStream>),
    BufferedRead(Halves<client::TlsStream<DuplexStream>>),
    BufferedWrite(Halves<client::TlsStream<DuplexStream>>),
    UnbufferedRead(Halves<unbuffered::ClientTlsStream<DuplexStream>>),
    UnbufferedWrite(Halves<unbuffered::ClientTlsStream<DuplexStream>>),
    UnifiedWrite(Halves<TlsStream<DuplexStream>>),
}

/// A server end, likewise.
#[allow(clippy::large_enum_variant)]
enum ServerEnd {
    Buffered(server::TlsStream<DuplexStream>),
    Unbuffered(unbuffered::ServerTlsStream<DuplexStream>),
    Unified(TlsStream<DuplexStream>),
    BufferedRead(Halves<server::TlsStream<DuplexStream>>),
    BufferedWrite(Halves<server::TlsStream<DuplexStream>>),
    UnbufferedRead(Halves<unbuffered::ServerTlsStream<DuplexStream>>),
    UnbufferedWrite(Halves<unbuffered::ServerTlsStream<DuplexStream>>),
    UnifiedRead(Halves<TlsStream<DuplexStream>>),
}

struct Halves<S> {
    read: ReadHalf<S>,
    write: WriteHalf<S>,
}

impl<S> Halves<S> {
    fn new((read, write): (ReadHalf<S>, WriteHalf<S>)) -> Self {
        Self { read, write }
    }
}

fn unified_client(stream: &mut TlsStream<DuplexStream>) -> &mut ClientConnection {
    match stream {
        TlsStream::Client(stream) => stream.get_mut().1,
        TlsStream::Server(_) => panic!("a server stream on the client's side"),
    }
}

fn unified_server(stream: &mut TlsStream<DuplexStream>) -> &mut ServerConnection {
    match stream {
        TlsStream::Server(stream) => stream.get_mut().1,
        TlsStream::Client(_) => panic!("a client stream on the server's side"),
    }
}

impl ClientEnd {
    /// Runs `f` on the connection, the way this end reaches it.
    async fn with<T>(&mut self, f: impl FnOnce(&mut dyn ClientMethods) -> T) -> T {
        let result: std::io::Result<T> = match self {
            Self::Buffered(s) => Ok(f(s.get_mut().1)),
            Self::Unbuffered(s) => Ok(f(s.get_mut().1)),
            Self::Unified(s) => Ok(f(unified_client(s))),
            Self::BufferedRead(h) => h.read.with_stream(|s| f(s.get_mut().1)).await,
            Self::BufferedWrite(h) => h.write.with_stream(|s| f(s.get_mut().1)).await,
            Self::UnbufferedRead(h) => h.read.with_stream(|s| f(s.get_mut().1)).await,
            Self::UnbufferedWrite(h) => h.write.with_stream(|s| f(s.get_mut().1)).await,
            Self::UnifiedWrite(h) => h.write.with_stream(|s| f(unified_client(s))).await,
        };
        result.unwrap_or_else(|err| panic!("a half failed: {err}"))
    }
}

impl ServerEnd {
    async fn with<T>(&mut self, f: impl FnOnce(&mut dyn ServerMethods) -> T) -> T {
        let result: std::io::Result<T> = match self {
            Self::Buffered(s) => Ok(f(s.get_mut().1)),
            Self::Unbuffered(s) => Ok(f(s.get_mut().1)),
            Self::Unified(s) => Ok(f(unified_server(s))),
            Self::BufferedRead(h) => h.read.with_stream(|s| f(s.get_mut().1)).await,
            Self::BufferedWrite(h) => h.write.with_stream(|s| f(s.get_mut().1)).await,
            Self::UnbufferedRead(h) => h.read.with_stream(|s| f(s.get_mut().1)).await,
            Self::UnbufferedWrite(h) => h.write.with_stream(|s| f(s.get_mut().1)).await,
            Self::UnifiedRead(h) => h.read.with_stream(|s| f(unified_server(s))).await,
        };
        result.unwrap_or_else(|err| panic!("a half failed: {err}"))
    }
}

// ---------------------------------------------------------------- the setup

struct Peers {
    pki: Pki,
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
}

impl Peers {
    /// A server that verifies client certificates from the CA without
    /// asking for one in the handshake, and a client with none.
    fn new(version: &'static SupportedProtocolVersion) -> Self {
        let pki = Pki::new();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
                .allow_unauthenticated()
                .build()
                .unwrap();
        let server_config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(pki.server_chain.clone(), pki.server_key())
            .unwrap();
        Self {
            client_config: Arc::new(pki.client_config(version)),
            server_config: Arc::new(server_config),
            pki,
        }
    }

    fn server_key(&self) -> CertifiedKey {
        CertifiedKey::from_der(
            self.pki.server_chain.clone(),
            self.pki.server_key(),
            &provider(),
        )
        .unwrap()
    }

    fn client_key(&self) -> CertifiedKey {
        CertifiedKey::from_der(
            self.pki.client_chain.clone(),
            self.pki.client_key(),
            &provider(),
        )
        .unwrap()
    }

    async fn buffered(
        &self,
    ) -> (
        client::TlsStream<DuplexStream>,
        server::TlsStream<DuplexStream>,
    ) {
        let (c, s) = duplex(64 * 1024);
        let connector = browntls_tokio::TlsConnector::from(self.client_config.clone());
        let acceptor = browntls_tokio::TlsAcceptor::from(self.server_config.clone());
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
        })
        .await
        .expect("handshake timed out");
        (client.unwrap(), server.unwrap())
    }

    async fn unbuffered(
        &self,
    ) -> (
        unbuffered::ClientTlsStream<DuplexStream>,
        unbuffered::ServerTlsStream<DuplexStream>,
    ) {
        let (c, s) = duplex(64 * 1024);
        let connector = unbuffered::TlsConnector::from(self.client_config.clone());
        let acceptor = unbuffered::TlsAcceptor::from(self.server_config.clone());
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
        })
        .await
        .expect("handshake timed out");
        (client.unwrap(), server.unwrap())
    }

    /// The client and server ends of case `n`: every kind of end on each
    /// side, buffered and unbuffered streams paired both ways.
    async fn ends(&self, n: usize) -> (ClientEnd, ServerEnd) {
        let buffered = || async { self.buffered().await };
        match n {
            0 => {
                let (c, s) = buffered().await;
                (ClientEnd::Buffered(c), ServerEnd::Buffered(s))
            }
            1 => {
                let (c, s) = self.unbuffered().await;
                (ClientEnd::Unbuffered(c), ServerEnd::Unbuffered(s))
            }
            2 => {
                let (c, s) = buffered().await;
                (ClientEnd::Unified(c.into()), ServerEnd::Unified(s.into()))
            }
            3 => {
                let (c, s) = buffered().await;
                (
                    ClientEnd::BufferedRead(Halves::new(c.into_split())),
                    ServerEnd::BufferedWrite(Halves::new(s.into_split())),
                )
            }
            4 => {
                let (c, s) = buffered().await;
                (
                    ClientEnd::BufferedWrite(Halves::new(c.into_split())),
                    ServerEnd::BufferedRead(Halves::new(s.into_split())),
                )
            }
            5 => {
                let (c, s) = self.unbuffered().await;
                (
                    ClientEnd::UnbufferedRead(Halves::new(c.into_split())),
                    ServerEnd::UnbufferedWrite(Halves::new(s.into_split())),
                )
            }
            6 => {
                let (c, s) = self.unbuffered().await;
                (
                    ClientEnd::UnbufferedWrite(Halves::new(c.into_split())),
                    ServerEnd::UnbufferedRead(Halves::new(s.into_split())),
                )
            }
            _ => {
                let (c, s) = buffered().await;
                let c: TlsStream<_> = c.into();
                let s: TlsStream<_> = s.into();
                (
                    ClientEnd::UnifiedWrite(Halves::new(c.into_split())),
                    ServerEnd::UnifiedRead(Halves::new(s.into_split())),
                )
            }
        }
    }
}

const CASES: usize = 8;

// ---------------------------------------------------------------- the tests

#[tokio::test]
async fn every_sequence_through_every_kind_of_stream_and_half() {
    for version in versions() {
        let peers = Peers::new(version);
        for case in 0..CASES {
            let (mut client, mut server) = peers.ends(case).await;
            let what = format!("case {case}, {version:?}");

            // Server authentication: the client asks, the server answers.
            let request = client.with(|c| c.request(b"client ctx")).await.unwrap();
            let server_key = peers.server_key();
            let auth = server
                .with(|s| s.answer(Some(&request), Some(&server_key)))
                .await
                .unwrap();
            assert_eq!(authenticator_context(&auth).unwrap(), b"client ctx");
            let chain = client.with(|c| c.validate(Some(&request), &auth)).await;
            assert_eq!(chain.unwrap().unwrap(), peers.pki.server_chain, "{what}");
            // A request is answered once.
            let again = client.with(|c| c.validate(Some(&request), &auth)).await;
            assert!(again.is_err(), "{what}");

            // Client authentication: the server asks, the client answers.
            let request = server.with(|s| s.request(b"server ctx")).await.unwrap();
            let client_key = peers.client_key();
            let auth = client
                .with(|c| c.answer(&request, Some(&client_key)))
                .await
                .unwrap();
            let chain = server.with(|s| s.validate(&request, &auth)).await;
            assert_eq!(chain.unwrap().unwrap(), peers.pki.client_chain, "{what}");

            // The empty authenticator declines a request.
            let request = server.with(|s| s.request(b"declined")).await.unwrap();
            let auth = client.with(|c| c.answer(&request, None)).await.unwrap();
            let chain = server.with(|s| s.validate(&request, &auth)).await;
            assert_eq!(chain.unwrap(), None, "{what}");

            // A spontaneous server authenticator.
            let auth = server
                .with(|s| s.answer(None, Some(&server_key)))
                .await
                .unwrap();
            assert_eq!(authenticator_context(&auth).unwrap().len(), 32);
            let chain = client.with(|c| c.validate(None, &auth)).await;
            assert_eq!(chain.unwrap().unwrap(), peers.pki.server_chain, "{what}");
            // Its context is used once.
            let again = client.with(|c| c.validate(None, &auth)).await;
            assert!(again.is_err(), "{what}");

            // A tampered authenticator fails, and the connection goes on.
            let request = client.with(|c| c.request(b"tampered")).await.unwrap();
            let mut auth = server
                .with(|s| s.answer(Some(&request), Some(&server_key)))
                .await
                .unwrap();
            *auth.last_mut().unwrap() ^= 1;
            let err = client.with(|c| c.validate(Some(&request), &auth)).await;
            assert_eq!(err.unwrap_err(), Error::DecryptError, "{what}");
            exchange(&mut client, &mut server).await;
        }
    }
}

/// Plaintext still flows both ways after the authenticators.
async fn exchange(client: &mut ClientEnd, server: &mut ServerEnd) {
    let mut c = client_io(client);
    let mut s = server_io(server);
    timeout(LIMIT, async {
        let mut buf = [0; 4];
        c.0.write_all(b"ping").await.unwrap();
        c.0.flush().await.unwrap();
        s.1.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        s.0.write_all(b"pong").await.unwrap();
        s.0.flush().await.unwrap();
        c.1.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    })
    .await
    .expect("the exchange timed out");
}

type Writer<'a> = Box<dyn tokio::io::AsyncWrite + Unpin + Send + 'a>;
type Reader<'a> = Box<dyn tokio::io::AsyncRead + Unpin + Send + 'a>;

/// A writer and a reader over one end: the stream twice, or its halves.
fn client_io(end: &mut ClientEnd) -> (Writer<'_>, Reader<'_>) {
    match end {
        ClientEnd::Buffered(s) => split_ref(s),
        ClientEnd::Unbuffered(s) => split_ref(s),
        ClientEnd::Unified(s) => split_ref(s),
        ClientEnd::BufferedRead(h) | ClientEnd::BufferedWrite(h) => halves(h),
        ClientEnd::UnbufferedRead(h) | ClientEnd::UnbufferedWrite(h) => halves(h),
        ClientEnd::UnifiedWrite(h) => halves(h),
    }
}

fn server_io(end: &mut ServerEnd) -> (Writer<'_>, Reader<'_>) {
    match end {
        ServerEnd::Buffered(s) => split_ref(s),
        ServerEnd::Unbuffered(s) => split_ref(s),
        ServerEnd::Unified(s) => split_ref(s),
        ServerEnd::BufferedRead(h) | ServerEnd::BufferedWrite(h) => halves(h),
        ServerEnd::UnbufferedRead(h) | ServerEnd::UnbufferedWrite(h) => halves(h),
        ServerEnd::UnifiedRead(h) => halves(h),
    }
}

fn halves<S>(h: &mut Halves<S>) -> (Writer<'_>, Reader<'_>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    (Box::new(&mut h.write), Box::new(&mut h.read))
}

/// One stream as both writer and reader, used one after the other.
fn split_ref<S>(s: &mut S) -> (Writer<'_>, Reader<'_>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let (r, w) = tokio::io::split(s);
    (Box::new(w), Box::new(r))
}

#[tokio::test]
async fn authenticators_carried_over_the_connection_by_two_tasks() {
    // The application protocol of the test: a one-byte tag and a two-byte
    // length before each message. The server's reader task answers
    // requests through the write half's turn with the stream.
    for version in versions() {
        let peers = Arc::new(Peers::new(version));
        let (client, server) = peers.buffered().await;
        let (mut server_read, server_write) = server.into_split();
        let server_write = Arc::new(tokio::sync::Mutex::new(server_write));

        let server_task = {
            let peers = peers.clone();
            let server_write = server_write.clone();
            tokio::spawn(async move {
                let key = peers.server_key();
                while let Some((tag, request)) = read_message(&mut server_read).await {
                    assert_eq!(tag, b'R');
                    let mut write = server_write.lock().await;
                    let auth = write
                        .with_stream(|s| s.get_mut().1.authenticator(Some(&request), Some(&key)))
                        .await
                        .unwrap()
                        .unwrap();
                    write_message(&mut *write, b'A', &auth).await;
                }
                server_write.lock().await.shutdown().await.unwrap();
            })
        };

        let (mut client_read, mut client_write) = client.into_split();
        for round in 0..3u8 {
            let context = [b'c', round];
            let request = client_write
                .with_stream(|s| {
                    s.get_mut()
                        .1
                        .request_authenticator(&context, &AuthenticatorRequestExtensions::default())
                })
                .await
                .unwrap()
                .unwrap();
            write_message(&mut client_write, b'R', &request).await;
            let (tag, auth) = timeout(LIMIT, read_message(&mut client_read))
                .await
                .expect("no answer")
                .expect("the server closed");
            assert_eq!(tag, b'A');
            let chain = client_read
                .with_stream(|s| s.get_mut().1.validate_authenticator(Some(&request), &auth))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(chain, peers.pki.server_chain);
        }
        client_write.shutdown().await.unwrap();
        timeout(LIMIT, server_task)
            .await
            .expect("the server task hung")
            .unwrap();
        assert!(read_message(&mut client_read).await.is_none());
        let client = client_read.reunite(client_write).unwrap();
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(if version == &browntls_core::version::TLS13 {
                ProtocolVersion::TLSv1_3
            } else {
                ProtocolVersion::TLSv1_2
            })
        );
    }
}

async fn write_message(w: &mut (impl tokio::io::AsyncWrite + Unpin), tag: u8, body: &[u8]) {
    let len = u16::try_from(body.len()).unwrap().to_be_bytes();
    w.write_all(&[tag, len[0], len[1]]).await.unwrap();
    w.write_all(body).await.unwrap();
    w.flush().await.unwrap();
}

/// The next message, or `None` at the end of the stream.
async fn read_message(r: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<(u8, Vec<u8>)> {
    let mut head = [0; 3];
    match r.read_exact(&mut head).await {
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        other => other.unwrap(),
    };
    let mut body = vec![0; usize::from(u16::from_be_bytes([head[1], head[2]]))];
    r.read_exact(&mut body).await.unwrap();
    Some((head[0], body))
}

/// The early streams of one 0-RTT connection, buffered or unbuffered on
/// both sides: before the handshake completes, a request can be made but
/// nothing exported; a flush completes the handshake.
async fn early_case(unbuffered_streams: bool) {
    let setup = EarlySetup::new();
    setup.first_connection().await;
    let server_key = CertifiedKey::from_der(
        setup.pki.server_chain.clone(),
        setup.pki.server_key(),
        &provider(),
    )
    .unwrap();
    let (c, s) = duplex(64 * 1024);
    let (request_tx, request_rx) = oneshot::channel::<Vec<u8>>();
    let (auth_tx, auth_rx) = oneshot::channel::<Vec<u8>>();

    let client_side = async {
        let mut client: ClientEnd = if unbuffered_streams {
            let connector =
                unbuffered::TlsConnector::from(setup.client_config.clone()).early_data(true);
            ClientEnd::Unbuffered(connector.connect(localhost(), c).await.unwrap())
        } else {
            ClientEnd::Buffered(setup.connector.connect(localhost(), c).await.unwrap())
        };
        let request = client.with(|c| c.request(b"early ctx")).await.unwrap();
        let err = client.with(|c| c.validate(None, b"\x14\x00\x00\x00")).await;
        assert_eq!(err.unwrap_err(), Error::HandshakeNotComplete);
        request_tx.send(request.clone()).unwrap();
        let (mut w, _) = client_io(&mut client);
        w.write_all(b"early").await.unwrap();
        w.flush().await.unwrap();
        drop(w);
        let auth = auth_rx.await.unwrap();
        let chain = client.with(|c| c.validate(Some(&request), &auth)).await;
        assert_eq!(chain.unwrap().unwrap(), setup.pki.server_chain);
    };
    let server_side = async {
        let mut server: ServerEnd = if unbuffered_streams {
            ServerEnd::Unbuffered(setup.unbuffered_acceptor(false).accept(s).await.unwrap())
        } else {
            ServerEnd::Buffered(setup.acceptor(false).accept(s).await.unwrap())
        };
        // An authenticator needs the exporter, so the completed handshake.
        let request = request_rx.await.unwrap();
        let err = server
            .with(|s| s.answer(Some(&request), Some(&server_key)))
            .await;
        assert_eq!(err.unwrap_err(), Error::HandshakeNotComplete);
        let (mut w, _) = server_io(&mut server);
        w.flush().await.unwrap();
        drop(w);
        let auth = server
            .with(|s| s.answer(Some(&request), Some(&server_key)))
            .await
            .unwrap();
        auth_tx.send(auth).unwrap();
        server
    };
    let ((), mut server) = timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("timed out");
    // The early data stayed readable for the server.
    let early = match &mut server {
        ServerEnd::Buffered(s) => server_early::read_early(s, 5).await,
        ServerEnd::Unbuffered(s) => server_early::read_early_unbuffered(s, 5).await,
        _ => unreachable!(),
    };
    assert_eq!(early, b"early");
}

#[tokio::test]
async fn early_buffered_streams_export_once_flushed() {
    early_case(false).await;
}

#[tokio::test]
async fn early_unbuffered_streams_export_once_flushed() {
    early_case(true).await;
}
