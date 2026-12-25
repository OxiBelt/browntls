//! The stream part of `tls_tokio_pool`: a client and a server stream, each
//! buffered or unbuffered, in a `SmartQueryPool`, over an in-memory
//! transport; permits the input holds keep the streams waiting.
//!
//! Input: a mode byte (bit 0 an unbuffered client, bits 1-2 the server:
//! `TlsAcceptor`, unbuffered `TlsAcceptor`, `LazyConfigAcceptor` and
//! `StartHandshake`, the unbuffered ones; bit 3 unbuffered streams that
//! borrow their record buffers from a `SmartContextPool` keeping 4, 0, 1
//! or 16 of them by bits 4-5), two option bytes for the pool (as for the
//! query part, at most two permits), the two priorities, then up to 64
//! operations ([`StreamOp`]).
//!
//! With a pool that has room for all their buffers, idle streams must
//! hold none at the end: dropping them gives the pool nothing.

use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};

use browntls_core::{ClientConfig, ServerConfig};
use browntls_tokio::pool::{SmartContextPool, SmartQueryPermit, SmartQueryPool};
use browntls_tokio::{LazyConfigAcceptor, TlsAcceptor, TlsConnector, client, server, unbuffered};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex};

use crate::input::Input;
use crate::tls_conn::setup::{Pki, assert_prefix, server_name};

const MAX_OPS: usize = 64;
/// All writes of one input together: the transport holds it all, so no
/// write waits for the peer to read.
const BUDGET: usize = 24 * 1024;
const MAX_HELD: usize = 2;

#[derive(Clone, Copy)]
#[repr(u8)]
enum StreamOp {
    /// `side, length`: one write of that many bytes.
    Write,
    /// `side, flags`: one read; bit 0 through `poll_fill_buf`.
    Read,
    /// `side`: one flush.
    Flush,
    /// Takes a permit of the pool, if one is free.
    Hold,
    /// Gives a permit back.
    Release,
    /// `side, priority (i8)`: `set_query_priority`.
    Priority,
    /// `side, choice, priority (i8)`: `set_query_pool`, with the pool or
    /// with none.
    SetPool,
}

const OPS: [StreamOp; 7] = [
    StreamOp::Write,
    StreamOp::Read,
    StreamOp::Flush,
    StreamOp::Hold,
    StreamOp::Release,
    StreamOp::Priority,
    StreamOp::SetPool,
];

fn cx() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

fn configs() -> &'static (Arc<ClientConfig>, Arc<ServerConfig>) {
    static CONFIGS: OnceLock<(Arc<ClientConfig>, Arc<ServerConfig>)> = OnceLock::new();
    CONFIGS.get_or_init(|| {
        let pki = Pki::get();
        let provider = Arc::new(crate::native_provider());
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .expect("the provider's versions")
            .with_root_certificates(pki.roots.clone())
            .with_no_client_auth();
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .expect("the provider's versions")
            .with_no_client_auth()
            .with_single_cert(pki.server_chain.clone(), pki.server_key())
            .expect("the server's certificate");
        (Arc::new(client), Arc::new(server))
    })
}

/// A stream of either API.
trait Duplex: AsyncBufRead + AsyncWrite + Unpin {}

impl<T: AsyncBufRead + AsyncWrite + Unpin> Duplex for T {}

enum Stream {
    Client(Box<client::TlsStream<DuplexStream>>),
    Server(Box<server::TlsStream<DuplexStream>>),
    UnbufferedClient(Box<unbuffered::ClientTlsStream<DuplexStream>>),
    UnbufferedServer(Box<unbuffered::ServerTlsStream<DuplexStream>>),
}

macro_rules! each {
    ($stream:expr, $s:ident => $e:expr) => {
        match $stream {
            Stream::Client($s) => $e,
            Stream::Server($s) => $e,
            Stream::UnbufferedClient($s) => $e,
            Stream::UnbufferedServer($s) => $e,
        }
    };
}

impl Stream {
    fn io(&mut self) -> Pin<&mut dyn Duplex> {
        each!(self, s => Pin::new(&mut **s))
    }

    fn set_query_pool(&mut self, pool: Option<(SmartQueryPool, i64)>) {
        each!(self, s => s.set_query_pool(pool));
    }

    fn query_priority(&self) -> Option<i64> {
        each!(self, s => s.query_priority())
    }

    fn set_query_priority(&mut self, priority: i64) -> bool {
        each!(self, s => s.set_query_priority(priority))
    }
}

type Handshake<T> = Pin<Box<dyn Future<Output = io::Result<T>>>>;

/// Polls both handshakes until both streams are there.
fn handshake(
    mut client: Handshake<Stream>,
    mut server: Handshake<Stream>,
) -> Option<(Stream, Stream)> {
    let (mut c, mut s) = (None, None);
    for _ in 0..256 {
        if c.is_none()
            && let Poll::Ready(result) = client.as_mut().poll(&mut cx())
        {
            c = Some(result.ok()?);
        }
        if s.is_none()
            && let Poll::Ready(result) = server.as_mut().poll(&mut cx())
        {
            s = Some(result.ok()?);
        }
        if let (Some(_), Some(_)) = (&c, &s) {
            return c.zip(s);
        }
    }
    panic!("the handshake did not complete");
}

/// The server's handshake through the lazy acceptor.
async fn lazy(io: DuplexStream, pool: SmartQueryPool, priority: i64) -> io::Result<Stream> {
    let start = LazyConfigAcceptor::new(browntls_core::server::Acceptor::default(), io).await?;
    let stream = start
        .query_pool(pool, priority)
        .into_stream(configs().1.clone())
        .await?;
    Ok(Stream::Server(Box::new(stream)))
}

async fn lazy_unbuffered(
    io: DuplexStream,
    pool: SmartQueryPool,
    priority: i64,
    contexts: Option<SmartContextPool>,
) -> io::Result<Stream> {
    let acceptor = browntls_core::server::UnbufferedAcceptor::default();
    let start = unbuffered::LazyConfigAcceptor::new(acceptor, io).await?;
    let mut start = start.query_pool(pool, priority);
    if let Some(contexts) = contexts {
        start = start.context_pool(contexts);
    }
    let stream = start.into_stream(configs().1.clone()).await?;
    Ok(Stream::UnbufferedServer(Box::new(stream)))
}

pub(super) fn run(input: &mut Input<'_>) {
    let mode = input.byte();
    let options = super::options(input, 2);
    let priorities = [i64::from(input.byte() as i8), i64::from(input.byte() as i8)];
    let pool = SmartQueryPool::new(options);
    let (client_config, server_config) = configs().clone();
    let (c, s) = duplex(64 * 1024);
    let max_idle = [4, 0, 1, 16][usize::from(mode >> 4) & 3];
    let contexts = (mode & 8 != 0).then(|| SmartContextPool::new(max_idle));
    let client: Handshake<Stream> = if mode & 1 == 0 {
        let connector = TlsConnector::from(client_config).query_pool(pool.clone(), priorities[0]);
        let _ = format!("{connector:?}");
        let connect = connector.connect(server_name(), c);
        Box::pin(async move { Ok(Stream::Client(Box::new(connect.await?))) })
    } else {
        let mut connector =
            unbuffered::TlsConnector::from(client_config).query_pool(pool.clone(), priorities[0]);
        if let Some(contexts) = &contexts {
            connector = connector.context_pool(contexts.clone());
        }
        let _ = format!("{connector:?}");
        let connect = connector.connect(server_name(), c);
        Box::pin(async move { Ok(Stream::UnbufferedClient(Box::new(connect.await?))) })
    };
    let server: Handshake<Stream> = match (mode >> 1) & 3 {
        0 => {
            let acceptor = TlsAcceptor::from(server_config).query_pool(pool.clone(), priorities[1]);
            let _ = format!("{acceptor:?}");
            let accept = acceptor.accept(s);
            Box::pin(async move { Ok(Stream::Server(Box::new(accept.await?))) })
        }
        1 => {
            let mut acceptor = unbuffered::TlsAcceptor::from(server_config)
                .query_pool(pool.clone(), priorities[1]);
            if let Some(contexts) = &contexts {
                acceptor = acceptor.context_pool(contexts.clone());
            }
            let _ = format!("{acceptor:?}");
            let accept = acceptor.accept(s);
            Box::pin(async move { Ok(Stream::UnbufferedServer(Box::new(accept.await?))) })
        }
        2 => Box::pin(lazy(s, pool.clone(), priorities[1])),
        _ => Box::pin(lazy_unbuffered(
            s,
            pool.clone(),
            priorities[1],
            contexts.clone(),
        )),
    };
    let Some((client, server)) = handshake(client, server) else {
        panic!("an undisturbed handshake failed");
    };
    let streams = [client, server];
    for (stream, priority) in streams.iter().zip(priorities) {
        assert_eq!(stream.query_priority(), Some(priority));
    }
    let mut world = World {
        pool,
        contexts,
        streams,
        held: Vec::new(),
        sent: [Vec::new(), Vec::new()],
        received: [Vec::new(), Vec::new()],
    };
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        world.step(input);
    }
    world.finish();
}

struct World {
    pool: SmartQueryPool,
    /// Where unbuffered streams borrow their record buffers, if they do.
    contexts: Option<SmartContextPool>,
    streams: [Stream; 2],
    held: Vec<SmartQueryPermit>,
    /// Plaintext each side wrote.
    sent: [Vec<u8>; 2],
    /// Plaintext each side read.
    received: [Vec<u8>; 2],
}

impl World {
    fn step(&mut self, input: &mut Input<'_>) {
        let op = OPS[input.choose(OPS.len())];
        let side = usize::from(input.byte() & 1);
        match op {
            StreamOp::Write => {
                let len = usize::from(input.byte()) * 16 + 1;
                self.write(side, len);
            }
            StreamOp::Read => {
                let fill = input.bool();
                self.read(side, fill);
            }
            StreamOp::Flush => {
                let poll = self.streams[side].io().poll_flush(&mut cx());
                assert!(!matches!(poll, Poll::Ready(Err(_))), "a flush failed");
            }
            StreamOp::Hold => {
                if self.held.len() < MAX_HELD {
                    let mut acquire = pin!(self.pool.acquire(0));
                    if let Poll::Ready(Ok(permit)) = acquire.as_mut().poll(&mut cx()) {
                        self.held.push(permit);
                    }
                }
            }
            StreamOp::Release => {
                self.held.pop();
            }
            StreamOp::Priority => {
                let priority = i64::from(input.byte() as i8);
                let stream = &mut self.streams[side];
                let had = stream.query_priority().is_some();
                assert_eq!(stream.set_query_priority(priority), had);
                if had {
                    assert_eq!(stream.query_priority(), Some(priority));
                }
            }
            StreamOp::SetPool => {
                let choice = input.bool();
                let priority = i64::from(input.byte() as i8);
                let pool = choice.then(|| (self.pool.clone(), priority));
                self.streams[side].set_query_pool(pool);
                assert_eq!(
                    self.streams[side].query_priority(),
                    choice.then_some(priority)
                );
            }
        }
        assert!(self.pool.running() <= self.pool.options().max_running.get());
    }

    /// Whether a failed operation failed as documented: a full queue.
    fn check_error(&self, err: &io::Error) {
        assert_eq!(err.kind(), io::ErrorKind::QuotaExceeded, "{err}");
        assert!(self.pool.options().max_waiting.is_some());
    }

    fn write(&mut self, side: usize, len: usize) {
        let room = BUDGET - self.sent[0].len() - self.sent[1].len();
        let len = len.min(room);
        if len == 0 {
            return;
        }
        let data: Vec<u8> = (0..len)
            .map(|i| (self.sent[side].len() + i) as u8 ^ side as u8)
            .collect();
        match self.streams[side].io().poll_write(&mut cx(), &data) {
            Poll::Ready(Ok(n)) => {
                assert!(n > 0 && n <= len, "a write took {n} of {len} bytes");
                self.sent[side].extend_from_slice(&data[..n]);
            }
            Poll::Ready(Err(err)) => self.check_error(&err),
            Poll::Pending => {}
        }
    }

    /// One read by `side`; whether it gave bytes.
    fn read(&mut self, side: usize, fill: bool) -> bool {
        let mut got = Vec::new();
        let stream = self.streams[side].io();
        let poll = if fill {
            let mut stream = stream;
            match stream.as_mut().poll_fill_buf(&mut cx()) {
                Poll::Ready(Ok(chunk)) => {
                    got.extend_from_slice(chunk);
                    let n = chunk.len();
                    stream.consume(n);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        } else {
            let mut buf = [0; 4096];
            let mut buf = ReadBuf::new(&mut buf);
            let poll = AsyncRead::poll_read(stream, &mut cx(), &mut buf);
            got.extend_from_slice(buf.filled());
            poll
        };
        if let Poll::Ready(Err(err)) = &poll {
            self.check_error(err);
        }
        self.received[side].extend_from_slice(&got);
        assert_prefix(&self.received[side], &self.sent[1 - side], "pooled stream");
        !got.is_empty()
    }

    /// With every permit the input held given back: everything written
    /// arrives.
    fn finish(mut self) {
        self.held.clear();
        for _ in 0..256 {
            let mut moved = false;
            for stream in &mut self.streams {
                let _ = stream.io().poll_flush(&mut cx());
            }
            for side in 0..2 {
                moved |= self.read(side, false);
            }
            // A permit given back at the end of a poll goes to the other
            // stream, which a waker would have woken: poll again until no
            // turn is left.
            if !moved && self.pool.running() == 0 {
                break;
            }
        }
        for side in 0..2 {
            assert_eq!(
                self.received[side].len(),
                self.sent[1 - side].len(),
                "everything written arrives"
            );
        }
        let World {
            pool,
            contexts,
            streams,
            ..
        } = self;
        let kept = contexts.as_ref().map(SmartContextPool::idle_buffers);
        drop(streams);
        if let (Some(contexts), Some(kept)) = (contexts, kept)
            && contexts.max_idle() >= 4
        {
            assert_eq!(contexts.idle_buffers(), kept, "idle streams hold buffers");
        }
        assert_eq!((pool.running(), pool.waiting()), (0, 0), "the pool is idle");
    }
}
