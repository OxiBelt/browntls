//! The relay between a client and the back-end server it was forwarded to.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use browntls_core::ech::split::ClientFacing;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::common::coop;

/// How much one read from either side takes.
const BUF_LEN: usize = 16 * 1024;

/// Rounds of reads and writes in one poll before the relay yields to the
/// other tasks of its worker, so that two peers that keep sending cannot
/// keep it to themselves (with or without the `coop` feature).
const ROUNDS_PER_POLL: usize = 32;

/// Relays a forwarded connection between the client and the back-end server
/// until both directions end; see
/// [`Forward::relay`](super::Forward::relay).
///
/// First the inner ClientHello goes to the back-end server. Until the
/// back-end server's first handshake message shows that no second
/// ClientHello follows, the client-facing server inspects both directions
/// (a HelloRetryRequest makes it decrypt the client's second
/// ClientHelloOuter and forward its inner ClientHello); after that, bytes
/// are copied unmodified. Each direction reads only once what it read
/// before was written, so neither side is read faster than the other side
/// takes the bytes. (While inspecting, a read from one side may also
/// release up to about one record the client-facing server held for the
/// other direction.)
///
/// When one side's transport ends, the other side's write side is shut down
/// once everything before the end was written, and the other direction
/// goes on. The future resolves to the bytes written to the back-end server
/// and to the client, once both directions ended and both write sides were
/// shut down. A read, write or shutdown error resolves it at once with that
/// error. A ClientHello the client-facing server refuses resolves it with an
/// `InvalidData` error wrapping the [`browntls_core::Error`], once the
/// plaintext alert reporting it was written to the client (or could not
/// be).
#[must_use = "futures do nothing unless polled"]
pub struct Relay<C, B> {
    /// Inspects the handshake; `None` once both directions are copied
    /// unmodified.
    front: Option<ClientFacing>,
    client: C,
    backend: B,
    /// Client to back-end server.
    up: Lane,
    /// Back-end server to client.
    down: Lane,
    /// A refusal to report once its alert was written to the client.
    refused: Option<io::Error>,
    done: bool,
}

/// One direction: bytes read and not written yet.
#[derive(Default)]
struct Lane {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    /// The source ended.
    eof: bool,
    /// The destination's write side was shut down.
    shut: bool,
    need_flush: bool,
    written: u64,
}

impl Lane {
    fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Queues `bytes` for the destination. Once its write side was shut
    /// down they are dropped: the client-facing server releases bytes after
    /// the source ended only from a record the source never completed.
    fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.shut {
            return;
        }
        if self.is_empty() {
            self.start = 0;
            self.end = 0;
        }
        let end = self.end + bytes.len();
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        self.buf[self.end..end].copy_from_slice(bytes);
        self.end = end;
    }

    /// Writes what the lane holds to `to`, then flushes it: `Ready(true)`
    /// when anything moved.
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        to: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        let mut moved = false;
        while !self.is_empty() {
            match Pin::new(&mut *to).poll_write(cx, &self.buf[self.start..self.end]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "the transport accepted no bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.start += n;
                    self.written += n as u64;
                    self.need_flush = true;
                    moved = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending if moved => return Poll::Ready(Ok(true)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.start = 0;
        self.end = 0;
        if self.need_flush {
            match Pin::new(&mut *to).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.need_flush = false;
                    moved = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending if moved => return Poll::Ready(Ok(true)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(moved))
    }

    /// Reads from `from` into the empty lane: `Ready(Some(n))` for `n`
    /// bytes, `Ready(None)` at the end.
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        from: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<usize>>> {
        if self.buf.len() < BUF_LEN {
            self.buf.resize(BUF_LEN, 0);
        }
        self.start = 0;
        self.end = 0;
        let mut read = ReadBuf::new(&mut self.buf);
        match Pin::new(from).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let n = read.filled().len();
                if n == 0 {
                    self.eof = true;
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Ready(Ok(Some(n)))
                }
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Shuts `to` down once the source ended and everything was written.
    fn poll_shut<W: AsyncWrite + Unpin>(
        &mut self,
        to: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        if self.shut || !self.eof || !self.is_empty() || self.need_flush {
            return Poll::Ready(Ok(false));
        }
        match Pin::new(to).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                self.shut = true;
                Poll::Ready(Ok(true))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<C, B> Relay<C, B> {
    pub(super) fn new(mut front: ClientFacing, client: C, backend: B) -> Self {
        let mut up = Lane::default();
        let mut down = Lane::default();
        up.push(&front.take_for_backend());
        down.push(&front.take_for_client());
        let front = (!front.is_relaying()).then_some(front);
        Self {
            front,
            client,
            backend,
            up,
            down,
            refused: None,
            done: false,
        }
    }

    /// The client's and the back-end server's transports.
    pub fn get_ref(&self) -> (&C, &B) {
        (&self.client, &self.backend)
    }

    /// The client's and the back-end server's transports.
    pub fn get_mut(&mut self) -> (&mut C, &mut B) {
        (&mut self.client, &mut self.backend)
    }

    /// Whether both directions are copied unmodified: the client-facing
    /// server inspects nothing any more.
    pub fn is_relaying(&self) -> bool {
        self.front.is_none()
    }

    /// Hands what was read from one side to the client-facing server, and
    /// queues what it releases for each side.
    fn inspect(&mut self, from_client: bool) {
        let Some(front) = &mut self.front else {
            return;
        };
        let lane = if from_client {
            &mut self.up
        } else {
            &mut self.down
        };
        let read = &lane.buf[lane.start..lane.end];
        let result = if from_client {
            front.read_client(read)
        } else {
            front.read_backend(read)
        };
        lane.start = 0;
        lane.end = 0;
        self.up.push(&front.take_for_backend());
        self.down.push(&front.take_for_client());
        match result {
            Err(error) => {
                // Nothing more goes to the back-end server; the alert goes
                // to the client.
                self.up = Lane::default();
                self.refused = Some(io::Error::new(io::ErrorKind::InvalidData, error));
                self.front = None;
            }
            Ok(()) if front.is_relaying() => self.front = None,
            Ok(()) => {}
        }
    }
}

impl<C, B> Relay<C, B>
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_relay(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(u64, u64)>> {
        for _ in 0..ROUNDS_PER_POLL {
            let mut moved = false;

            if self.refused.is_some() {
                // Only the alert is left to write.
                let wrote = self.down.poll_write(&mut self.client, cx);
                let finished = match wrote {
                    Poll::Ready(Ok(_)) => self.down.is_empty() && !self.down.need_flush,
                    Poll::Ready(Err(_)) => true,
                    Poll::Pending => return Poll::Pending,
                };
                if finished {
                    self.done = true;
                    let Some(error) = self.refused.take() else {
                        unreachable!()
                    };
                    return Poll::Ready(Err(error));
                }
                continue;
            }

            for from_client in [true, false] {
                let (lane, from, to): (&mut Lane, &mut dyn Io, &mut dyn Io) = if from_client {
                    (&mut self.up, &mut self.client, &mut self.backend)
                } else {
                    (&mut self.down, &mut self.backend, &mut self.client)
                };
                if let Poll::Ready(wrote) = lane.poll_write(to, cx) {
                    moved |= wrote?;
                }
                if lane.is_empty()
                    && !lane.eof
                    && let Poll::Ready(read) = lane.poll_read(from, cx)
                {
                    moved = true;
                    if let Some(n) = read? {
                        lane.end = n;
                        self.inspect(from_client);
                        if self.refused.is_some() {
                            // Only the alert goes on; nothing more is read.
                            break;
                        }
                    }
                }
            }
            if self.refused.is_some() {
                continue;
            }
            if let Poll::Ready(shut) = self.up.poll_shut(&mut self.backend, cx) {
                moved |= shut?;
            }
            if let Poll::Ready(shut) = self.down.poll_shut(&mut self.client, cx) {
                moved |= shut?;
            }
            if self.up.shut && self.down.shut {
                self.done = true;
                return Poll::Ready(Ok((self.up.written, self.down.written)));
            }
            if !moved {
                return Poll::Pending;
            }
        }
        // Yield: run again after the other tasks had their turn.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A transport, as either side of the relay.
trait Io: AsyncRead + AsyncWrite + Unpin {}

impl<T: AsyncRead + AsyncWrite + Unpin> Io for T {}

impl<C, B> Future for Relay<C, B>
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    type Output = io::Result<(u64, u64)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        // Like any future, this one must not be polled after it returned
        // `Ready`.
        assert!(!this.done, "relay polled after completion");
        let result = coop::budgeted(cx, |cx| this.poll_relay(cx));
        if result.is_ready() {
            this.done = true;
        }
        result
    }
}

impl<C, B> fmt::Debug for Relay<C, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("front", &self.front)
            .field("to_backend", &self.up.written)
            .field("to_client", &self.down.written)
            .finish_non_exhaustive()
    }
}
