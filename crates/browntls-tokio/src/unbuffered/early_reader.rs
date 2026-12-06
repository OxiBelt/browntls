//! Reading the client's 0-RTT ("early") data on a server stream.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use browntls_core::server::UnbufferedServerConnection;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use super::{ServerTlsStream, TlsStream};
use crate::common::coop;
use crate::split::ReadHalf;

impl<IO> TlsStream<IO, UnbufferedServerConnection> {
    /// A reader for the client's 0-RTT ("early") data, or `None` when this
    /// connection accepted none.
    ///
    /// On a stream returned before its handshake completed (see
    /// [`TlsAcceptor::early_data`](super::TlsAcceptor::early_data)) the
    /// reader waits for early data that is still to arrive, driving the
    /// handshake meanwhile, and reaches end of file when the handshake is
    /// complete. Otherwise all of it is already here. What it reads is
    /// taken out of [`Self::early_data`]; what it does not read stays
    /// there. Ordinary reads never return early data.
    ///
    /// A client sends the end of its early data only after the server's
    /// flight reached it: read a request by its own framing rather than to
    /// the end to answer without that round trip. The reader borrows the
    /// whole stream; on a stream split with
    /// [`into_split`](TlsStream::into_split), the read half has its own
    /// ([`ReadHalf::early_data_reader`]).
    ///
    /// Early data is **replayable**; see
    /// [`TlsAcceptor::early_data`](super::TlsAcceptor::early_data).
    pub fn early_data_reader(&mut self) -> Option<EarlyDataReader<'_, IO>> {
        if !self.conn.is_early_data_accepted() {
            return None;
        }
        Some(EarlyDataReader { stream: self })
    }
}

/// Reads the 0-RTT ("early") data a client sent with its ClientHello; see
/// [`TlsStream::early_data_reader`].
///
/// A read returns early data as it arrives, driving the handshake while it
/// waits. End of file comes once the handshake is complete and all early
/// data was read, so reading to the end also waits for the handshake. A
/// handshake that fails ends the reads with its error, after the early data
/// received before it. [`AsyncBufRead`] lends the early data without a copy.
///
/// Everything read here is **replayable** until the handshake completes;
/// see [`TlsAcceptor::early_data`](super::TlsAcceptor::early_data).
#[must_use = "readers do nothing unless read"]
pub struct EarlyDataReader<'a, IO> {
    stream: &'a mut ServerTlsStream<IO>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for EarlyDataReader<'_, IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.get_mut()
            .stream
            .budgeted(cx, |stream, cx| read_early(stream, cx, buf))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncBufRead for EarlyDataReader<'_, IO> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let stream = &mut *self.get_mut().stream;
        stream.begin_poll();
        ready!(coop::poll_budget(cx));
        let poll = stream.poll_fill_early(cx);
        ready!(coop::spend_if_ready(cx, poll))?;
        Poll::Ready(Ok(stream.early_data.unread()))
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        self.get_mut().stream.early_data.consume(amt);
    }
}

impl<IO> fmt::Debug for EarlyDataReader<'_, IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EarlyDataReader").finish_non_exhaustive()
    }
}

impl<IO> ReadHalf<ServerTlsStream<IO>> {
    /// A reader for the client's 0-RTT ("early") data on the shared
    /// stream, or `None` when the connection accepted none; see
    /// [`TlsStream::early_data_reader`].
    ///
    /// Finding out whether the connection accepted early data takes a turn
    /// of this half: this waits while a poll of the write half has the
    /// stream, and fails, as every operation of a half does, after a panic
    /// in a poll of either half.
    ///
    /// The reader reads in turns of this half, like the half's ordinary
    /// reads. Meanwhile the write half may answer the early data as 0.5-RTT
    /// data (with `ServerConfig::send_half_rtt_data`); its flush completes
    /// the handshake, after which the reader returns the early data left
    /// and then end of file. The early data the reader does not read stays
    /// in [`TlsStream::early_data`], within reach of
    /// [`with_stream`](ReadHalf::with_stream).
    ///
    /// Early data is **replayable**; see
    /// [`TlsAcceptor::early_data`](super::TlsAcceptor::early_data).
    pub async fn early_data_reader(&mut self) -> io::Result<Option<SplitEarlyDataReader<'_, IO>>> {
        let accepted = self
            .with_stream(|stream| stream.conn.is_early_data_accepted())
            .await?;
        Ok(accepted.then_some(SplitEarlyDataReader { half: self }))
    }
}

/// Reads the client's 0-RTT ("early") data through the read half of a
/// split server stream; see [`ReadHalf::early_data_reader`].
///
/// It reads as [`EarlyDataReader`] does, in turns of the read half: a read
/// returns `Pending` while a poll of the write half has the stream, and is
/// woken when that poll ends. Like the read half, it is not an
/// [`AsyncBufRead`]: the stream's buffer cannot be lent out while the other
/// half uses the stream.
///
/// Everything read here is **replayable** until the handshake completes;
/// see [`TlsAcceptor::early_data`](super::TlsAcceptor::early_data).
#[must_use = "readers do nothing unless read"]
pub struct SplitEarlyDataReader<'a, IO> {
    half: &'a mut ReadHalf<ServerTlsStream<IO>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for SplitEarlyDataReader<'_, IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.get_mut().half.poll_turn(cx, |stream, cx| {
            stream.budgeted(cx, |stream, cx| read_early(stream, cx, buf))
        })
    }
}

/// Copies early data into `buf` once some arrived, or the handshake
/// completed; nothing at the end of it.
fn read_early<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut ServerTlsStream<IO>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    ready!(stream.poll_fill_early(cx))?;
    let unread = stream.early_data.unread();
    let len = unread.len().min(buf.remaining());
    buf.put_slice(&unread[..len]);
    stream.early_data.consume(len);
    Poll::Ready(Ok(()))
}

impl<IO> fmt::Debug for SplitEarlyDataReader<'_, IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplitEarlyDataReader")
            .finish_non_exhaustive()
    }
}
