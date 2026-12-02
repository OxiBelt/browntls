//! Reading the client's 0-RTT ("early") data on a server stream.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use browntls_core::server::UnbufferedServerConnection;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use super::{ServerTlsStream, TlsStream};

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
    /// whole stream, so read the early data before splitting the stream.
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
        let stream = &mut *self.get_mut().stream;
        ready!(stream.poll_fill_early(cx))?;
        let unread = stream.early_data.unread();
        let len = unread.len().min(buf.remaining());
        buf.put_slice(&unread[..len]);
        stream.early_data.consume(len);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncBufRead for EarlyDataReader<'_, IO> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let stream = &mut *self.get_mut().stream;
        ready!(stream.poll_fill_early(cx))?;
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
