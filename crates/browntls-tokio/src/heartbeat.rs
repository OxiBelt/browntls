//! Heartbeat requests (RFC 6520) the application sends on the buffered
//! streams: queued on the connection like a write, then sent by a flush.
//! The response arrives through the stream's reads, and
//! [`CommonState::take_heartbeat_response`] returns it, through
//! `connection_mut` or `get_mut`.
//!
//! [`CommonState::take_heartbeat_response`]: browntls_core::CommonState::take_heartbeat_response

use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};

use browntls_core::{ConnectionCommon, Error, SideData};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::common::{StreamState, coop, write_after_shutdown};
use crate::split::WriteHalf;
use crate::{TlsStream, client, server};

/// The error of a request the connection refused: one the caller can
/// correct ([`Error::Heartbeat`], [`Error::HandshakeNotComplete`]) is
/// `InvalidInput`, any other `InvalidData`.
pub(crate) fn heartbeat_error(err: Error) -> io::Error {
    let kind = match err {
        Error::Heartbeat(_) | Error::HandshakeNotComplete => io::ErrorKind::InvalidInput,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, err)
}

/// Queues a HeartbeatRequest. Nothing is queued when this fails.
fn queue<C, SD>(session: &mut C, st: &StreamState, payload: &[u8], padding: usize) -> io::Result<()>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    if !st.state.writeable() {
        return Err(write_after_shutdown());
    }
    session
        .send_heartbeat_request(payload, padding)
        .map_err(heartbeat_error)
}

impl<IO: AsyncRead + AsyncWrite + Unpin> client::TlsStream<IO> {
    /// Sends a HeartbeatRequest (RFC 6520 §3) of `payload` and `padding`
    /// random bytes (at least 16), then flushes, so that it has reached the
    /// transport when this returns. The response arrives through reads;
    /// [`CommonState::take_heartbeat_response`] then returns its payload.
    ///
    /// The 0-RTT phase of a stream that [`TlsConnector::early_data`]
    /// returned early ends first, as for a flush.
    ///
    /// Fails as a flush would, with `BrokenPipe` after [shutdown], with
    /// [`io::ErrorKind::InvalidInput`] when the connection refuses the
    /// request ([`Error::Heartbeat`]: not negotiated, not allowed by the
    /// peer, one in flight, padding too short, too large, closing), and
    /// with [`io::ErrorKind::InvalidData`] when it failed. Nothing is
    /// queued in those cases.
    ///
    /// [`CommonState::take_heartbeat_response`]: browntls_core::CommonState::take_heartbeat_response
    /// [`TlsConnector::early_data`]: crate::TlsConnector::early_data
    /// [shutdown]: https://docs.rs/tokio/1/tokio/io/trait.AsyncWriteExt.html#method.shutdown
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_queue_heartbeat(cx, payload, padding)).await?;
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }

    fn poll_queue_heartbeat(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
        padding: usize,
    ) -> Poll<io::Result<()>> {
        self.st.begin_poll();
        coop::budgeted(cx, |cx| {
            ready!(self.poll_finish_early_for_write(cx))?;
            Poll::Ready(queue(&mut self.session, &self.st, payload, padding))
        })
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> server::TlsStream<IO> {
    /// Sends a HeartbeatRequest and flushes it; see
    /// [`client::TlsStream::send_heartbeat_request`]. A stream returned
    /// before its handshake completed (see [`TlsAcceptor::early_data`])
    /// sends buffered 0.5-RTT data before waiting for Finished, as a flush
    /// does. The heartbeat request follows the completed handshake.
    ///
    /// [`TlsAcceptor::early_data`]: crate::TlsAcceptor::early_data
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_queue_heartbeat(cx, payload, padding)).await?;
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }

    fn poll_queue_heartbeat(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
        padding: usize,
    ) -> Poll<io::Result<()>> {
        self.st.begin_poll();
        coop::budgeted(cx, |cx| {
            ready!(self.poll_finish_early_for_write(cx))?;
            Poll::Ready(queue(&mut self.session, &self.st, payload, padding))
        })
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TlsStream<IO> {
    /// Sends a HeartbeatRequest and flushes it; see
    /// [`client::TlsStream::send_heartbeat_request`].
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.send_heartbeat_request(payload, padding).await,
            Self::Server(stream) => stream.send_heartbeat_request(payload, padding).await,
        }
    }

    fn poll_queue_heartbeat(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
        padding: usize,
    ) -> Poll<io::Result<()>> {
        match self {
            Self::Client(stream) => stream.poll_queue_heartbeat(cx, payload, padding),
            Self::Server(stream) => stream.poll_queue_heartbeat(cx, payload, padding),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WriteHalf<client::TlsStream<IO>> {
    /// Sends a HeartbeatRequest on the shared stream and flushes it; see
    /// [`client::TlsStream::send_heartbeat_request`]. Take the response
    /// with [`Self::with_stream`].
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        self.drive(|stream, cx| stream.poll_queue_heartbeat(cx, payload, padding))
            .await?;
        self.drive(|stream, cx| Pin::new(stream).poll_flush(cx))
            .await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WriteHalf<server::TlsStream<IO>> {
    /// Sends a HeartbeatRequest on the shared stream and flushes it; see
    /// [`client::TlsStream::send_heartbeat_request`].
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        self.drive(|stream, cx| stream.poll_queue_heartbeat(cx, payload, padding))
            .await?;
        self.drive(|stream, cx| Pin::new(stream).poll_flush(cx))
            .await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WriteHalf<TlsStream<IO>> {
    /// Sends a HeartbeatRequest on the shared stream and flushes it; see
    /// [`client::TlsStream::send_heartbeat_request`].
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        self.drive(|stream, cx| stream.poll_queue_heartbeat(cx, payload, padding))
            .await?;
        self.drive(|stream, cx| Pin::new(stream).poll_flush(cx))
            .await
    }
}
