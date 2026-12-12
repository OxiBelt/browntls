//! KeyUpdates the application asks for on the buffered streams (RFC 9846
//! §4.7.3): queued on the connection like a write, then sent by a flush.

use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};

use browntls_core::{ConnectionCommon, ProtocolVersion, SideData};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::common::{StreamState, coop, write_after_shutdown};
use crate::split::WriteHalf;
use crate::{TlsStream, client, server};

/// Queues a KeyUpdate that asks the peer to update its key too, once the
/// handshake is complete. Nothing is queued when this fails.
fn queue<C, SD>(session: &mut C, st: &StreamState) -> io::Result<()>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    if !st.state.writeable() {
        return Err(write_after_shutdown());
    }
    if session.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "KeyUpdate needs TLS 1.3",
        ));
    }
    session
        .refresh_traffic_keys()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

impl<IO: AsyncRead + AsyncWrite + Unpin> client::TlsStream<IO> {
    /// Sends a TLS 1.3 KeyUpdate (RFC 9846 §4.7.3): rotates the key this
    /// side sends with and asks the server to rotate its own, then flushes,
    /// so that the KeyUpdate has reached the transport when this returns.
    /// A request made while an earlier one is unanswered rotates only this
    /// side's key, as the RFC allows a single outstanding request.
    ///
    /// The 0-RTT phase of a stream that [`TlsConnector::early_data`]
    /// returned early ends first, as for a flush: a KeyUpdate needs the
    /// handshake complete.
    ///
    /// Fails as a flush would: with the failure that phase kept, with
    /// [`EarlyDataNotResent`](crate::EarlyDataNotResent) while rejected
    /// early data is not acknowledged, and with the transport's errors.
    /// Besides, it fails with `BrokenPipe` after [shutdown], with
    /// [`io::ErrorKind::Unsupported`] on a TLS 1.2 connection, which has no
    /// KeyUpdate, and with [`io::ErrorKind::InvalidData`] when the
    /// connection refuses (it sent as many KeyUpdates as it allows, or
    /// failed). Nothing is queued in those cases.
    ///
    /// Dropping the future once the KeyUpdate is queued leaves it to the
    /// next write or flush.
    ///
    /// [`TlsConnector::early_data`]: crate::TlsConnector::early_data
    /// [shutdown]: https://docs.rs/tokio/1/tokio/io/trait.AsyncWriteExt.html#method.shutdown
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_queue_key_update(cx)).await?;
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }

    /// `Ready(Ok(()))` once the KeyUpdate is queued; a poll that returns
    /// `Pending` queued nothing.
    fn poll_queue_key_update(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.st.begin_poll();
        coop::budgeted(cx, |cx| {
            ready!(self.poll_finish_early_for_write(cx))?;
            Poll::Ready(queue(&mut self.session, &self.st))
        })
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> server::TlsStream<IO> {
    /// Sends a TLS 1.3 KeyUpdate (RFC 9846 §4.7.3): rotates the key this
    /// side sends with and asks the client to rotate its own, then flushes,
    /// so that the KeyUpdate has reached the transport when this returns.
    /// A request made while an earlier one is unanswered rotates only this
    /// side's key, as the RFC allows a single outstanding request.
    ///
    /// A stream returned before its handshake completed (see
    /// [`TlsAcceptor::early_data`]) sends buffered 0.5-RTT data before it
    /// waits for the client's Finished, as a flush does. The KeyUpdate
    /// itself follows the completed handshake.
    ///
    /// Fails as a flush would: with the handshake's failure and with the
    /// transport's errors. Besides, it fails with `BrokenPipe` after
    /// [shutdown], with [`io::ErrorKind::Unsupported`] on a TLS 1.2
    /// connection, which has no KeyUpdate, and with
    /// [`io::ErrorKind::InvalidData`] when the connection refuses (it sent
    /// as many KeyUpdates as it allows, or failed). Nothing is queued in
    /// those cases.
    ///
    /// Dropping the future once the KeyUpdate is queued leaves it to the
    /// next write or flush.
    ///
    /// [`TlsAcceptor::early_data`]: crate::TlsAcceptor::early_data
    /// [shutdown]: https://docs.rs/tokio/1/tokio/io/trait.AsyncWriteExt.html#method.shutdown
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_queue_key_update(cx)).await?;
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_flush(cx)).await
    }

    /// `Ready(Ok(()))` once the KeyUpdate is queued; a poll that returns
    /// `Pending` queued nothing.
    fn poll_queue_key_update(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.st.begin_poll();
        coop::budgeted(cx, |cx| {
            ready!(self.poll_finish_early_for_write(cx))?;
            Poll::Ready(queue(&mut self.session, &self.st))
        })
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WriteHalf<client::TlsStream<IO>> {
    /// Sends a KeyUpdate on the shared stream and flushes it; see
    /// [`client::TlsStream::refresh_traffic_keys`].
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.drive(client::TlsStream::poll_queue_key_update).await?;
        self.drive(|stream, cx| Pin::new(stream).poll_flush(cx))
            .await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WriteHalf<server::TlsStream<IO>> {
    /// Sends a KeyUpdate on the shared stream and flushes it; see
    /// [`server::TlsStream::refresh_traffic_keys`].
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.drive(server::TlsStream::poll_queue_key_update).await?;
        self.drive(|stream, cx| Pin::new(stream).poll_flush(cx))
            .await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TlsStream<IO> {
    /// Sends a KeyUpdate and flushes it; see
    /// [`client::TlsStream::refresh_traffic_keys`] and
    /// [`server::TlsStream::refresh_traffic_keys`].
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.refresh_traffic_keys().await,
            Self::Server(stream) => stream.refresh_traffic_keys().await,
        }
    }

    fn poll_queue_key_update(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Client(stream) => stream.poll_queue_key_update(cx),
            Self::Server(stream) => stream.poll_queue_key_update(cx),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WriteHalf<TlsStream<IO>> {
    /// Sends a KeyUpdate on the shared stream and flushes it; see
    /// [`TlsStream::refresh_traffic_keys`].
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.drive(TlsStream::poll_queue_key_update).await?;
        self.drive(|stream, cx| Pin::new(stream).poll_flush(cx))
            .await
    }
}
