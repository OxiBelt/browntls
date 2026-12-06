//! A HeartbeatRequest the application sends (RFC 6520 §3): queued on the
//! connection like a write, encoded at once, and sent by a flush.

use std::io;
use std::ops::DerefMut;
use std::task::{Context, Poll};

use browntls_core::SideData;
use browntls_core::unbuffered::UnbufferedConnectionCommon;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Queued, TlsStream};
use crate::common::write_after_shutdown;
use crate::heartbeat::heartbeat_error;
use crate::split::WriteHalf;

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// Queues a HeartbeatRequest and encodes it behind everything encoded
    /// so far. `Ready(Ok(()))` only once it is queued, so a poll that
    /// returns `Pending` queued nothing.
    ///
    /// An early phase ends first (a request needs the handshake complete),
    /// and a certificate status query the connection waits on is answered
    /// first, as for a write.
    pub(in crate::unbuffered) fn poll_queue_heartbeat(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
        padding: usize,
    ) -> Poll<io::Result<()>> {
        self.budgeted(cx, |this, cx| {
            this.write_side(cx, |this, cx| {
                ready!(this.poll_finish_server_early(cx))?;
                ready!(this.poll_finish_client_early(cx))?;
                this.client_early_result.check_write()?;
                if !this.state.writeable() {
                    return Poll::Ready(Err(write_after_shutdown()));
                }
                loop {
                    let queued = this.write_step(|mut writer, _| {
                        writer
                            .send_heartbeat_request(payload, padding)
                            .map_err(heartbeat_error)
                    })?;
                    match queued {
                        Queued::Written => break,
                        Queued::Closed => return Poll::Ready(Err(write_after_shutdown())),
                        Queued::Revocation => ready!(this.poll_revocation_for_write(cx))?,
                    }
                }
                Poll::Ready(this.encode_queued())
            })
        })
    }
}

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// Sends a HeartbeatRequest (RFC 6520 §3) of `payload` and `padding`
    /// random bytes (at least 16), then flushes the stream. The response
    /// arrives through reads; the connection's `take_heartbeat_response`
    /// (through [`Self::get_mut`]) then returns its payload.
    ///
    /// The operation completes a handshake still in progress first, as a
    /// flush does, and answers a certificate status query the connection
    /// waits on first.
    ///
    /// Fails as a flush would, with the error of a write after
    /// [shutdown], with [`io::ErrorKind::InvalidInput`] when the
    /// connection refuses the request (`Error::Heartbeat`: not negotiated,
    /// not allowed by the peer, one in flight, padding too short, too
    /// large, closing), and with [`io::ErrorKind::InvalidData`] when it
    /// failed. Nothing is queued in those cases.
    ///
    /// [shutdown]: https://docs.rs/tokio/1/tokio/io/trait.AsyncWriteExt.html#method.shutdown
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_queue_heartbeat(cx, payload, padding)).await?;
        std::future::poll_fn(|cx| self.poll_flush_op(cx)).await
    }
}

impl<IO, C, D> WriteHalf<TlsStream<IO, C>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// Sends a HeartbeatRequest on the shared stream and flushes it; see
    /// [`TlsStream::send_heartbeat_request`]. Take the response with
    /// [`Self::with_stream`].
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        self.drive(|stream, cx| stream.poll_queue_heartbeat(cx, payload, padding))
            .await?;
        self.drive(TlsStream::poll_flush_op).await
    }
}
