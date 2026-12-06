//! A KeyUpdate the application asks for (RFC 9846 §4.7.3): queued on the
//! connection like a write, encoded at once, and sent by a flush.

use std::io;
use std::ops::DerefMut;
use std::task::{Context, Poll};

use browntls_core::unbuffered::UnbufferedConnectionCommon;
use browntls_core::{ProtocolVersion, SideData};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Queued, TlsStream, tls_error};
use crate::common::write_after_shutdown;

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// Queues a KeyUpdate that asks the peer to update its key too, and
    /// encodes it behind everything encoded so far. `Ready(Ok(()))` only
    /// once it is queued, so a poll that returns `Pending` queued nothing.
    ///
    /// An early phase ends first (a KeyUpdate needs the handshake
    /// complete), and a certificate status query the connection waits on
    /// is answered first, as for a write.
    pub(in crate::unbuffered) fn poll_queue_key_update(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.budgeted(cx, |this, cx| {
            this.write_side(cx, |this, cx| {
                ready!(this.poll_finish_server_early(cx))?;
                ready!(this.poll_finish_client_early(cx))?;
                this.client_early_result.check_write()?;
                if !this.state.writeable() {
                    return Poll::Ready(Err(write_after_shutdown()));
                }
                if this.conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "KeyUpdate needs TLS 1.3",
                    )));
                }
                loop {
                    let queued = this
                        .write_step(|writer, _| writer.refresh_traffic_keys().map_err(tls_error))?;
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
