//! Heartbeat requests (RFC 6520) through the driver.

use std::io;
use std::ops::DerefMut;

use browntls_core::SideData;
use browntls_core::dtls::ConnectionCommon;

use super::{DatagramTransport, DtlsDriver};
use crate::heartbeat::heartbeat_error;

impl<T, C, D> DtlsDriver<T, C>
where
    T: DatagramTransport,
    C: DerefMut<Target = ConnectionCommon<D>>,
    D: SideData,
{
    /// Sends a HeartbeatRequest (RFC 6520 §3) of `payload` and `padding`
    /// random bytes (at least 16), completing the handshake first. Returns
    /// once the request left through the transport; later operations
    /// retransmit it on the DTLS timer until its response arrives, so poll
    /// an operation, such as [`Self::recv`], until then. The connection's
    /// `take_heartbeat_response` (through [`Self::get_mut`]) then returns
    /// the payload. Ten transmissions without an answer fail the
    /// connection; a request larger than the path MTU is a probe,
    /// abandoned after three, which measures the path only when the
    /// transport sets Don't Fragment (see `browntls_core::heartbeat`).
    ///
    /// Fails with `BrokenPipe` after [`Self::close`], `InvalidInput` when
    /// the connection refuses the request (not negotiated, not allowed by
    /// the peer, one in flight, padding too short, too large), and
    /// `InvalidData` when it failed; nothing is queued then. Cancellation
    /// once the request is queued leaves it to the next operation.
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        self.check_open()?;
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await?;
        wait.check(self.now())?;
        self.conn
            .send_heartbeat_request(payload, padding)
            .map_err(heartbeat_error)?;
        self.flush_until(&mut wait).await
    }
}
