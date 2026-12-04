//! Heartbeat requests (RFC 6520) on the client: the connection's methods,
//! with the handshake completed first.

use std::io;

use super::UdpClient;
use crate::heartbeat::heartbeat_error;

impl UdpClient {
    /// Sends a HeartbeatRequest (RFC 6520 §3) of `payload` and `padding`
    /// random bytes (at least 16), completing the handshake first. It
    /// returns once the request left the socket; operations retransmit it
    /// on the DTLS timer until its response arrives, so keep a
    /// [`Self::recv`] running, and [`Self::take_heartbeat_response`] then
    /// returns the payload. Ten transmissions without an answer fail the
    /// client; a request larger than the path MTU is a probe, abandoned
    /// after three, which measures the path only when the socket handed
    /// over sets Don't Fragment (see `browntls_core::heartbeat`).
    ///
    /// Returns `BrokenPipe` after [`Self::close`], `InvalidInput` when the
    /// connection refuses the request (not negotiated, not allowed by the
    /// peer, one in flight, padding too short, too large), and
    /// `InvalidData` when it failed; nothing is queued then. Cancellation
    /// once the request is queued leaves it to the next operation.
    pub async fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        if self.closing {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await?;
        wait.check(self.now())?;
        self.conn
            .send_heartbeat_request(payload, padding)
            .map_err(heartbeat_error)?;
        self.flush_until(&mut wait).await
    }

    /// The payload of the response to the last heartbeat request, once a
    /// [`Self::recv`] took it in; see the connection's
    /// `take_heartbeat_response`.
    pub fn take_heartbeat_response(&mut self) -> Option<Vec<u8>> {
        self.conn.take_heartbeat_response()
    }
}
