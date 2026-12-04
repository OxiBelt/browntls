//! Heartbeat requests (RFC 6520) the application sends from a
//! [`UdpClient`]; see [`crate::heartbeat`].

use std::io;

use super::{UdpClient, io_error};

impl UdpClient {
    /// Sends a HeartbeatRequest (RFC 6520 §3), completing the handshake
    /// first: `payload` followed by `padding` random bytes (at least 16),
    /// in a datagram of its own. [`Self::recv`] retransmits it until the
    /// response arrives, whose payload
    /// [`CommonState::take_heartbeat_response`](crate::CommonState::take_heartbeat_response)
    /// on [`Self::connection_mut`] then returns, and fails once the server
    /// answered none of ten transmissions. See
    /// [`ConnectionCommon::send_heartbeat_request`](crate::dtls::ConnectionCommon::send_heartbeat_request)
    /// for path MTU probes.
    ///
    /// Fails with [`io::ErrorKind::BrokenPipe`] after [`Self::close`] and
    /// with [`io::ErrorKind::InvalidData`] when the connection refuses
    /// the request (see [`crate::heartbeat::HeartbeatError`]); nothing is
    /// sent then.
    pub fn send_heartbeat_request(&mut self, payload: &[u8], padding: usize) -> io::Result<()> {
        if self.conn.local_close_notify_queued() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        self.complete_handshake()?;
        self.conn
            .send_heartbeat_request(payload, padding)
            .map_err(io_error)?;
        self.flush()
    }
}
