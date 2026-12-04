//! Heartbeat requests (RFC 6520) the application sends to a
//! [`UdpServer`] association; see [`crate::heartbeat`].

use std::io;
use std::net::SocketAddr;

use super::super::heartbeat::heartbeat_error;
use super::{UdpServer, not_connected};

impl UdpServer {
    /// Sends a HeartbeatRequest (RFC 6520 §3) to the connected client
    /// `peer`: `payload` followed by `padding` random bytes (at least 16),
    /// in a datagram of its own. [`Self::next_event`] retransmits it until
    /// the response arrives, whose payload
    /// [`CommonState::take_heartbeat_response`](crate::CommonState::take_heartbeat_response)
    /// on [`Self::connection_mut`] then returns, and fails the association
    /// once the client answered none of ten transmissions. A request larger
    /// than the path MTU is a probe, which measures the path only when the
    /// socket handed over sets Don't Fragment (see [`crate::heartbeat`]).
    ///
    /// Fails with [`io::ErrorKind::NotConnected`] when `peer` is not a
    /// connected client, and with [`io::ErrorKind::InvalidInput`] when the
    /// connection refuses the request (see
    /// [`crate::heartbeat::HeartbeatError`]), which leaves it as it was.
    pub fn send_heartbeat_request(
        &mut self,
        peer: SocketAddr,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        let entry = match self.peers.get_mut(&peer) {
            Some(entry) if entry.connected => entry,
            _ => return Err(not_connected()),
        };
        entry
            .conn
            .send_heartbeat_request(payload, padding)
            .map_err(heartbeat_error)?;
        self.flush_peer(peer);
        Ok(())
    }
}
