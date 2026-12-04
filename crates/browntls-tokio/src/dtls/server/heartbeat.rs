//! Heartbeat requests (RFC 6520) on a [`UdpServer`] association.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;

use super::{UdpServer, not_connected};
use crate::heartbeat::heartbeat_error;

impl UdpServer {
    /// Sends a HeartbeatRequest (RFC 6520 §3) of `payload` and `padding`
    /// random bytes (at least 16) to an established peer.
    /// [`Self::next_event`] retransmits it on the DTLS timer until its
    /// response arrives; the connection's `take_heartbeat_response`
    /// (through [`Self::connection_mut`]) then returns the payload. Ten
    /// transmissions without an answer fail the association; a request
    /// larger than the path MTU is a probe, abandoned after three, which
    /// measures the path only when the socket handed over sets Don't
    /// Fragment (see `browntls_core::heartbeat`).
    ///
    /// An unknown or not yet established peer returns `NotConnected`, and
    /// a request the connection refuses (not negotiated, not allowed by
    /// the peer, one in flight, padding too short, too large)
    /// `InvalidInput`, leaving the association as it was. Once accepted,
    /// the request survives cancellation and is sent by the next
    /// operation.
    pub async fn send_heartbeat_request(
        &mut self,
        peer: SocketAddr,
        payload: &[u8],
        padding: usize,
    ) -> io::Result<()> {
        let entry = self
            .peers
            .get_mut(&peer)
            .filter(|entry| entry.connected && !entry.retiring)
            .ok_or_else(not_connected)?;
        entry
            .conn
            .send_heartbeat_request(payload, padding)
            .map_err(heartbeat_error)?;
        poll_fn(|cx| self.poll_flushed(cx, peer, false)).await
    }
}
