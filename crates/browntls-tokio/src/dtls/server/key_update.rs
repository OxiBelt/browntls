//! KeyUpdates the application asks for on a [`UdpServer`] association.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;

use browntls_core::Error;

use super::super::{check_key_update, io_error};
use super::{UdpServer, not_connected};

impl UdpServer {
    /// Sends a DTLS 1.3 KeyUpdate (RFC 9147 §8) to an established peer:
    /// rotates the key the server sends with and asks the peer to rotate
    /// its own. [`Self::next_event`] retransmits it until the peer
    /// acknowledges it; a request made before then is sent after the
    /// acknowledgement.
    ///
    /// An unknown or not yet established peer returns `NotConnected`, a
    /// DTLS 1.2 association `Unsupported` (it has no KeyUpdate), and a
    /// refusal of the connection (it sent as many KeyUpdates as it allows,
    /// or failed) `InvalidData`, leaving the association as it was. An
    /// exhausted retained-output budget fails the association. Once
    /// accepted, the KeyUpdate survives cancellation and is sent by the next
    /// operation.
    pub async fn refresh_traffic_keys(&mut self, peer: SocketAddr) -> io::Result<()> {
        let entry = self
            .peers
            .get_mut(&peer)
            .filter(|entry| entry.connected && !entry.retiring)
            .ok_or_else(not_connected)?;
        check_key_update(&entry.conn)?;
        if let Err(err) = entry.conn.refresh_traffic_keys() {
            if err == Error::DtlsHandshakeOutputLimitExceeded {
                self.fail(peer, err.clone());
                let _ = poll_fn(|cx| self.poll_flushed(cx, peer, true)).await;
            }
            return Err(io_error(err));
        }
        poll_fn(|cx| self.poll_flushed(cx, peer, false)).await
    }
}
