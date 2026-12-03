//! KeyUpdates the application asks for on a [`UdpServer`] association.

use std::io;
use std::net::SocketAddr;

use super::super::check_key_update;
use super::{UdpServer, not_connected};
use crate::error::Error;

impl UdpServer {
    /// Sends a DTLS 1.3 KeyUpdate (RFC 9147 §8) to the connected client
    /// `peer` at once: rotates the key the server sends with and asks the
    /// client to rotate its own. [`Self::next_event`] retransmits it until
    /// the client acknowledges it; a request made before then is sent after
    /// the acknowledgement.
    ///
    /// Fails with [`io::ErrorKind::NotConnected`] when `peer` is not a
    /// connected client, with [`io::ErrorKind::Unsupported`] on DTLS 1.2,
    /// which has no KeyUpdate, and with [`io::ErrorKind::InvalidData`] when
    /// the connection refuses (it sent as many KeyUpdates as it allows, or
    /// failed), which leaves the connection as it was. An exhausted
    /// retained-output budget instead fails the association and sends its
    /// fatal alert.
    pub fn refresh_traffic_keys(&mut self, peer: SocketAddr) -> io::Result<()> {
        let entry = match self.peers.get_mut(&peer) {
            Some(entry) if entry.connected => entry,
            _ => return Err(not_connected()),
        };
        check_key_update(&entry.conn)?;
        if let Err(err) = entry.conn.refresh_traffic_keys() {
            if err == Error::DtlsHandshakeOutputLimitExceeded {
                self.fail(peer, err.clone());
            }
            return Err(io::Error::new(io::ErrorKind::InvalidData, err));
        }
        self.flush_peer(peer);
        Ok(())
    }
}
