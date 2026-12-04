//! Connection IDs (RFC 9147 §9) and the datagram size on the client: the
//! connection's methods, with the handshake completed and what they queue
//! sent before they return.

use std::io;

use browntls_core::Error;
use browntls_core::dtls::ConnectionIdUsage;

use super::super::io_error;
use super::UdpClient;
use crate::dtls::client::Wait;

impl UdpClient {
    /// Issues up to `count` fresh receiving CIDs to the server in a
    /// NewConnectionId message (RFC 9147 §9), completing the handshake
    /// first, and sends it; see the connection's `issue_connection_ids`.
    /// Returns how many it issued. Operations retransmit the message until
    /// the server acknowledges it.
    ///
    /// A refusal of the connection (DTLS 1.2, no receiving CID negotiated,
    /// an update still unacknowledged, an immediate update without a fresh
    /// ID) is an `InvalidData` error and changes nothing; an exhausted
    /// retained-output budget fails the client, as for
    /// [`Self::refresh_traffic_keys`].
    pub async fn issue_connection_ids(
        &mut self,
        count: u8,
        usage: ConnectionIdUsage,
    ) -> io::Result<usize> {
        let mut wait = self.ready().await?;
        let issued = self
            .queued(&mut wait, |conn| conn.issue_connection_ids(count, usage))
            .await?;
        Ok(issued)
    }

    /// Asks the server for `count` spare CIDs in a RequestConnectionId
    /// message (RFC 9147 §9), completing the handshake first, and sends it;
    /// see the connection's `request_connection_ids`. The answer arrives
    /// while receiving: [`Self::connection`]'s
    /// `spare_outbound_connection_ids` counts the spares. Fails as
    /// [`Self::issue_connection_ids`] does.
    pub async fn request_connection_ids(&mut self, count: u8) -> io::Result<()> {
        let mut wait = self.ready().await?;
        self.queued(&mut wait, |conn| conn.request_connection_ids(count))
            .await
    }

    /// Sends with the server's next spare CID from now on, retiring the
    /// current one (RFC 9147 §9); returns `false` without a spare. See the
    /// connection's `rotate_outbound_connection_id`; a refusal is an
    /// `InvalidData` error. [`Self::replace_socket`] does this by itself.
    pub fn rotate_outbound_connection_id(&mut self) -> io::Result<bool> {
        self.conn.rotate_outbound_connection_id().map_err(io_error)
    }

    /// Sets the largest datagram the client sends (see the connection's
    /// `set_mtu`: 256 to 65,507 bytes). A refused size is an `InvalidInput`
    /// error and changes nothing.
    pub fn set_mtu(&mut self, mtu: usize) -> io::Result<()> {
        self.conn
            .set_mtu(mtu)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
    }

    /// Rotates to a spare CID for a new local socket, when there is one;
    /// returns whether it did.
    pub(super) fn rotate_for_new_path(&mut self) -> bool {
        // A spare that does not fit the MTU leaves the current CID.
        self.conn.spare_outbound_connection_ids() > 0
            && self.conn.rotate_outbound_connection_id().unwrap_or(false)
    }

    /// Completes the handshake and refuses calls after `close`.
    async fn ready(&mut self) -> io::Result<Wait> {
        if self.closing {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await?;
        wait.check(self.now())?;
        Ok(wait)
    }

    /// Runs `call` on the connection and sends what it queued.
    async fn queued<T>(
        &mut self,
        wait: &mut Wait,
        call: impl FnOnce(&mut browntls_core::dtls::ClientConnection) -> Result<T, Error>,
    ) -> io::Result<T> {
        match call(&mut self.conn) {
            Ok(value) => {
                self.flush_until(wait).await?;
                Ok(value)
            }
            Err(error) => {
                if error == Error::DtlsHandshakeOutputLimitExceeded {
                    // The connection failed and queued its fatal alert.
                    self.failure = Some(error.clone());
                    let _ = self.flush_until(wait).await;
                }
                Err(io_error(error))
            }
        }
    }
}
