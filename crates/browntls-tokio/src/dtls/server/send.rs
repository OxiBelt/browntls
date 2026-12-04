//! Application datagrams the application sends to a [`UdpServer`] peer.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;

use super::super::io_error;
use super::{UdpServer, not_connected};

impl UdpServer {
    /// Sends one whole application datagram to an established peer.
    /// Oversized plaintext returns `InvalidInput` without sealing it.
    ///
    /// Once sealed, ciphertext survives cancellation and is sent by the
    /// next operation. Calling `send_to` again submits a new datagram;
    /// cancellation cannot tell the caller whether the old one was sent.
    ///
    /// A datagram the socket refuses as too big (`EMSGSIZE`, a path
    /// smaller than `ServerConnection::max_application_data` assumed) is
    /// dropped and its error returned; the association stays. Sent later
    /// by another operation after this call was cancelled, it is dropped
    /// without an error or event.
    pub async fn send_to(&mut self, data: &[u8], peer: SocketAddr) -> io::Result<()> {
        poll_fn(|cx| self.poll_flushed(cx, peer, false)).await?;
        let entry = self.peers.get_mut(&peer).ok_or_else(not_connected)?;
        if entry
            .conn
            .max_application_data()
            .is_some_and(|max| data.len() > max)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "application data does not fit one DTLS datagram",
            ));
        }
        // A refusal left by a cancelled call is not this datagram's.
        entry.refused = None;
        entry.out_protocol = false;
        if let Err(err) = entry.conn.send(data, &mut entry.out) {
            // An error may have appended an incomplete record. Only a
            // successful sealing operation produces transport output.
            entry.out.clear();
            self.fail(peer, err.clone());
            return Err(io_error(err));
        }
        poll_fn(|cx| self.poll_flushed(cx, peer, false)).await?;
        match self.peers.get_mut(&peer).and_then(|e| e.refused.take()) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}
