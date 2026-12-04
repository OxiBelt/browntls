//! The heartbeat API of the TLS connections: the state every connection
//! shares, and requests on the buffered and unbuffered ones. DTLS
//! connections send theirs through `crate::dtls::heartbeat`.

use alloc::vec::Vec;

use super::HeartbeatMode;
use crate::common_state::CommonState;
use crate::conn::{ConnectionCommon, ConnectionCore, SideData};
use crate::error::Error;

impl CommonState {
    /// The mode the peer advertised in its heartbeat extension (RFC 6520
    /// §2), once the handshake negotiated it; `None` when the extension
    /// was not negotiated (see [`crate::heartbeat`]).
    pub fn peer_heartbeat_mode(&self) -> Option<HeartbeatMode> {
        self.heartbeat.as_ref().map(|heartbeat| heartbeat.peer)
    }

    /// Whether a heartbeat request of ours is in flight: sent, and neither
    /// answered nor, over DTLS, abandoned (RFC 6520 §3).
    pub fn heartbeat_request_in_flight(&self) -> bool {
        self.heartbeat
            .as_ref()
            .is_some_and(|heartbeat| heartbeat.in_flight.is_some())
    }

    /// The payload of the response to our last heartbeat request, once it
    /// arrived, taken; `None` before. A response that did not carry the
    /// payload of the request was discarded (RFC 6520 §4) and never shows
    /// here.
    pub fn take_heartbeat_response(&mut self) -> Option<Vec<u8>> {
        self.heartbeat.as_mut()?.response.take()
    }
}

impl<Data: SideData> ConnectionCore<Data> {
    /// TLS: encrypts a heartbeat request into the queue of records to send.
    pub(crate) fn send_heartbeat_request(
        &mut self,
        payload: &[u8],
        padding: usize,
    ) -> Result<(), Error> {
        if let Err(err) = &self.state {
            return Err(err.clone());
        }
        let common = &mut self.common_state;
        let max_len = common.heartbeat_max_len();
        let message = common
            .heartbeat_for_request()?
            .request(payload, padding, max_len)?
            .message
            .clone();
        if !common.send_heartbeat_record(message) {
            if let Some(heartbeat) = common.heartbeat.as_deref_mut() {
                heartbeat.in_flight = None;
            }
            return Err(Error::EncryptError);
        }
        self.maybe_send_key_update()
    }
}

impl<Data: SideData> ConnectionCommon<Data> {
    /// Queues a HeartbeatRequest (RFC 6520 §3) for `write_tls`: `payload`
    /// followed by `padding` random bytes (at least 16). Its response
    /// arrives through [`Self::process_new_packets`] and is then returned
    /// by [`CommonState::take_heartbeat_response`].
    ///
    /// Fails, queueing nothing, before the handshake completed
    /// ([`Error::HandshakeNotComplete`]), and with an [`Error::Heartbeat`]
    /// when the extension was not negotiated, the peer does not accept
    /// requests, a request is in flight, the padding is too short, the
    /// message does not fit one record, or the connection is closing. See
    /// [`crate::heartbeat`]. An error of the TLS 1.3 key refresh the
    /// request's record calls for (RFC 9846 §5.5) is returned after the
    /// request was queued: it then stays in flight.
    pub fn send_heartbeat_request(&mut self, payload: &[u8], padding: usize) -> Result<(), Error> {
        self.core.send_heartbeat_request(payload, padding)
    }
}

#[cfg(feature = "std")]
impl crate::conn::Connection {
    /// See [`ConnectionCommon::send_heartbeat_request`].
    pub fn send_heartbeat_request(&mut self, payload: &[u8], padding: usize) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.send_heartbeat_request(payload, padding),
            Self::Server(conn) => conn.send_heartbeat_request(payload, padding),
        }
    }
}
