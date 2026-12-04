//! Heartbeats (RFC 6520) on the unbuffered API: requests are queued like
//! KeyUpdates and offered through [`super::EncodeTlsData`]; answers to the
//! peer's requests are queued the same way, one at a time, as the next
//! record is read only once the queue was handed to the caller.

use alloc::vec::Vec;

use super::{UnbufferedConnectionCommon, WriteTraffic};
use crate::conn::SideData;
use crate::error::Error;

impl<Data: SideData> UnbufferedConnectionCommon<Data> {
    /// The payload of the response to our last heartbeat request, once it
    /// arrived, taken; see
    /// [`CommonState::take_heartbeat_response`](crate::CommonState::take_heartbeat_response).
    pub fn take_heartbeat_response(&mut self) -> Option<Vec<u8>> {
        self.core.common_state.take_heartbeat_response()
    }
}

impl<Data: SideData> WriteTraffic<'_, Data> {
    /// Queues a HeartbeatRequest (RFC 6520 §3): `payload` followed by
    /// `padding` random bytes (at least 16). The next
    /// `process_tls_records` offers it through [`super::EncodeTlsData`];
    /// its response is then returned by
    /// [`UnbufferedConnectionCommon::take_heartbeat_response`].
    ///
    /// Fails, queueing nothing, for the reasons
    /// [`ConnectionCommon::send_heartbeat_request`](crate::ConnectionCommon::send_heartbeat_request)
    /// gives.
    pub fn send_heartbeat_request(&mut self, payload: &[u8], padding: usize) -> Result<(), Error> {
        self.conn.core.send_heartbeat_request(payload, padding)
    }
}
