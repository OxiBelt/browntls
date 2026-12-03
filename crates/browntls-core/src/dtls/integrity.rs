//! The integrity limit of DTLS 1.3 receiving keys (RFC 9147 §4.5.3): how
//! many records may fail to authenticate under one key before it must no
//! longer be used.
//!
//! Halfway to the limit of the current receiving keys we ask the peer to
//! update them, with a KeyUpdate of ours carrying `update_requested`, as
//! the RFC recommends ("SHOULD initiate a key update with update_requested
//! before reaching this limit"). Once the peer has moved on, which a record
//! authenticated under newer keys proves, its previous keys are only kept
//! for reordered records: reaching their limit retires them instead of
//! failing the connection ("Once a key update has been initiated, the
//! previous keys can be dropped when the limit is reached rather than
//! closing the connection"). Newer keys alone prove nothing: we install
//! them on the peer's KeyUpdate, and the peer keeps sending under the old
//! ones until our ACK of it arrives (§8), retransmitting the KeyUpdate
//! under them if that ACK is lost. Until then, and for the current keys,
//! reaching the limit still fails the connection.

use super::state::{APPLICATION_EPOCH, Dtls, Incoming};
use crate::error::Error;

#[cfg(test)]
mod tests;

impl Dtls {
    /// A record failed to authenticate under the receiving keys at `index`.
    pub(super) fn authentication_failed(&mut self, index: usize) -> Result<Incoming, Error> {
        let latest = index + 1 == self.read.len();
        // The peer sends under newer keys: it has our ACK of its KeyUpdate.
        let superseded = self
            .read
            .get(index + 1..)
            .is_some_and(|newer| newer.iter().any(|r| r.window.highest().is_some()));
        let Some(read) = self.read.get_mut(index) else {
            return Ok(Incoming::Handled);
        };
        read.failures = read.failures.saturating_add(1);
        let limit = read.keys.integrity_limit();
        let application = read.epoch >= APPLICATION_EPOCH;
        if read.failures > limit {
            if application && superseded {
                // Newer keys of the peer's authenticate its records now.
                self.read.remove(index);
                return Ok(Incoming::Handled);
            }
            return Err(Error::DecryptError);
        }
        // The counter only grows: this asks once per receiving epoch.
        if application && latest && read.failures == (limit / 2).max(1) {
            self.peer_key_update_wanted = true;
        }
        Ok(Incoming::Handled)
    }
}
