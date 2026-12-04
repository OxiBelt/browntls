//! Records written straight into the caller's output buffer: application
//! and 0-RTT data, with any KeyUpdate due before or after them, the
//! `close_notify` alert, and queued handshake records.

use super::{EncryptError, InsufficientSizeError};
use crate::common_state::MAX_KEY_UPDATES;
use crate::conn::{ConnectionCore, SideData};
use crate::enums::{ContentType, ProtocolVersion};
use crate::msgs::message::HEADER_SIZE;
use crate::record_layer::PreEncryptAction;

/// The plaintext length of a KeyUpdate message (RFC 9846 §4.7.3): the
/// handshake header and the one-byte request.
const KEY_UPDATE_LEN: usize = 4 + 1;

/// The plaintext length of an alert (RFC 9846 §6): level and description.
const ALERT_LEN: usize = 2;

impl<Data: SideData> ConnectionCore<Data> {
    /// Encrypts `payload` as application data (or 0-RTT data when `early`)
    /// straight into `outgoing`; returns the bytes written.
    ///
    /// Everything is decided and the size checked before anything changes:
    /// on error nothing of `payload` was taken, and no state was touched
    /// unless the error is `Failed`, which finishes the connection. A
    /// KeyUpdate that is due (an answer to the peer, or a refresh for the
    /// confidentiality limit, RFC 9846 §5.5) goes out first, in the same
    /// buffer; one that this write makes due follows it.
    pub(super) fn encrypt_into(
        &mut self,
        payload: &[u8],
        outgoing: &mut [u8],
        early: bool,
    ) -> Result<usize, EncryptError> {
        let common = &self.common_state;
        if common.encrypt_failed {
            return Err(EncryptError::Failed);
        }
        if self.state.is_err() || common.has_sent_close_notify() || common.sent_fatal_alert {
            return Err(EncryptError::AlreadyClosed);
        }
        if payload.is_empty() {
            return Ok(0);
        }

        let record_layer = &common.record_layer;
        let max_frag = common.max_fragment_len();
        let full = payload.len() / max_frag;
        let rest = payload.len() % max_frag;
        let records = (full + usize::from(rest > 0)) as u64;
        let data_len = full
            .saturating_mul(HEADER_SIZE + record_layer.encrypted_payload_len(max_frag))
            .saturating_add(match rest {
                0 => 0,
                n => HEADER_SIZE + record_layer.encrypted_payload_len(n),
            });

        // How many KeyUpdates this write may send. 0-RTT data cannot be
        // rekeyed and TLS 1.2 has no KeyUpdate; a TLS 1.3 sender stops at
        // the epoch limit (RFC 9846 §4.7.3). A server's half-RTT data
        // cannot be rekeyed *yet*: KeyUpdate needs the client's Finished.
        let rekeyable = !early && common.is_tls13();
        let blocked_by_handshake = rekeyable && common.is_handshaking();
        let updates_left = if rekeyable {
            MAX_KEY_UPDATES.saturating_sub(common.sent_key_updates)
        } else {
            0
        };
        let can_rekey = !blocked_by_handshake && updates_left > 0;
        let due = rekeyable && (common.key_update_owed || common.refresh_traffic_keys_pending);

        let action_now = record_layer.pre_encrypt_action(records);
        let rekey_before = can_rekey && (due || action_now == PreEncryptAction::Refuse);
        let action = if rekey_before {
            record_layer.pre_encrypt_action_after_key_update(records)
        } else {
            action_now
        };
        // What this write makes due once its records are out.
        let (rekey_after, refresh_later) = match action {
            PreEncryptAction::Nothing => (false, false),
            PreEncryptAction::RefreshOrClose if can_rekey => {
                (updates_left > u64::from(rekey_before), false)
            }
            // The write may still go out under the current key; the
            // refresh follows once the handshake is complete.
            PreEncryptAction::RefreshOrClose if blocked_by_handshake => (false, true),
            PreEncryptAction::Refuse if blocked_by_handshake => {
                return Err(EncryptError::KeyUpdateAwaitsHandshake);
            }
            _ => return Err(EncryptError::EncryptExhausted),
        };

        let key_update_len = HEADER_SIZE + record_layer.encrypted_payload_len(KEY_UPDATE_LEN);
        let required = common
            .sendable_tls
            .len()
            .saturating_add(data_len)
            .saturating_add(key_update_len * usize::from(rekey_before))
            .saturating_add(key_update_len * usize::from(rekey_after));
        if outgoing.len() < required {
            return Err(EncryptError::InsufficientSize(InsufficientSizeError {
                required_size: required,
            }));
        }

        if due && !can_rekey && !blocked_by_handshake {
            // At the epoch limit: nothing more is sent, the flags just clear.
            self.maybe_send_key_update()
                .map_err(|_| EncryptError::Failed)?;
        }
        if rekey_before {
            self.common_state.refresh_traffic_keys_pending = true;
            self.maybe_send_key_update()
                .map_err(|_| EncryptError::Failed)?;
        }
        if self.common_state.encrypt_failed {
            // The KeyUpdate was not encrypted, but the key is the next one
            // already: data under it would follow no KeyUpdate.
            return Err(EncryptError::Failed);
        }
        // Anything queued (the KeyUpdate just made) precedes the data. If it
        // does not fit after all (a provider understating its record
        // length), it stays queued and no data is taken.
        let mut written = self.drain_queued_into(outgoing)?;

        let fragments = self.common_state.max_fragment_len();
        for chunk in payload.chunks(fragments) {
            let plain = crate::msgs::message::OutboundPlainMessage {
                typ: ContentType::ApplicationData,
                version: ProtocolVersion::TLSv1_2,
                payload: chunk.into(),
            };
            // The record is built in place in `outgoing`. Any failure has
            // used the record's sequence number (an `outgoing` too short
            // means the provider's `encrypted_payload_len` was wrong), so
            // the stream cannot continue consistently. What the provider
            // reports must be one record within `out`, or it is a failure
            // too; and whatever a failing provider left in `out` (the
            // plaintext, for one that copies it there first) is wiped.
            let out = outgoing.get_mut(written..).unwrap_or_default();
            match self
                .common_state
                .record_layer
                .encrypt_outgoing_into(plain, out)
            {
                Ok(len) if is_one_record(out, len) => written += len,
                _ => {
                    crate::crypto::zeroize_slice(out);
                    self.common_state.encrypt_failed = true;
                    return Err(EncryptError::Failed);
                }
            }
        }

        if rekey_after || refresh_later {
            // RFC 9846 §5.5: refresh before the next write passes the limit.
            self.common_state.refresh_traffic_keys_pending = true;
        }
        if rekey_after {
            self.maybe_send_key_update()
                .map_err(|_| EncryptError::Failed)?;
            // The data records are already sequenced and in `outgoing`: a
            // KeyUpdate that does not fit after all stays queued for
            // `EncodeTlsData` (and goes before any later write) rather than
            // failing the call. Nor does one that failed to encrypt: the
            // data before it is good and reported, and the connection is
            // finished for everything after it (`encrypt_failed`).
            written += self
                .drain_queued_into(&mut outgoing[written..])
                .unwrap_or(0);
        }
        Ok(written)
    }

    /// Queues a `close_notify` and copies it, after anything queued before
    /// it, into `outgoing`.
    pub(super) fn close_notify_into(&mut self, outgoing: &mut [u8]) -> Result<usize, EncryptError> {
        let common = &self.common_state;
        if common.has_sent_close_notify() || common.sent_fatal_alert {
            return Ok(0);
        }
        if common.encrypt_failed {
            // A record is missing from the stream, and after a KeyUpdate
            // that was lost the key has moved on without the peer, who
            // could not read the alert. It is not made, nor marked as sent.
            return Err(EncryptError::Failed);
        }
        let required = common.sendable_tls.len()
            + HEADER_SIZE
            + common.record_layer.encrypted_payload_len(ALERT_LEN);
        if outgoing.len() < required {
            return Err(EncryptError::InsufficientSize(InsufficientSizeError {
                required_size: required,
            }));
        }
        self.common_state.send_close_notify();
        if self.common_state.encrypt_failed {
            return Err(EncryptError::Failed);
        }
        self.drain_queued_into(outgoing)
    }

    /// Moves every queued record into `outgoing`, whose size the caller has
    /// checked against the expected record lengths.
    pub(super) fn drain_queued_into(&mut self, outgoing: &mut [u8]) -> Result<usize, EncryptError> {
        let queued = self.common_state.sendable_tls.len();
        if queued > outgoing.len() {
            // A record came out longer than the provider's
            // `encrypted_payload_len` promised. It stays queued (and is
            // offered by `EncodeTlsData`), so nothing goes out of order.
            return Err(EncryptError::InsufficientSize(InsufficientSizeError {
                required_size: queued,
            }));
        }
        Ok(self.common_state.sendable_tls.read(outgoing))
    }
}

/// Whether the first `len` bytes of `out` are framed as one application
/// data record: its header, and a body of the length the header states.
fn is_one_record(out: &[u8], len: usize) -> bool {
    out.get(..len).is_some_and(|record| {
        record.len() >= HEADER_SIZE
            && record[0] == u8::from(ContentType::ApplicationData)
            && usize::from(u16::from_be_bytes([record[3], record[4]])) + HEADER_SIZE == record.len()
    })
}
