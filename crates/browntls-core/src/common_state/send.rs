//! Outgoing records: handshake and alert messages, and application data,
//! fragmented and encrypted for the record layer, or routed to QUIC, DTLS
//! or kernel offload.

use super::{CommonState, Limit, MAX_KEY_UPDATES};
use crate::enums::{ContentType, ProtocolVersion};
use crate::log::debug;
use crate::msgs::enums::AlertLevel;
use crate::msgs::message::{
    Message, MessagePayload, OutboundChunks, OutboundPlainMessage, PlainMessage,
};
use crate::record_layer::PreEncryptAction;

impl CommonState {
    /// Queues `m` for sending, encrypting it when `must_encrypt`.
    ///
    /// On a QUIC connection nothing goes to the record layer: handshake
    /// messages are queued for CRYPTO frames at the current encryption level
    /// and a fatal alert is kept for the QUIC CONNECTION_CLOSE (RFC 9001
    /// §4.1.3, §4.8). Nothing else is ever sent over QUIC.
    /// On a DTLS connection see [`Self::send_to_dtls`].
    pub(crate) fn send_msg(&mut self, m: Message<'_>, must_encrypt: bool) {
        if self.send_to_dtls(&m.payload) {
            return;
        }
        if let Some(quic) = &mut self.quic {
            match m.payload {
                MessagePayload::Handshake { encoded, .. } => {
                    quic.queue_handshake(encoded.bytes().to_vec());
                }
                MessagePayload::Alert(alert) if alert.level == AlertLevel::Fatal => {
                    quic.record_alert(alert.description);
                }
                _ => {}
            }
            return;
        }
        if self.kernel.is_some() {
            self.send_to_kernel(&PlainMessage::from(m));
            return;
        }
        if !must_encrypt {
            let msg = PlainMessage::from(m);
            for fragment in self.message_fragmenter.fragment_message(&msg) {
                self.queue_tls_message(fragment.to_unencrypted_opaque());
            }
        } else {
            self.send_msg_encrypt(m.into());
        }
    }

    /// Fragments and encrypts `m`; handshake and alert records never count
    /// towards the confidentiality limit check (they are few).
    pub(crate) fn send_msg_encrypt(&mut self, m: PlainMessage) {
        if self.send_plain_to_dtls(&m) {
            return;
        }
        if self.send_to_kernel(&m) {
            return;
        }
        for fragment in self.message_fragmenter.fragment_message(&m) {
            self.send_single_fragment(fragment);
        }
    }

    /// Kernel offload: queues `m` as plaintext records for the kernel, one
    /// per fragment, each taking a sequence number of the current write
    /// key. Returns whether the connection is offloaded.
    pub(crate) fn send_to_kernel(&mut self, m: &PlainMessage) -> bool {
        let Some(queue) = self.kernel.as_mut() else {
            return false;
        };
        for fragment in self.message_fragmenter.fragment_message(m) {
            queue.push(crate::kernel::KernelOutput::Record {
                typ: fragment.typ,
                payload: fragment.payload.to_vec(),
            });
            self.record_layer.note_kernel_records(1);
        }
        true
    }

    /// Fragments and encrypts application data, honouring the confidentiality
    /// limit. Returns how much of `payload` was taken.
    pub(crate) fn send_appdata_encrypt(
        &mut self,
        payload: OutboundChunks<'_>,
        limit: Limit,
    ) -> usize {
        // The kernel sends the application data of an offloaded connection
        // (and the handover requires none to be queued).
        if self.kernel.is_some() {
            return 0;
        }
        let len = match limit {
            Limit::Yes => self.sendable_tls.apply_limit(payload.len()),
            Limit::No => payload.len(),
        };
        // Nothing to send (an empty write, or a full send buffer): the
        // fragmenter would still make one empty record of it, letting the
        // buffer grow past its limit with every retried write.
        if len == 0 {
            return 0;
        }
        let payload = payload.split_at(len).0;
        let fragments = len
            .div_ceil(self.message_fragmenter.max_fragment_len())
            .max(1);

        match self.record_layer.pre_encrypt_action(fragments as u64) {
            PreEncryptAction::Nothing => {}
            PreEncryptAction::RefreshOrClose => {
                if self.early_traffic {
                    // RFC 9846 §5.5: early data cannot be rekeyed, and MUST
                    // NOT exceed the limit; leave the rest for 1-RTT.
                    return 0;
                } else if self.is_tls13() {
                    // RFC 9846 §5.5: refresh keys before the limit is
                    // reached. The refresh happens as soon as this write
                    // returns; the configured limit sits well below the
                    // RFC's figure, leaving room for this write's records.
                    self.refresh_traffic_keys_pending = true;
                } else {
                    // TLS 1.2 has no key update; the connection must end.
                    self.send_close_notify();
                    return 0;
                }
            }
            PreEncryptAction::Refuse => {
                if self.early_traffic {
                    return 0;
                }
                // TLS 1.3 waits for the key refresh instead of closing,
                // unless no refresh is possible any more (RFC 9846 §4.7.3).
                if self.is_tls13() && self.sent_key_updates < MAX_KEY_UPDATES {
                    self.refresh_traffic_keys_pending = true;
                    return 0;
                }
                self.send_close_notify();
                return 0;
            }
        }

        for fragment in self.message_fragmenter.fragment_payload(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ) {
            self.send_single_fragment(fragment);
        }
        len
    }

    fn send_single_fragment(&mut self, m: OutboundPlainMessage<'_>) {
        let application_data = m.typ == ContentType::ApplicationData;
        match self.record_layer.encrypt_outgoing(m) {
            Ok(em) if application_data => {
                self.sendable_tls.append(em.encode());
            }
            Ok(em) => self.queue_tls_message(em),
            Err(err) => {
                debug!("record encryption failed: {:?}", err);
                self.encrypt_failed = true;
            }
        }
    }

    /// Queues a control record (anything but application data). It is
    /// queued whatever the send buffer limit, and counts towards
    /// [`Self::control_backlog_full`] until it is written.
    pub(crate) fn queue_tls_message(&mut self, m: crate::msgs::message::OutboundOpaqueMessage) {
        self.sendable_tls.append_control(m.encode());
    }
}
