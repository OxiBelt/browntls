//! Sending handshake messages reliably (RFC 9147 §5.8, §7): fragmenting
//! them into records that fit a datagram, tracking which records carried
//! which fragments, retransmitting what was not acknowledged, and the
//! timers that drive it.
//!
//! The messages of the main handshake form flights: everything we queue
//! between two messages of the peer. A flight stays until the peer's next
//! flight acknowledges it implicitly or an ACK covers all of it. The
//! client's final flight and every post-handshake message (epoch 3 and
//! later) need an ACK (RFC 9147 §7.1).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ops::Range;
use core::time::Duration;

use super::state::{APPLICATION_EPOCH, Dtls, MAX_ACKS};
use super::wire::{self, HandshakeHeader, RecordNumber};
use crate::common_state::Side;
use crate::enums::{AlertDescription, ContentType, HandshakeType};
use crate::error::Error;
use crate::log::trace;
use crate::msgs::enums::AlertLevel;

#[cfg(test)]
mod output_limit_tests;
mod timer;
#[cfg(test)]
mod transmission_tests;

pub(super) use timer::INITIAL_TIMEOUT;
use timer::MAX_TIMEOUT;

/// RFC 9147 §5.8.3: at most this many records of handshake fragments go
/// out in one transmission (a new flight, a timer expiry, an ACK that
/// acknowledged something); the rest waits for the next.
pub(super) const MAX_BURST: usize = 10;

/// How many consecutive timeouts without any acknowledgement end the
/// connection: about five minutes with the default timers.
pub(super) const MAX_RETRANSMISSIONS: u32 = 9;

/// How many sent records are remembered for matching acknowledgements.
const MAX_SENT_RECORDS: usize = 256;

/// Bound message metadata even when handshake bodies are empty or tiny.
const MAX_RETAINED_HANDSHAKE_MESSAGES: usize = 64;

/// Retained messages and body bytes that the session tickets of a
/// handshake leave free for the messages the peer can make us send before
/// it acknowledges them: a KeyUpdate, a NewConnectionId. A server that may
/// still request post-handshake client authentication also leaves room
/// for its CertificateRequest ([`Dtls::has_room_for_ticket`]).
const TICKET_RESERVE_MESSAGES: usize = 8;
const TICKET_RESERVE_BYTES: usize = 8 * 1024;

/// The most DTLS 1.3 session tickets a server sends after a handshake:
/// each stays retained until acknowledged (RFC 9147 §7.1).
pub(crate) const MAX_TICKETS: usize = MAX_RETAINED_HANDSHAKE_MESSAGES - TICKET_RESERVE_MESSAGES;

/// A handshake message of ours awaiting acknowledgement.
struct OutMessage {
    message_seq: u16,
    /// The sending epoch it was queued under, and is (re)sent under.
    epoch: u64,
    typ: u8,
    body: Vec<u8>,
    /// Sent at epoch 3 or later: a post-handshake message, acknowledged
    /// only explicitly.
    post_handshake: bool,
    /// Parts not yet acknowledged, as ranges of `0..span`, where the span
    /// of an empty message is one, so that it is sent once.
    unacked: Vec<Range<u32>>,
    /// Parts to (re)transmit at the next opportunity.
    pending: Vec<Range<u32>>,
    /// Parts never sent yet: the first transmission is incomplete.
    unsent: Vec<Range<u32>>,
}

/// Which fragment a record we sent carried.
struct SentRecord {
    number: RecordNumber,
    message_seq: u16,
    range: Range<u32>,
    /// A later record was acknowledged and this copy was queued for retry.
    retry_scheduled: bool,
}

/// The outgoing half of the DTLS engine.
pub(super) struct Outgoing {
    next_send_seq: u16,
    messages: Vec<OutMessage>,
    retained_body_bytes: usize,
    sent: VecDeque<SentRecord>,
    initial_timeout: Duration,
    timeout: Duration,
    /// When the retransmission timer fires, if it runs.
    deadline: Option<Duration>,
    /// Timeouts since the last acknowledgement.
    retransmissions: u32,
    /// A repetition by the peer, which anyone can forge, sent the flight
    /// again since the last counted timeout: the next expiry counts even
    /// if it would only release records the burst limit held back.
    repeated: bool,
    /// The peer sent a message since our last flight: the next message of
    /// the main handshake we queue starts a new flight.
    flight_closed: bool,
    flight_started_this_input: bool,
    /// After a fatal alert, or once either side closed, no handshake
    /// message is sent again.
    pub(super) abandoned: bool,
    /// We closed with our last flight unacknowledged: that flight alone is
    /// still retransmitted, each time followed by close_notify again.
    pub(super) closing: bool,
    /// The peer closed before our last flight was completely sent: it is
    /// sent once, then abandoned.
    pub(super) sending_last: bool,
    /// Records of handshake fragments this transmission may still carry
    /// (RFC 9147 §5.8.3).
    burst: usize,
    /// The largest datagram after a back-off (`super::pmtu`), if smaller
    /// than the configured MTU.
    pub(super) backed_off_mtu: Option<usize>,
    /// The time of the input being processed.
    now: Duration,
    /// When fragments not sent before last went out, while nothing was
    /// retransmitted (Karn's rule: `timer`).
    sent_at: Option<Duration>,
    /// Nothing was retransmitted since everything was last acknowledged.
    clean: bool,
    /// The round-trip time of the last clean exchange.
    rtt: Option<Duration>,
}

impl Outgoing {
    pub(super) fn new(initial_timeout: Duration) -> Self {
        Self {
            next_send_seq: 0,
            messages: Vec::new(),
            retained_body_bytes: 0,
            sent: VecDeque::new(),
            initial_timeout,
            timeout: initial_timeout,
            deadline: None,
            retransmissions: 0,
            repeated: false,
            flight_closed: true,
            flight_started_this_input: false,
            abandoned: false,
            closing: false,
            sending_last: false,
            burst: MAX_BURST,
            backed_off_mtu: None,
            now: Duration::ZERO,
            sent_at: None,
            clean: true,
            rtt: None,
        }
    }

    #[cfg(feature = "tls12")]
    pub(super) fn next_send_seq(&self) -> u16 {
        self.next_send_seq
    }

    pub(super) fn set_next_send_seq(&mut self, seq: u16) {
        self.next_send_seq = seq;
    }

    /// The current retransmission timeout.
    pub(super) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(super) fn begin_input(&mut self, now: Duration) {
        self.flight_started_this_input = false;
        self.now = now;
    }

    /// Whether a flight of the main handshake awaits acknowledgement.
    pub(super) fn has_flight(&self) -> bool {
        self.messages.iter().any(|m| !m.post_handshake)
    }

    pub(super) fn flight_started_this_input(&self) -> bool {
        self.flight_started_this_input
    }

    /// Whether a message queued under `epoch` awaits acknowledgement.
    pub(super) fn has_unacknowledged(&self, epoch: u64) -> bool {
        self.messages.iter().any(|m| m.epoch == epoch)
    }

    /// Each CID message category has its own one-outstanding-message gate.
    pub(super) fn has_type(&self, typ: HandshakeType) -> bool {
        self.messages.iter().any(|m| m.typ == u8::from(typ))
    }

    pub(super) fn abandon(&mut self) {
        self.abandoned = true;
        self.messages.clear();
        self.retained_body_bytes = 0;
        self.sent.clear();
        self.deadline = None;
    }

    fn can_retain(&self, body_len: usize, max_bytes: usize) -> bool {
        self.messages.len() < MAX_RETAINED_HANDSHAKE_MESSAGES
            && self
                .retained_body_bytes
                .checked_add(body_len)
                .is_some_and(|total| total <= max_bytes)
    }

    fn retain_messages(&mut self, keep: impl FnMut(&OutMessage) -> bool) {
        self.messages.retain(keep);
        self.retained_body_bytes = self.messages.iter().map(|m| m.body.len()).sum();
    }

    /// The peer sent the next message of the main handshake, so it has
    /// our flight (RFC 9147 §7). Only a protected message (`authenticated`)
    /// gives a round-trip time sample.
    pub(super) fn flight_acknowledged_implicitly(&mut self, authenticated: bool) {
        self.flight_closed = true;
        let before = self.messages.len();
        self.retain_messages(|m| m.post_handshake);
        if self.messages.len() != before {
            self.progress(authenticated);
        }
    }

    /// Forgets the post-handshake messages of type `typ`, which the
    /// peer's answer acknowledged implicitly (RFC 9147 §7.1).
    /// The answer may wait for the application (a certificate to choose):
    /// it gives no round-trip time sample.
    pub(super) fn acknowledged_implicitly(&mut self, typ: HandshakeType) {
        let before = self.messages.len();
        self.retain_messages(|m| !(m.post_handshake && m.typ == u8::from(typ)));
        if self.messages.len() != before {
            self.progress(false);
        }
    }

    /// Schedules every unacknowledged part of the flight for sending.
    pub(super) fn retransmit_flight(&mut self) {
        for message in self.messages.iter_mut().filter(|m| !m.post_handshake) {
            message.pending = message.unacked.clone();
        }
        self.repeated = true;
        self.retransmitting();
    }

    /// Schedules every unacknowledged part of every message for sending
    /// again, as a new transmission.
    pub(super) fn retransmit_all(&mut self) {
        for message in &mut self.messages {
            message.pending = message.unacked.clone();
        }
        self.retransmitting();
    }

    /// Something is sent again: a new transmission, and no round-trip
    /// time sample until everything is acknowledged (Karn's rule).
    fn retransmitting(&mut self) {
        self.clean = false;
        self.burst = MAX_BURST;
    }

    /// Something was acknowledged: the timers start over (RFC 6298 §5.3),
    /// and more may be sent. Once everything is, the timeout becomes 1.5
    /// times the round-trip time (`timer`).
    fn progress(&mut self, sample: bool) {
        self.retransmissions = 0;
        self.repeated = false;
        self.burst = MAX_BURST;
        if self.messages.is_empty() {
            self.sent.clear();
            self.deadline = None;
            self.settle_timer(sample);
        } else if self.deadline.is_some() {
            self.deadline = Some(self.now.saturating_add(self.timeout));
        }
    }

    /// Whether a ClientHello awaits acknowledgement: it is not backed off
    /// to smaller datagrams on timeouts (`super::pmtu`).
    fn holds_client_hello(&self) -> bool {
        let hello = u8::from(HandshakeType::ClientHello);
        self.messages.iter().any(|m| m.typ == hello)
    }

    /// Whether no handshake message is queued any more: the connection
    /// failed or closed. A KeyUpdate would then never be sent, so its keys
    /// must not be used either.
    pub(super) fn stopped(&self) -> bool {
        self.abandoned || self.closing || self.sending_last
    }

    /// Whether handshake fragments wait to be written: a new flight or
    /// one due for retransmission.
    pub(super) fn has_pending(&self) -> bool {
        self.messages.iter().any(|m| !m.pending.is_empty())
    }

    /// Whether a part of a queued message was never sent: its first
    /// transmission is incomplete. Retransmissions do not count.
    fn has_unsent(&self) -> bool {
        self.messages.iter().any(|m| !m.unsent.is_empty())
    }
}

impl Dtls {
    #[cfg(feature = "tls12")]
    pub(crate) fn outgoing_hello_seq(&self) -> u16 {
        self.out.next_send_seq.saturating_sub(1)
    }

    /// Queues a handshake message (in its TLS encoding: type, 24-bit
    /// length, body) under the current sending epoch.
    pub(crate) fn queue_handshake(&mut self, encoded: &[u8]) {
        let out = &mut self.out;
        let Some((&typ, rest)) = encoded.split_first() else {
            return;
        };
        let Some(body) = rest.get(wire::TLS_HANDSHAKE_HEADER_LEN - 1..) else {
            return;
        };
        if out.stopped() {
            return;
        }
        let epoch = self.write.last().map_or(0, |w| w.epoch);
        let post_handshake = epoch >= APPLICATION_EPOCH;
        if !post_handshake && out.flight_closed {
            out.flight_closed = false;
            out.flight_started_this_input = true;
            out.retransmissions = 0;
            out.repeated = false;
            out.deadline = None;
        }
        // A new message is a new transmission (RFC 9147 §5.8.3).
        out.burst = MAX_BURST;
        let message_seq = out.next_send_seq;
        let Some(next) = message_seq.checked_add(1) else {
            // RFC 9147 §5.2: message_seq does not wrap.
            self.broken = true;
            return;
        };
        if !out.can_retain(body.len(), self.settings.max_retained_handshake_bytes) {
            self.output_limit_exceeded = true;
            out.abandon();
            return;
        }
        if typ == u8::from(HandshakeType::ClientHello) {
            self.client_hello = encoded.to_vec();
        }
        out.next_send_seq = next;
        out.retained_body_bytes += body.len();
        trace!(
            "DTLS queued message {} type {} at epoch {}",
            message_seq, typ, epoch
        );
        let span = (body.len() as u32).max(1);
        out.messages.push(OutMessage {
            message_seq,
            epoch,
            typ,
            body: body.to_vec(),
            post_handshake,
            unacked: alloc::vec![0..span],
            pending: alloc::vec![0..span],
            unsent: alloc::vec![0..span],
        });
    }

    /// Whether the session ticket `encoded` (in its TLS encoding) fits the
    /// retained output with the reserve for later messages left free. A
    /// ticket that does not is not issued, rather than failing the
    /// connection.
    ///
    /// `request_body_len` is the body of the post-handshake
    /// CertificateRequest the application may still send (RFC 9147
    /// §5.8.4), or zero when it cannot: that request is retained until
    /// the client answers, possibly while the tickets are, and its
    /// `certificate_authorities` list can by itself exceed the fixed
    /// reserve.
    pub(crate) fn has_room_for_ticket(&self, encoded: &[u8], request_body_len: usize) -> bool {
        let body_len = encoded.len().saturating_sub(wire::TLS_HANDSHAKE_HEADER_LEN);
        self.out.messages.len() + TICKET_RESERVE_MESSAGES < MAX_RETAINED_HANDSHAKE_MESSAGES
            && self
                .out
                .retained_body_bytes
                .saturating_add(body_len)
                .saturating_add(TICKET_RESERVE_BYTES)
                .saturating_add(request_body_len)
                <= self.settings.max_retained_handshake_bytes
    }

    #[cfg(feature = "tls12")]
    pub(crate) fn queue_v12_ccs(&mut self) {
        if self.out.stopped() {
            return;
        }
        if !self
            .out
            .can_retain(1, self.settings.max_retained_handshake_bytes)
        {
            self.output_limit_exceeded = true;
            self.out.abandon();
            return;
        }
        self.out.retained_body_bytes += 1;
        self.out.messages.push(OutMessage {
            message_seq: u16::MAX,
            epoch: 0,
            typ: 0,
            body: alloc::vec![1],
            post_handshake: false,
            unacked: alloc::vec![0..1],
            pending: alloc::vec![0..1],
            unsent: alloc::vec![0..1],
        });
    }

    /// Appends the next datagram to send to `out`: a due ACK, handshake
    /// fragments and queued alerts, within the datagram size. Returns
    /// whether anything was appended.
    pub(crate) fn write_datagram(
        &mut self,
        out: &mut Vec<u8>,
        now: Duration,
    ) -> Result<bool, Error> {
        if self.output_limit_exceeded {
            return Err(Error::DtlsHandshakeOutputLimitExceeded);
        }
        if self.broken {
            return Err(Error::EncryptError);
        }
        self.fit_backed_off_mtu();
        self.check_cid_mtu(self.settings.mtu)?;
        if self.amplification_blocked() {
            // RFC 9147 §5.1: nothing more until the client sends more or
            // its address is validated. The retransmission timer keeps
            // running, so that an absent client is eventually given up.
            if self.out.has_pending() && self.out.deadline.is_none() && !self.out.stopped() {
                self.out.deadline = Some(now + self.out.timeout);
            }
            return Ok(false);
        }
        let start = out.len();
        let mtu = self.datagram_limit();
        let limited = mtu < self.output_mtu();
        let space = |out: &Vec<u8>| mtu.saturating_sub(out.len() - start);

        if self.ack_due.is_some_and(|due| due <= now) {
            self.ack_due = None;
            self.write_ack(out, start, now)?;
        }

        let wrote = self.write_fragments(out, start)?;
        if wrote {
            self.out.note_sent(now);
        }
        if wrote && self.out.deadline.is_none() && !self.is_hrr_only() && !self.out.sending_last {
            self.out.deadline = Some(now + self.out.timeout);
        }
        let close = (AlertLevel::Warning, AlertDescription::CloseNotify);
        if wrote && self.out.closing && !self.alerts.contains(&close) {
            self.alerts.push_back(close);
        }
        if self.out.sending_last && !self.out.has_pending() {
            self.abandon_flights();
        }

        // Alerts go last: the peer reads nothing after a close_notify
        // (RFC 9846 §6.1), so what shares its datagram must come first.
        while let Some(&(level, description)) = self.alerts.front() {
            let epoch = self.write_epoch();
            let fits = self
                .record_len(epoch, 2)
                .is_some_and(|len| len <= space(out));
            if !fits && (out.len() > start || limited) {
                break;
            }
            if description == AlertDescription::CloseNotify
                && out.len() > start
                && self.out.has_pending()
            {
                // The rest of what was queued before it comes first.
                break;
            }
            self.alerts.pop_front();
            self.seal_record(
                out,
                epoch,
                ContentType::Alert,
                &[u8::from(level), u8::from(description)],
            )?;
            if description == AlertDescription::CloseNotify {
                self.close_sent();
            }
        }
        self.note_sent_datagram(out.len() - start);
        Ok(out.len() > start)
    }

    /// Our close_notify is sent: the peer reads nothing after it (RFC 9846
    /// §6.1), so nothing more is queued or retransmitted, except a
    /// final flight, which the peer needs to complete its handshake:
    /// until acknowledged, it is retransmitted with
    /// close_notify after it.
    fn close_sent(&mut self) {
        if self.holds_last_flight() && !self.out.sending_last {
            self.out.retain_messages(|m| !m.post_handshake);
            self.out.closing = true;
        } else {
            self.abandon_flights();
        }
    }

    /// The peer's close_notify was read: nothing it sends is read any
    /// more, its ACKs included, so nothing is retransmitted. An endpoint
    /// whose final flight is not completely sent yet still sends it once,
    /// so that the peer can complete its handshake. An ACK we owe is
    /// still sent.
    pub(super) fn peer_closed(&mut self) {
        if self.out.sending_last {
            return;
        }
        if self.holds_last_flight() && self.out.has_pending() && !self.out.closing {
            self.out.sending_last = true;
            self.out.deadline = None;
        } else {
            self.abandon_flights();
        }
    }

    /// Whether part of our final flight of the main handshake was never
    /// sent: held back by the limit of a transmission (§5.8.3). Parts due
    /// for retransmission do not count, so that once the whole flight went
    /// out a lost ACK holds nobody up. Not after we or the peer closed,
    /// when that flight is sent on other terms.
    pub(crate) fn final_flight_unsent(&self) -> bool {
        self.holds_last_flight() && self.out.has_unsent() && !self.out.stopped()
    }

    /// Whether our unacknowledged Finished belongs to the final flight.
    /// DTLS 1.2 reverses its sender when resuming; DTLS 1.3 uses the client.
    fn holds_last_flight(&self) -> bool {
        let finished = u8::from(HandshakeType::Finished);
        self.side
            == if self.is_v12() {
                self.v12_last_sender()
            } else {
                Side::Client
            }
            && self
                .out
                .messages
                .iter()
                .any(|m| !m.post_handshake && m.typ == finished)
    }

    /// Writes an ACK of what is to be acknowledged, if it fits `space`.
    ///
    /// RFC 9147 §7: during the handshake an ACK is sent in an epoch at
    /// least that of the records it covers, so records of later epochs wait;
    /// afterwards it is sent in our highest sending epoch whatever the
    /// epochs of the peer's records.
    fn write_ack(&mut self, out: &mut Vec<u8>, start: usize, now: Duration) -> Result<(), Error> {
        let epoch = self.write_epoch();
        let numbers: Vec<RecordNumber> = self
            .acks
            .iter()
            .filter(|n| n.epoch <= epoch || epoch >= APPLICATION_EPOCH)
            .copied()
            .collect();
        let split = self.has_negotiated_record_size_limits();
        let mut remaining = numbers.as_slice();
        while !remaining.is_empty() {
            let space = self.datagram_limit().saturating_sub(out.len() - start);
            let Some(room) = self.record_room(epoch, space) else {
                break;
            };
            let count = (room.saturating_sub(2) / wire::RECORD_NUMBER_LEN).min(MAX_ACKS);
            if count == 0 {
                break;
            }
            // Prefer newer records as in the single-record ACK. With a
            // negotiated limit, leave earlier records pending across writes.
            let (rest, ack) = remaining.split_at(remaining.len().saturating_sub(count));
            let mut body = Vec::with_capacity(2 + ack.len() * wire::RECORD_NUMBER_LEN);
            wire::put_ack(&mut body, ack);
            self.seal_record(out, epoch, ContentType::Ack, &body)?;
            if !split {
                return Ok(());
            }
            remaining = rest;
        }
        if split && remaining.len() < numbers.len() {
            let sent = &numbers[remaining.len()..];
            self.acks
                .retain(|number| sent.binary_search(number).is_err());
            self.ack_due = (!remaining.is_empty()).then_some(now);
        }
        Ok(())
    }

    /// Writes pending handshake fragments, one per record, until the
    /// datagram is full or the transmission has its records (RFC 9147
    /// §5.8.3). Returns whether any was written.
    fn write_fragments(&mut self, out: &mut Vec<u8>, start: usize) -> Result<bool, Error> {
        let mtu = self.datagram_limit();
        let capped = self.burst_capped();
        let mut wrote = false;
        let mut index = 0;
        while index < self.out.messages.len() {
            if capped && self.out.burst == 0 {
                break;
            }
            let message = &self.out.messages[index];
            let Some(range) = message.pending.first().cloned() else {
                index += 1;
                continue;
            };
            let epoch = message.epoch;
            #[cfg(feature = "tls12")]
            if self.is_v12() && message.typ == 0 {
                if self
                    .record_len(0, 1)
                    .is_none_or(|len| len > mtu.saturating_sub(out.len() - start))
                {
                    break;
                }
                self.seal_record(out, 0, ContentType::ChangeCipherSpec, &[1])?;
                self.out.messages[index].pending.clear();
                self.out.messages[index].unsent.clear();
                index += 1;
                wrote = true;
                continue;
            }
            let space = mtu.saturating_sub(out.len() - start);
            let room = self
                .record_room(epoch, space)
                .unwrap_or(0)
                .saturating_sub(wire::HANDSHAKE_HEADER_LEN);
            if room == 0 {
                break;
            }
            let message = &self.out.messages[index];
            let take = range.len().min(room) as u32;
            let piece = range.start..range.start + take;
            let body_len = message.body.len() as u32;
            let bytes = &message.body
                [(piece.start.min(body_len) as usize)..(piece.end.min(body_len) as usize)];
            let header = HandshakeHeader {
                typ: message.typ,
                length: body_len,
                message_seq: message.message_seq,
                fragment_offset: piece.start.min(body_len),
                fragment_length: bytes.len() as u32,
            };
            let mut content = Vec::with_capacity(wire::HANDSHAKE_HEADER_LEN + bytes.len());
            content.extend_from_slice(&header.encode());
            content.extend_from_slice(bytes);
            let message_seq = message.message_seq;
            let number = self.seal_record(out, epoch, ContentType::Handshake, &content)?;
            remove_range(&mut self.out.messages[index].pending, &piece);
            remove_range(&mut self.out.messages[index].unsent, &piece);
            self.out.burst = self.out.burst.saturating_sub(1);
            self.out.sent.push_back(SentRecord {
                number,
                message_seq,
                range: piece,
                retry_scheduled: false,
            });
            if self.out.sent.len() > MAX_SENT_RECORDS {
                self.out.sent.pop_front();
            }
            wrote = true;
        }
        Ok(wrote)
    }

    /// Whether the burst limit applies (RFC 9147 §5.8.3): with DTLS 1.3
    /// ACKs, which let what is held back go on the next ACK. Without them
    /// (DTLS 1.2), a flight would never get past its first records, and a
    /// flight all of whose messages are unprotected (a ClientHello, a
    /// HelloRetryRequest) cannot be acknowledged by the protected ACK that
    /// alone counts; a last flight sent once, and one that a queued alert
    /// (close_notify) must follow, go out whole.
    fn burst_capped(&self) -> bool {
        self.uses_acknowledgements()
            && !self.out.sending_last
            && self.alerts.is_empty()
            && self.out.messages.iter().any(|m| m.epoch != 0)
    }

    /// Whether the burst limit holds back part of what is to be sent.
    fn held_back(&self) -> bool {
        self.out.burst == 0 && self.out.has_pending() && self.burst_capped()
    }

    /// Whether handshake fragments can be written now.
    fn has_sendable(&self) -> bool {
        self.out.has_pending() && (self.out.burst > 0 || !self.burst_capped())
    }

    /// A server's flight of a HelloRetryRequest alone is not retransmitted
    /// on a timer: a stateless server could not (RFC 9147 §3.1), and the
    /// client's retransmitted ClientHello asks for it again.
    pub(crate) fn is_hrr_only(&self) -> bool {
        self.side == Side::Server
            && self.out.messages.len() == 1
            && self.out.messages.iter().all(|m| {
                m.epoch == 0
                    && !m.post_handshake
                    && (m.typ == u8::from(HandshakeType::ServerHello)
                        || m.typ == u8::from(HandshakeType::HelloVerifyRequest))
            })
    }

    /// Processes the record numbers of a protected ACK. Unprotected ACKs,
    /// which anyone could forge, are ignored: they could only spare us
    /// retransmitting a hello.
    pub(super) fn on_ack(&mut self, numbers: impl Iterator<Item = RecordNumber>) {
        let mut newest: Option<RecordNumber> = None;
        for number in numbers {
            let Some(at) = self.out.sent.iter().position(|s| s.number == number) else {
                continue;
            };
            let Some(sent) = self.out.sent.remove(at) else {
                continue;
            };
            let Some(message) = self
                .out
                .messages
                .iter_mut()
                .find(|m| m.message_seq == sent.message_seq)
            else {
                continue;
            };
            // An ACK for another copy of already acknowledged bytes cannot
            // make progress on this flight or reset its retry counter.
            if !message
                .unacked
                .iter()
                .any(|r| intersect(r, &sent.range).is_some())
            {
                continue;
            }
            remove_range(&mut message.unacked, &sent.range);
            remove_range(&mut message.pending, &sent.range);
            newest = Some(newest.map_or(number, |n| n.max(number)));
        }
        let Some(newest) = newest else {
            return;
        };
        trace!("DTLS acknowledged up to {:?}", newest);
        self.out.retain_messages(|m| !m.unacked.is_empty());
        // RFC 9147 §7.2: schedule earlier unacknowledged fragments once.
        // Keep the original record number in the bounded history: its own
        // ACK can still arrive and cancel the retry.
        for sent in self
            .out
            .sent
            .iter_mut()
            .filter(|s| s.number < newest && !s.retry_scheduled)
        {
            sent.retry_scheduled = true;
            self.out.clean = false;
            if let Some(message) = self
                .out
                .messages
                .iter_mut()
                .find(|m| m.message_seq == sent.message_seq)
            {
                for range in message
                    .unacked
                    .iter()
                    .filter_map(|r| intersect(r, &sent.range))
                {
                    add_range(&mut message.pending, range);
                }
            }
        }
        self.out.progress(true);
        self.switch_write_epoch_when_acknowledged();
        self.prune_write_epochs();
    }

    /// When the engine next needs [`Self::handle_timeout`].
    pub(crate) fn next_timeout(&self) -> Option<Duration> {
        let ack = self
            .ack_due
            .filter(|_| !self.acks.is_empty() && !self.amplification_blocked());
        match (self.out.deadline, ack) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Acts on expired timers: an ACK that is due is left for the next
    /// datagram, and on a retransmission timeout everything unacknowledged
    /// is sent again with the timeout doubled (RFC 9147 §5.8.2). An expiry
    /// while the burst limit holds part of the flight back only releases
    /// it, unless a repetition by the peer sent the flight again since the
    /// last counted expiry. From the third retransmission on, each one
    /// backs off to smaller datagrams (`super::pmtu`).
    pub(crate) fn handle_timeout(&mut self, now: Duration) -> Result<(), Error> {
        if self.out.deadline.is_none_or(|deadline| deadline > now) {
            return Ok(());
        }
        self.out.deadline = None;
        if self.held_back() && !self.out.repeated {
            // The peer has not acknowledged the first part of the flight
            // yet: the rest goes now, which retransmits nothing, so the
            // timeout neither doubles nor counts towards giving up or
            // backing off. The next expiry retransmits. This happens at
            // most once per ten records of the flight between counted
            // expiries: a peer's repetition, which restarts the flight
            // from its first record, makes the next expiry count, or
            // forged repetitions could hold the flight there for ever.
            self.out.burst = MAX_BURST;
            return Ok(());
        }
        self.out.repeated = false;
        self.out.retransmissions += 1;
        if self.out.retransmissions > MAX_RETRANSMISSIONS
            && (self.out.closing || (self.is_v12() && self.holds_last_flight()))
        {
            // The peer may have finished and read our close_notify,
            // after which it acknowledges nothing. A final DTLS 1.2
            // flight also expires without failing the completed endpoint.
            self.abandon_flights();
            return Ok(());
        }
        if self.out.retransmissions > MAX_RETRANSMISSIONS {
            self.out.abandon();
            return Err(Error::General(
                "DTLS peer acknowledged nothing after repeated retransmissions".into(),
            ));
        }
        self.out.timeout = (self.out.timeout * 2).min(MAX_TIMEOUT);
        self.out.retransmit_all();
        if self.out.retransmissions > super::pmtu::BACK_OFF_AFTER && !self.out.holds_client_hello()
        {
            self.back_off_mtu(usize::MAX);
        }
        Ok(())
    }

    /// Whether something is waiting to be sent now.
    pub(crate) fn wants_write(&self, now: Duration) -> bool {
        if self.amplification_blocked() {
            return false;
        }
        !self.alerts.is_empty()
            || self.has_sendable()
            || (self.ack_due.is_some_and(|due| due <= now) && !self.acks.is_empty())
    }
}

/// Removes `cut` from the ordered, disjoint ranges of `set`.
fn remove_range(set: &mut Vec<Range<u32>>, cut: &Range<u32>) {
    let mut result = Vec::with_capacity(set.len() + 1);
    for r in set.drain(..) {
        if r.end <= cut.start || r.start >= cut.end {
            result.push(r);
            continue;
        }
        if r.start < cut.start {
            result.push(r.start..cut.start);
        }
        if r.end > cut.end {
            result.push(cut.end..r.end);
        }
    }
    *set = result;
}

/// Adds `range` to the ordered, disjoint ranges of `set`, merging.
fn add_range(set: &mut Vec<Range<u32>>, range: Range<u32>) {
    if range.is_empty() {
        return;
    }
    let mut merged = range;
    let mut result = Vec::with_capacity(set.len() + 1);
    for r in set.drain(..) {
        if r.end < merged.start || r.start > merged.end {
            result.push(r);
        } else {
            merged = merged.start.min(r.start)..merged.end.max(r.end);
        }
    }
    let at = result
        .iter()
        .position(|r| r.start > merged.start)
        .unwrap_or(result.len());
    result.insert(at, merged);
    *set = result;
}

fn intersect(a: &Range<u32>, b: &Range<u32>) -> Option<Range<u32>> {
    let r = a.start.max(b.start)..a.end.min(b.end);
    (!r.is_empty()).then_some(r)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn range_sets() {
        let mut set = alloc::vec![0..100];
        remove_range(&mut set, &(10..20));
        assert_eq!(set, [0..10, 20..100]);
        remove_range(&mut set, &(0..10));
        assert_eq!(set, vec![20..100]);
        add_range(&mut set, 5..25);
        assert_eq!(set, vec![5..100]);
        remove_range(&mut set, &(50..150));
        add_range(&mut set, 60..70);
        assert_eq!(set, [5..50, 60..70]);
        add_range(&mut set, 50..60);
        assert_eq!(set, vec![5..70]);
        assert_eq!(intersect(&(0..10), &(5..20)), Some(5..10));
        assert_eq!(intersect(&(0..10), &(10..20)), None);
    }
}
