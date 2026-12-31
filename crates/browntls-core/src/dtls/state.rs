//! The DTLS state of a connection: the epochs and their keys, records
//! coming in, and the parts of the engine shared with [`super::flight`],
//! which sends handshake messages and makes them reliable.
//!
//! The TLS 1.3 state machines drive this through four hooks: handshake
//! messages and alerts to send ([`Dtls::queue_handshake`],
//! [`Dtls::queue_alert`]) and the traffic secrets of each new epoch
//! ([`Dtls::set_write_secret`], [`Dtls::set_read_secret`]). Everything
//! else (records, fragments, acknowledgements, timers) stays here.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use core::time::Duration;

use super::cid::{AuthenticatedRecord, Cids, ConnectionIdPolicy};
use super::early_data::EarlyData;
use super::flight::Outgoing;
use super::keys::RecordKeys;
use super::reassembly::Reassembler;
use super::replay::ReplayWindow;
use super::wire::{self, RecordNumber};
use crate::common_state::Side;
use crate::crypto::tls13::OkmBlock;
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::Error;
use crate::log::trace;
use crate::msgs::enums::AlertLevel;
use crate::msgs::handshake::MAX_HANDSHAKE_SIZE;
use crate::msgs::message::MAX_PLAINTEXT_LEN;
use crate::sync::Arc;
use crate::tls13::Tls13CipherSuite;

mod input;
mod record_size_limit;
#[cfg(test)]
mod tests;

/// The datagram size used unless the caller sets another: small enough
/// for any IPv6 path (1280 bytes) after the IP and UDP headers.
pub(crate) const DEFAULT_MTU: usize = 1200;

/// The smallest datagram size accepted: a stateless HelloRetryRequest
/// and an ACK must fit one datagram.
pub(crate) const MIN_MTU: usize = 256;

/// The largest datagram size accepted (the largest UDP payload over IPv4).
pub(crate) const MAX_MTU: usize = 65_507;

/// How many keyed receiving epochs are kept. Four is the most the two
/// epoch bits of the unified header tell apart (RFC 9147 §4.2.2).
const MAX_READ_EPOCHS: usize = 4;

/// How many record numbers an ACK of ours lists at most.
pub(super) const MAX_ACKS: usize = 32;

/// How many handshake bytes are buffered for reassembly at most: two of
/// the largest messages.
const MAX_REASSEMBLY_BUFFER: usize = 2 * MAX_HANDSHAKE_SIZE as usize;

/// The epoch of the handshake traffic keys, the first protected epoch
/// in a connection without 0-RTT (RFC 9147 §6.1).
pub(super) const HANDSHAKE_EPOCH: u64 = 2;

/// The epoch of the first application traffic keys (RFC 9147 §6.1).
pub(super) const APPLICATION_EPOCH: u64 = 3;

/// The keys and next sequence number of one sending epoch.
pub(super) struct WriteEpoch {
    pub(super) epoch: u64,
    /// `None` for epoch 0, which is not protected.
    pub(super) keys: Option<RecordKeys>,
    pub(super) next_seq: u64,
}

/// The keys and replay state of one receiving epoch.
pub(super) struct ReadEpoch {
    pub(super) epoch: u64,
    pub(super) keys: RecordKeys,
    pub(super) window: ReplayWindow,
    /// Records that failed to authenticate under these keys.
    pub(super) failures: u64,
}

/// DTLS settings chosen when a low-level connection is created.
///
/// Use [`Self::with_connection_ids`] to opt into CID negotiation, or
/// [`Self::with_return_routability_checks`] to enable RRC and CID together.
/// Existing constructors use defaults; socket wrappers route by address.
#[derive(Debug, Clone)]
pub struct Settings {
    pub(crate) versions: super::Versions,
    pub(crate) mtu: usize,
    pub(crate) max_retained_handshake_bytes: usize,
    pub(crate) initial_timeout: Duration,
    pub(crate) record_size_limit: Option<u16>,
    pub(crate) peer_address: Vec<u8>,
    pub(crate) require_cookie: bool,
    pub(crate) connection_ids: Option<ConnectionIdPolicy>,
    pub(super) cid_routing: Option<super::cid::ConnectionIdRoutingKey>,
    pub(super) return_routability_check: bool,
    pub(super) early_data_without_cookie: bool,
    pub(super) srtp: Option<super::srtp::SrtpSettings>,
    pub(super) config_resolver: Option<Arc<dyn super::ResolvesServerConfig>>,
    pub(super) resumption_data: Option<super::resumption::ResumptionData>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            versions: super::Versions::default(),
            mtu: DEFAULT_MTU,
            max_retained_handshake_bytes: super::output_limit::DEFAULT_RETAINED_HANDSHAKE_BYTES,
            initial_timeout: super::flight::INITIAL_TIMEOUT,
            record_size_limit: None,
            peer_address: Vec::new(),
            require_cookie: true,
            connection_ids: None,
            cid_routing: None,
            return_routability_check: false,
            early_data_without_cookie: false,
            srtp: None,
            config_resolver: None,
            resumption_data: None,
        }
    }
}

/// What [`Dtls::read_record`] found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Incoming {
    /// The datagram holds no further record this endpoint can delimit.
    End,
    /// The record was dropped, or the engine dealt with it entirely
    /// (handshake fragments, acknowledgements).
    Handled,
    /// An alert for the state machine.
    Alert(AlertLevel, AlertDescription),
    /// Application data: its plaintext, decrypted in place, within the
    /// datagram.
    ApplicationData(Range<usize>),
    /// Accepted 0-RTT data (epoch 1), likewise.
    EarlyData(Range<usize>),
    /// A heartbeat record (RFC 6520), likewise: once negotiated, in the
    /// newest application epoch.
    Heartbeat(Range<usize>),
    #[cfg(feature = "tls12")]
    ChangeCipherSpec,
}

/// The DTLS side of a connection's
/// [`CommonState`](crate::common_state::CommonState).
pub(crate) struct Dtls {
    pub(crate) cid: Cids,
    pub(crate) rrc_negotiated: bool,
    /// What the handshake negotiated of RFC 5764 (`srtp`).
    pub(crate) srtp: Option<super::srtp::Negotiated>,
    /// RFC 6520: heartbeat records are read ([`crate::heartbeat`]).
    pub(crate) heartbeat: bool,
    pub(super) authenticated_record: Option<AuthenticatedRecord>,
    pub(super) side: Side,
    pub(super) version: Option<ProtocolVersion>,
    pub(crate) received_seq: u16,
    pub(crate) client_hello: Vec<u8>,
    #[cfg(feature = "tls12")]
    pub(super) v12: super::v12::State,
    pub(super) settings: Settings,
    /// Limits active after the handshake acknowledges RFC 8449.
    record_size_limits: Option<record_size_limit::RecordSizeLimits>,
    /// During the client's encrypted handshake, remember overflows until
    /// EncryptedExtensions confirms whether the server accepted the offer.
    observe_record_size_limit: bool,
    observed_record_size_limit_overflow: bool,
    /// Sending epochs still needed: the current one (last) and any that
    /// unacknowledged handshake messages were queued under.
    pub(super) write: Vec<WriteEpoch>,
    /// Keys of ours that a KeyUpdate introduced: used once every message
    /// queued before them is acknowledged (RFC 9147 §8).
    pub(super) pending_write: Option<WriteEpoch>,
    /// Keyed receiving epochs, oldest first; the last is the current one.
    pub(super) read: Vec<ReadEpoch>,
    /// 0-RTT keys and a server's amplification limit (`early_data`).
    pub(super) early: EarlyData,
    /// Whether a record from the peer authenticated: from then on,
    /// unprotected alerts and acknowledgements are ignored.
    pub(super) peer_authenticated: bool,
    /// Ignore unprotected alerts: a restarted client's handshake beside a
    /// live association, which one forged alert could otherwise end.
    pub(super) ignore_unprotected_alerts: bool,
    /// A server only: the [`super::Acceptor`] that this client comes back
    /// to answers a first ClientHello only whole in one datagram.
    pub(crate) needs_whole_hello: bool,
    /// The highest record sequence number of an unprotected ClientHello
    /// received: a server's unprotected records continue from it, so that
    /// a server answering after a stateless HelloRetryRequest does not
    /// reuse its record numbers.
    client_hello_seq: Option<u64>,
    /// When the peer's repetitions last made us retransmit.
    peer_triggered_retransmission: Option<Duration>,
    pub(super) out: Outgoing,
    pub(super) reassembler: Reassembler,
    /// Records of the peer's current flight (or of its post-handshake
    /// messages) to acknowledge, in increasing order.
    pub(super) acks: Vec<RecordNumber>,
    /// When the acknowledgements are to be sent.
    pub(super) ack_due: Option<Duration>,
    /// A client's post-handshake records that held only CertificateRequest
    /// fragments: our answer acknowledges them (RFC 9147 §7.1).
    pub(super) request_records: Vec<RecordNumber>,
    /// Alerts to send, once each, under the current sending epoch.
    pub(super) alerts: VecDeque<(AlertLevel, AlertDescription)>,
    /// During the processing of one datagram: whether the peer
    /// retransmitted a handshake message already delivered.
    saw_retransmission: bool,
    /// During the processing of one datagram: whether a handshake record
    /// of the peer was accepted.
    saw_handshake: bool,
    /// The record key derivation failed (a suite without DTLS record
    /// protection); the connection cannot continue.
    pub(super) broken: bool,
    pub(super) output_limit_exceeded: bool,
    /// Failed decryptions approach the integrity limit of the current
    /// receiving keys: ask the peer to update them (`integrity`).
    pub(crate) peer_key_update_wanted: bool,
}

impl Dtls {
    pub(crate) fn new(side: Side, settings: Settings) -> Self {
        Self {
            cid: Cids::default(),
            rrc_negotiated: false,
            srtp: None,
            heartbeat: false,
            authenticated_record: None,
            side,
            version: None,
            received_seq: 0,
            client_hello: Vec::new(),
            #[cfg(feature = "tls12")]
            v12: super::v12::State::default(),
            out: Outgoing::new(settings.initial_timeout),
            settings,
            record_size_limits: None,
            observe_record_size_limit: false,
            observed_record_size_limit_overflow: false,
            write: alloc::vec![WriteEpoch {
                epoch: 0,
                keys: None,
                next_seq: 0,
            }],
            pending_write: None,
            read: Vec::new(),
            early: EarlyData::default(),
            peer_authenticated: false,
            ignore_unprotected_alerts: false,
            needs_whole_hello: false,
            client_hello_seq: None,
            peer_triggered_retransmission: None,
            reassembler: Reassembler::new(MAX_HANDSHAKE_SIZE as usize, MAX_REASSEMBLY_BUFFER),
            acks: Vec::new(),
            ack_due: None,
            request_records: Vec::new(),
            alerts: VecDeque::new(),
            saw_retransmission: false,
            saw_handshake: false,
            broken: false,
            output_limit_exceeded: false,
            peer_key_update_wanted: false,
        }
    }

    /// A server only, before anything is processed: the handshake
    /// continues a stateless HelloRetryRequest (RFC 9147 §5.1), so the
    /// ClientHello to come has `message_seq` 1 and so has our ServerHello;
    /// after DTLS 1.2 HelloVerifyRequests, the `message_seq` of the
    /// ClientHello that answered the last one.
    pub(crate) fn continue_after_stateless_retry(&mut self, message_seq: u16) {
        self.reassembler.set_next_receive_seq(message_seq);
        self.out.set_next_send_seq(message_seq);
    }

    /// The peer's transport address as the caller gave it (opaque bytes),
    /// which a server binds its HelloRetryRequest cookies to (RFC 9147
    /// §5.1). Empty on a client.
    pub(crate) fn peer_address(&self) -> &[u8] {
        &self.settings.peer_address
    }

    /// A server only: whether a ClientHello without a valid cookie is
    /// answered with a HelloRetryRequest carrying one (RFC 9147 §5.1),
    /// which is the default.
    pub(crate) fn require_cookie(&self) -> bool {
        self.settings.require_cookie
    }

    /// A server only: the function that chooses the application data of
    /// its sessions.
    pub(crate) fn resumption_data(&self) -> Option<&super::resumption::ResumptionData> {
        self.settings.resumption_data.as_ref()
    }

    /// The largest handshake message (with its four-byte TLS header) that
    /// goes out unfragmented in one datagram of unprotected records. A
    /// first ClientHello should fit, so that a server can answer it
    /// without keeping state (RFC 9147 §5.1).
    pub(crate) fn max_unfragmented_handshake(&self) -> usize {
        (self.settings.mtu - wire::PLAINTEXT_HEADER_LEN).min(MAX_PLAINTEXT_LEN)
            - wire::HANDSHAKE_HEADER_LEN
            + wire::TLS_HANDSHAKE_HEADER_LEN
    }

    pub(crate) fn allows(&self, version: ProtocolVersion) -> bool {
        self.settings.versions.allows(version)
    }

    pub(crate) fn is_v12(&self) -> bool {
        self.version == Some(ProtocolVersion::TLSv1_2)
    }

    pub(crate) fn select_version(&mut self, version: ProtocolVersion) {
        self.version = Some(version);
        if self.is_v12() {
            self.acks.clear();
            self.ack_due = None;
        }
    }

    /// Queues an alert, sent once under the current sending epoch. A
    /// fatal alert ends every retransmission.
    pub(crate) fn queue_alert(&mut self, level: AlertLevel, description: AlertDescription) {
        if level == AlertLevel::Fatal {
            self.abandon();
        }
        self.alerts.push_back((level, description));
    }

    /// The connection failed: nothing more is sent but queued alerts.
    pub(super) fn abandon(&mut self) {
        self.out.abandon();
        self.output_limit_exceeded = false;
        self.acks.clear();
        self.ack_due = None;
    }

    /// Either side closed: our flights are never retransmitted again, as
    /// what the peer sends after its close_notify is not read and what we
    /// send after ours is not read either (RFC 9846 §6.1). An ACK we owe
    /// is still sent.
    pub(super) fn abandon_flights(&mut self) {
        self.out.abandon();
    }

    /// The traffic secret of the next sending epoch: the handshake secret
    /// starts epoch 2, the first application secret epoch 3, and every
    /// later one (a KeyUpdate of ours) the epoch after. The keys of a
    /// KeyUpdate wait until it is acknowledged (RFC 9147 §8).
    pub(crate) fn set_write_secret(&mut self, suite: &'static Tls13CipherSuite, secret: &OkmBlock) {
        let Some(keys) = RecordKeys::derive(suite, secret) else {
            self.broken = true;
            return;
        };
        let current = self.write_epoch();
        if current >= APPLICATION_EPOCH && self.out.stopped() {
            // The KeyUpdate announcing these keys was not sent (either
            // side closed, or the connection failed): keep the current
            // ones.
            return;
        }
        let epoch = match self.pending_write.as_ref() {
            Some(pending) => pending.epoch + 1,
            None if current == 0 => HANDSHAKE_EPOCH,
            None => current + 1,
        };
        self.end_early_write(epoch);
        let next = WriteEpoch {
            epoch,
            keys: Some(keys),
            next_seq: 0,
        };
        if current >= APPLICATION_EPOCH {
            // A second KeyUpdate before the first is acknowledged is
            // prevented by the caller; should one come, its keys replace
            // the pending ones, which were never used.
            self.pending_write = Some(next);
            self.switch_write_epoch_when_acknowledged();
        } else {
            self.write.push(next);
        }
    }

    /// The traffic secret of the next receiving epoch (see
    /// [`Self::set_write_secret`]). The keys of earlier epochs stay
    /// usable for reordered and retransmitted records, up to four epochs.
    pub(crate) fn set_read_secret(&mut self, suite: &'static Tls13CipherSuite, secret: &OkmBlock) {
        let Some(keys) = RecordKeys::derive(suite, secret) else {
            self.broken = true;
            return;
        };
        let epoch = match self.read.last() {
            Some(last) => last.epoch + 1,
            None => HANDSHAKE_EPOCH,
        };
        self.end_early_read(epoch);
        // New keys of the peer's: no update of ours is needed for the old.
        self.peer_key_update_wanted = false;
        self.read.push(ReadEpoch {
            epoch,
            keys,
            window: ReplayWindow::new(),
            failures: 0,
        });
        if self.read.len() > MAX_READ_EPOCHS {
            self.read.remove(0);
        }
    }

    /// The epoch of the records we send now.
    pub(crate) fn write_epoch(&self) -> u64 {
        self.write.last().map_or(0, |w| w.epoch)
    }

    /// The epoch the peer's handshake messages must arrive under now.
    pub(crate) fn read_epoch(&self) -> u64 {
        #[cfg(feature = "tls12")]
        if self.is_v12() {
            return u64::from(self.v12.read_active);
        }
        self.read.last().map_or(0, |r| r.epoch)
    }

    /// Whether a KeyUpdate of ours awaits acknowledgement; no other may
    /// be sent meanwhile (RFC 9147 §5.8.4).
    pub(crate) fn key_update_pending(&self) -> bool {
        self.pending_write.is_some()
    }

    /// Notes the start of the processing of a datagram, at `now`.
    pub(crate) fn begin_input(&mut self, now: Duration) {
        self.saw_retransmission = false;
        self.saw_handshake = false;
        self.request_records.clear();
        self.out.begin_input(now);
    }

    pub(super) fn v12_last_sender(&self) -> Side {
        #[cfg(feature = "tls12")]
        if self.v12.resuming {
            return Side::Client;
        }
        Side::Server
    }

    /// The next complete handshake message of the peer that may be
    /// processed now, in its TLS encoding, with the epoch it came in.
    ///
    /// A message must arrive under the current receiving epoch: one that
    /// was buffered under an earlier epoch (for example an unprotected
    /// message where a protected one belongs) is discarded, and the peer
    /// retransmits it. Taking a message of the main handshake from the
    /// peer acknowledges our previous flight (RFC 9147 §7).
    pub(crate) fn next_message(&mut self) -> Option<(u64, Vec<u8>)> {
        let (epoch, bytes) = self.reassembler.peek()?;
        let read_epoch = self.read_epoch();
        // A peer keeps sending under its old keys until its KeyUpdate is
        // acknowledged (RFC 9147 §8), so after the handshake any
        // application epoch up to the current one will do.
        let current = epoch == read_epoch || (APPLICATION_EPOCH..read_epoch).contains(&epoch);
        if !current {
            self.reassembler.drop_next();
            return None;
        }
        let message = bytes.to_vec();
        self.received_seq = self.reassembler.next_receive_seq();
        self.reassembler.pop();
        let boundary = matches!(
            message.first().copied().map(HandshakeType::from),
            Some(
                HandshakeType::ServerHelloDone
                    | HandshakeType::Finished
                    | HandshakeType::HelloVerifyRequest
                    | HandshakeType::ClientHello
            )
        );
        if epoch < APPLICATION_EPOCH && (!self.is_v12() || boundary) {
            self.out.flight_acknowledged_implicitly(epoch != 0);
            if !self.is_v12() {
                self.prune_write_epochs();
            }
        }
        Some((epoch, message))
    }

    /// Lets a test stand for a datagram repeating a handshake message.
    #[cfg(test)]
    pub(super) fn note_retransmission(&mut self) {
        self.saw_retransmission = true;
    }

    /// After a datagram was processed and the state machine has answered:
    /// decides when to acknowledge what came in (RFC 9147 §7.1) and
    /// whether to retransmit our flight (RFC 9147 §5.8.1).
    pub(crate) fn end_input(&mut self, handshaking: bool, now: Duration) {
        if self.out.flight_started_this_input() {
            // A new flight may be retransmitted at the peer's request at
            // once, whatever happened to the previous one.
            self.peer_triggered_retransmission = None;
        }
        if self.saw_retransmission {
            if self.out.flight_started_this_input() {
                // Our answer is a new flight, not sent yet: it goes out
                // anyway, as a first transmission.
                return;
            }
            if self.out.has_flight() {
                // The peer has not seen our answer to what it repeated.
                // Repetitions, which anyone can forge, earn at most one
                // retransmission per timeout: no amplification.
                let due = self
                    .peer_triggered_retransmission
                    .is_none_or(|last| now >= last.saturating_add(self.out.timeout()));
                if due {
                    self.peer_triggered_retransmission = Some(now);
                    self.out.retransmit_flight();
                }
                return;
            }
            if self.uses_acknowledgements() {
                self.ack_due = Some(now);
            }
            return;
        }
        if !self.uses_acknowledgements() || !self.saw_handshake {
            return;
        }
        if self.out.flight_started_this_input() {
            // Our new flight acknowledges the peer's implicitly.
            self.acks.clear();
            self.ack_due = None;
        } else if !handshaking || self.reassembler.has_gap() {
            self.ack_due = Some(now);
        } else {
            let soon = now + self.out.timeout() / 4;
            self.ack_due = Some(self.ack_due.map_or(soon, |due| due.min(soon)));
        }
    }

    pub(super) fn uses_acknowledgements(&self) -> bool {
        // A DTLS 1.2-only endpoint cannot emit a DTLS 1.3 ACK while
        // assembling a fragmented initial or retried ClientHello.
        !self.is_v12() && self.allows(ProtocolVersion::TLSv1_3)
    }

    /// The server's unprotected records continue the sequence numbers of
    /// the client's unprotected ClientHello records.
    pub(super) fn plaintext_seq_floor(&self) -> u64 {
        match self.side {
            Side::Server => self.client_hello_seq.unwrap_or(0),
            Side::Client => 0,
        }
    }

    /// Our next KeyUpdate's keys come into use once no message queued
    /// before them is unacknowledged.
    pub(super) fn switch_write_epoch_when_acknowledged(&mut self) {
        let current = self.write_epoch();
        // Once flights are abandoned nothing gets acknowledged any more:
        // the peer may never have seen the KeyUpdate.
        if self.out.stopped() || self.out.has_unacknowledged(current) {
            return;
        }
        if let Some(next) = self.pending_write.take() {
            trace!("DTLS sending epoch {} now", next.epoch);
            self.write.push(next);
            self.prune_write_epochs();
        }
    }

    /// Forgets sending epochs that are neither current nor needed for a
    /// retransmission.
    pub(super) fn prune_write_epochs(&mut self) {
        let current = self.write_epoch();
        let out = &self.out;
        self.write
            .retain(|w| w.epoch == current || out.has_unacknowledged(w.epoch));
    }

    /// Seals one record of `content` into `out` under `epoch`.
    pub(super) fn seal_record(
        &mut self,
        out: &mut Vec<u8>,
        epoch: u64,
        typ: ContentType,
        content: &[u8],
    ) -> Result<RecordNumber, Error> {
        if content.len() > self.outbound_content_limit(epoch) {
            return Err(Error::EncryptError);
        }
        #[cfg(feature = "tls12")]
        if self.is_v12() && epoch == 1 {
            return self.seal_v12(out, typ, content);
        }
        let floor = self.plaintext_seq_floor();
        let cid = self.cid.outbound();
        let Some(write) = self.write.iter_mut().find(|w| w.epoch == epoch) else {
            return Err(Error::EncryptError);
        };
        if epoch == 0 {
            write.next_seq = write.next_seq.max(floor);
        }
        let number = RecordNumber {
            epoch,
            seq: write.next_seq,
        };
        if number.seq > wire::MAX_SEQ {
            return Err(Error::EncryptError);
        }
        match &write.keys {
            None => {
                let len = u16::try_from(content.len()).map_err(|_| Error::EncryptError)?;
                wire::put_plaintext_header(out, typ, ProtocolVersion::DTLSv1_2, 0, number.seq, len);
                out.extend_from_slice(content);
            }
            Some(keys) => keys.seal(out, number, typ, content, cid)?,
        }
        write.next_seq += 1;
        trace!("DTLS sealed {:?} {:?}", number, typ);
        Ok(number)
    }

    /// The bytes one record under `epoch` takes to carry `content_len`
    /// bytes, if the epoch is still kept.
    pub(super) fn record_len(&self, epoch: u64, content_len: usize) -> Option<usize> {
        if content_len > self.outbound_content_limit(epoch) {
            return None;
        }
        #[cfg(feature = "tls12")]
        if self.is_v12() && epoch == 1 {
            let cid_len = self.cid.outbound().len();
            let inner_len = content_len + usize::from(cid_len != 0);
            let enc = self.v12.enc.as_ref()?;
            return (inner_len <= MAX_PLAINTEXT_LEN).then(|| {
                wire::PLAINTEXT_HEADER_LEN + cid_len + enc.encrypted_payload_len(inner_len)
            });
        }
        let write = self.write.iter().find(|w| w.epoch == epoch)?;
        Some(match &write.keys {
            None => wire::PLAINTEXT_HEADER_LEN + content_len,
            Some(keys) => keys.sealed_len(content_len, self.cid.outbound().len()),
        })
    }

    /// The most content one record under `epoch` carries within `space`.
    pub(super) fn record_room(&self, epoch: u64, space: usize) -> Option<usize> {
        #[cfg(feature = "tls12")]
        if self.is_v12() && epoch == 1 {
            return self.v12_record_room(space);
        }
        let write = self.write.iter().find(|w| w.epoch == epoch)?;
        let room = match &write.keys {
            None => space.checked_sub(wire::PLAINTEXT_HEADER_LEN),
            Some(keys) => keys.content_room(space, self.cid.outbound().len()),
        }?;
        Some(room.min(self.outbound_content_limit(epoch)))
    }
}

impl fmt::Debug for Dtls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dtls")
            .field("side", &self.side)
            .field("write_epoch", &self.write_epoch())
            .field("read_epoch", &self.read_epoch())
            .finish_non_exhaustive()
    }
}
