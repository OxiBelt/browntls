//! 0-RTT over DTLS 1.3 (RFC 9147 §5.6, §6.1), and the amplification limit
//! of a server that answered a 0-RTT ClientHello without the cookie
//! exchange (§5.1).
//!
//! Early data travels in epoch 1, under keys derived from
//! `client_early_traffic_secret`. There is no EndOfEarlyData (§5.6): a
//! client seals its early data under epoch 1 while sending its handshake
//! messages under epoch 2, and a server reads both at once. The server
//! stops reading epoch 1 once the client's Finished installs epoch 3, and
//! drops later epoch 1 records silently. Early data is application data:
//! it is never acknowledged nor retransmitted (§7).
//!
//! A server that requires cookies may skip the HelloRetryRequest for a
//! ClientHello whose first PSK is a single-use ticket issued to the same
//! address ([`Settings::with_early_data_without_cookie`]). Until the
//! client proves that it receives at that address, by a record under its
//! handshake keys (which derive from our ServerHello), such a connection
//! sends at most three times the bytes it received.

use alloc::vec::Vec;

use super::connection::{ClientConnection, ServerConnection};
use super::keys::RecordKeys;
use super::replay::ReplayWindow;
use super::state::{Dtls, HANDSHAKE_EPOCH, Incoming, ReadEpoch, Settings, WriteEpoch};
use super::wire::{self, RecordNumber};
use crate::crypto::tls13::OkmBlock;
use crate::enums::ContentType;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::message::MAX_PLAINTEXT_LEN;
use crate::tls13::Tls13CipherSuite;

/// The epoch of 0-RTT data (RFC 9147 §6.1).
pub(super) const EARLY_EPOCH: u64 = 1;

/// RFC 9147 §5.1: before the client's address is validated, a server that
/// skipped the cookie exchange sends at most three times what it received.
const AMPLIFICATION_FACTOR: u64 = 3;

/// Below this many bytes of allowance (plus the peer's CID) nothing is
/// sent: every ACK, alert or handshake fragment fits in it, so that
/// [`Dtls::wants_write`] and [`Dtls::write_datagram`] agree.
const MIN_ALLOWANCE: usize = 64;

/// The 0-RTT state of a connection and the bytes it exchanged.
#[derive(Default)]
pub(super) struct EarlyData {
    /// A client's epoch 1 keys, while it may send early data.
    write: Option<WriteEpoch>,
    /// A server's remaining `max_early_data_size`, once it accepted early
    /// data.
    read_left: Option<usize>,
    /// The server skipped the cookie exchange.
    cookie_skipped: bool,
    /// The server skipped the cookie exchange and the client's address is
    /// not validated yet: sending is limited.
    unvalidated: bool,
    /// UDP payload bytes received and sent.
    received: u64,
    sent: u64,
    /// Early data that shared the datagram an [`super::Acceptor`] created
    /// the connection from, kept for
    /// [`ServerConnection::take_acceptor_early_data`].
    held: Vec<Vec<u8>>,
}

impl EarlyData {
    pub(super) fn address_validated(&mut self) {
        self.unvalidated = false;
    }
}

impl Settings {
    /// Lets a server that requires cookies (the default) skip the cookie
    /// exchange for 0-RTT (RFC 9147 §5.1).
    ///
    /// A first ClientHello that offers early data, with a key share for
    /// the group the server selects and a resumption ticket as its first
    /// PSK, is then answered without a HelloRetryRequest when the ticket
    /// was issued over DTLS 1.3 to the same peer address (the opaque bytes
    /// the connection was created with) and the server takes it from its
    /// session cache. That needs `ServerConfig::ticketer` disabled, so that
    /// each ticket is single-use, and a nonzero
    /// `ServerConfig::max_early_data_size`. Other ClientHellos, and offers
    /// whose ticket is unknown, used up or bound to another address, still
    /// get a HelloRetryRequest with a cookie (and their early data is
    /// skipped).
    ///
    /// The cookie is skipped on these conditions alone, before the early
    /// data decision: an offer that qualifies resumes without the cookie
    /// exchange even when its early data is then rejected (the server
    /// selects a nonempty connection ID, or the ticket's age, cipher suite
    /// or ALPN protocol does not match), under the same amplification
    /// limit.
    ///
    /// Until the client's address is validated by a record under its
    /// handshake keys, such a connection sends at most three times the
    /// bytes it received from the client; `write_datagram` returns `false`
    /// meanwhile. Half-RTT data waits for the handshake flight: `send`
    /// refuses it while the flight, or a retransmission of it, is still to
    /// be written, and beyond the limit. A [`super::Acceptor`] returns such
    /// a connection as [`super::Accepted::Connection`] before the address
    /// is validated: the state it keeps is bounded by the single-use,
    /// address-bound ticket, and early data that shared the ClientHello's
    /// datagram waits in
    /// [`ServerConnection::take_acceptor_early_data`]. This setting has no
    /// effect on clients or on servers without the cookie exchange.
    ///
    /// The UDP adapters require cookies, so this setting is what lets them
    /// accept early data at all: without it a HelloRetryRequest rejects
    /// every 0-RTT offer. With it, the blocking `UdpServer` (with the `std`
    /// feature) reports accepted early data as `ServerEvent::EarlyData`
    /// before the handshake completes, and so do the server and the
    /// sessions of `browntls-tokio`; they keep such a connection as a
    /// pending handshake, under the amplification limit until the address
    /// is validated. Early data can be replayed: act on it only for
    /// requests that are safe to repeat.
    pub fn with_early_data_without_cookie(mut self) -> Self {
        self.early_data_without_cookie = true;
        self
    }
}

impl Dtls {
    /// See [`Settings::with_early_data_without_cookie`].
    pub(crate) fn early_data_without_cookie(&self) -> bool {
        self.settings.early_data_without_cookie
    }

    /// Whether early data can be read on this connection: records sent
    /// before our ServerHello cannot carry a connection ID we select.
    pub(crate) fn may_read_early_data(&self) -> bool {
        self.cid.receive_len() == 0
    }

    // ----------------------------------------------------------- client

    /// A client's keys for the 0-RTT data that follows its ClientHello.
    pub(crate) fn set_early_write_secret(
        &mut self,
        suite: &'static Tls13CipherSuite,
        secret: &OkmBlock,
    ) {
        let Some(keys) = RecordKeys::derive(suite, secret) else {
            self.broken = true;
            return;
        };
        self.early.write = Some(WriteEpoch {
            epoch: EARLY_EPOCH,
            keys: Some(keys),
            next_seq: 0,
        });
    }

    /// No more early data is sent: it was rejected, or the client's
    /// second flight is under way.
    pub(crate) fn discard_early_write(&mut self) {
        self.early.write = None;
    }

    /// The most early data one datagram carries, while some may be sent.
    fn max_early_data(&self) -> Option<usize> {
        let keys = self.early.write.as_ref()?.keys.as_ref()?;
        // Records sent before the ServerHello cannot carry a CID.
        let room = keys.content_room(self.settings.mtu, 0)?;
        Some(room.min(MAX_PLAINTEXT_LEN))
    }

    /// Seals `data` as one epoch 1 application data record, appended to
    /// `out` as a datagram of its own.
    fn seal_early_data(&mut self, out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
        let Some(room) = self.max_early_data() else {
            return Err(Error::EncryptError);
        };
        if data.len() > room {
            return Err(Error::General(alloc::format!(
                "{} bytes of early data do not fit one DTLS datagram",
                data.len()
            )));
        }
        let Some(WriteEpoch {
            keys: Some(keys),
            next_seq,
            ..
        }) = &mut self.early.write
        else {
            return Err(Error::EncryptError);
        };
        // 0-RTT keys cannot be updated (RFC 9846 §5.5).
        if *next_seq >= keys.confidentiality_limit() || *next_seq > wire::MAX_SEQ {
            return Err(Error::EncryptError);
        }
        let number = RecordNumber {
            epoch: EARLY_EPOCH,
            seq: *next_seq,
        };
        keys.seal(out, number, ContentType::ApplicationData, data, &[])?;
        *next_seq += 1;
        Ok(())
    }

    // ----------------------------------------------------------- server

    /// A server's keys for the client's 0-RTT data, installed only when it
    /// accepts early data.
    pub(crate) fn set_early_read_secret(
        &mut self,
        suite: &'static Tls13CipherSuite,
        secret: &OkmBlock,
    ) {
        let Some(keys) = RecordKeys::derive(suite, secret) else {
            self.broken = true;
            return;
        };
        if self.read.is_empty() {
            self.read.push(ReadEpoch {
                epoch: EARLY_EPOCH,
                keys,
                window: ReplayWindow::new(),
                failures: 0,
            });
        }
    }

    /// The server accepted early data: up to `max_size` bytes of it are
    /// read.
    pub(crate) fn accept_early_data(&mut self, max_size: usize) {
        self.early.read_left = Some(max_size);
    }

    /// Whether this server accepted early data.
    fn early_data_accepted(&self) -> bool {
        self.early.read_left.is_some()
    }

    /// Keeps the early data `ranges` of `datagram`, which created this
    /// connection through an [`super::Acceptor`] that cannot report them.
    /// Bounded by `max_early_data_size`.
    pub(super) fn hold_early_data(&mut self, datagram: &[u8], ranges: &[core::ops::Range<usize>]) {
        self.early.held.extend(
            ranges
                .iter()
                .filter_map(|range| datagram.get(range.clone()))
                .map(<[u8]>::to_vec),
        );
    }

    /// An authenticated epoch 1 record of the client, whose content is at
    /// `range` of the datagram: only application data within the
    /// announced `max_early_data_size` (RFC 9846 §4.3.10).
    pub(super) fn read_early_record(
        &mut self,
        typ: ContentType,
        range: core::ops::Range<usize>,
    ) -> Result<Incoming, Error> {
        if typ != ContentType::ApplicationData {
            return Err(Error::InappropriateMessage {
                expect_types: alloc::vec![ContentType::ApplicationData],
                got_type: typ,
            });
        }
        let Some(left) = &mut self.early.read_left else {
            return Ok(Incoming::Handled);
        };
        if range.len() > *left {
            return Err(PeerMisbehaved::TooMuchEarlyDataReceived.into());
        }
        *left -= range.len();
        Ok(Incoming::EarlyData(range))
    }

    /// Our sending keys of a new `epoch` are installed. Epoch 3 ends a
    /// client's 0-RTT: it sends its Finished.
    pub(super) fn end_early_write(&mut self, epoch: u64) {
        if epoch > HANDSHAKE_EPOCH {
            self.early.write = None;
        }
    }

    /// The peer's keys of a new `epoch` are installed. Epoch 3 ends 0-RTT
    /// on a server: it read the client's Finished, and reads no epoch 1
    /// record from now on (RFC 9147 §5.6).
    pub(super) fn end_early_read(&mut self, epoch: u64) {
        if epoch > HANDSHAKE_EPOCH {
            self.read.retain(|read| read.epoch != EARLY_EPOCH);
        }
    }

    // ---------------------------------------------------- amplification

    /// The server answers this ClientHello without the cookie exchange:
    /// until the client's address is validated, it sends at most three
    /// times what it received (RFC 9147 §5.1).
    pub(crate) fn skip_cookie(&mut self) {
        self.early.cookie_skipped = true;
        self.early.unvalidated = true;
    }

    /// Whether the server answered without the cookie exchange.
    pub(crate) fn skipped_cookie(&self) -> bool {
        self.early.cookie_skipped
    }

    pub(super) fn note_received_datagram(&mut self, len: usize) {
        self.early.received = self.early.received.saturating_add(len as u64);
    }

    pub(super) fn note_sent_datagram(&mut self, len: usize) {
        self.early.sent = self.early.sent.saturating_add(len as u64);
    }

    /// How many more bytes may be sent before the client's address is
    /// validated; `None` when that is not limited.
    pub(super) fn send_allowance(&self) -> Option<usize> {
        let early = &self.early;
        early.unvalidated.then(|| {
            let allowed = early.received.saturating_mul(AMPLIFICATION_FACTOR);
            usize::try_from(allowed.saturating_sub(early.sent)).unwrap_or(usize::MAX)
        })
    }

    /// The largest datagram to send now: the MTU, or less while the
    /// amplification limit holds.
    pub(super) fn datagram_limit(&self) -> usize {
        let mtu = self.output_mtu();
        self.send_allowance()
            .map_or(mtu, |allowed| allowed.min(mtu))
    }

    /// Whether the amplification limit leaves too little to send anything.
    pub(super) fn amplification_blocked(&self) -> bool {
        self.send_allowance()
            .is_some_and(|allowed| allowed < MIN_ALLOWANCE + self.cid.outbound().len())
    }

    /// Refuses a datagram of application data carrying `len` bytes while
    /// the amplification limit holds: until the handshake flight (or its
    /// retransmission) is written, so that half-RTT data cannot use up the
    /// allowance first, and beyond the allowance.
    pub(super) fn check_application_allowance(&self, len: usize) -> Result<(), Error> {
        let Some(allowed) = self.send_allowance() else {
            return Ok(());
        };
        if self.out.has_pending() {
            return Err(Error::General(
                "the DTLS client's address is not validated yet: \
                 application data waits for the handshake flight"
                    .into(),
            ));
        }
        match self.record_len(self.write_epoch(), len) {
            Some(record) if record <= allowed => Ok(()),
            _ => Err(Error::General(
                "the DTLS client's address is not validated yet: \
                 the amplification limit (RFC 9147 §5.1) holds this datagram"
                    .into(),
            )),
        }
    }
}

impl ClientConnection {
    /// Seals `data` as 0-RTT ("early") data, appended to `out` as one
    /// datagram of its own (RFC 9147 §6.1, epoch 1). Like
    /// [`super::ConnectionCommon::send`], early data is never fragmented,
    /// acknowledged nor retransmitted.
    ///
    /// Early data is possible when the configuration sets
    /// `enable_early_data` and the client resumes with a ticket that allows
    /// it (`max_early_data_size`), from the first ClientHello until the
    /// client's second flight: not after a HelloRetryRequest, a DTLS 1.2
    /// HelloVerifyRequest, a ServerHello that did not take the ticket, or
    /// EncryptedExtensions without `early_data`. Each call must fit
    /// [`Self::max_early_data`] and [`Self::early_data_bytes_left`];
    /// otherwise it fails and nothing is sent.
    ///
    /// Early data can be replayed by an attacker and carry only idempotent
    /// requests. It can also be lost like any datagram, or arrive before
    /// the ClientHello and be dropped. Check
    /// [`Self::is_early_data_accepted`] once the handshake completes, and
    /// send again what the server did not accept.
    pub fn send_early_data(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if let Err(err) = &self.inner.core.state {
            return Err(err.clone());
        }
        let data_state = &self.inner.core.data;
        if !data_state.early_data_writable() || self.inner.dtls().max_early_data().is_none() {
            return Err(Error::General("DTLS early data is not possible now".into()));
        }
        if data.len() > data_state.early_data_left() {
            return Err(Error::General(alloc::format!(
                "{} bytes of early data exceed what the server allows",
                data.len()
            )));
        }
        self.inner.dtls_mut().seal_early_data(out, data)?;
        self.inner.core.data.charge_early_data(data.len());
        Ok(())
    }

    /// The most early data one [`Self::send_early_data`] takes, while
    /// early data is possible.
    pub fn max_early_data(&self) -> Option<usize> {
        if !self.inner.core.data.early_data_writable() {
            return None;
        }
        self.inner.dtls().max_early_data()
    }

    /// How many more bytes of early data the server's
    /// `max_early_data_size` allows, while early data is possible.
    pub fn early_data_bytes_left(&self) -> usize {
        match self.max_early_data() {
            Some(_) => self.inner.core.data.early_data_left(),
            None => 0,
        }
    }

    /// The ALPN protocol from the ticket-issuing handshake or provisioned
    /// external PSK, if known: the protocol 0-RTT data is for, whatever
    /// this connection offers. Available even after early data is declined.
    pub fn early_data_alpn(&self) -> Option<&[u8]> {
        self.inner.core.data.early_data_alpn()
    }

    /// Whether the server accepted our early data. Meaningful once the
    /// server's EncryptedExtensions arrived, at the latest when the
    /// handshake completes; accepted data may still have been lost.
    pub fn is_early_data_accepted(&self) -> bool {
        self.inner.core.data.early_data_accepted()
    }
}

impl ServerConnection {
    /// Whether this server accepted the client's 0-RTT data, once its
    /// ClientHello was processed. Accepted early data is reported by
    /// [`super::Received::early_data`], apart from 1-RTT data, until the
    /// client's Finished arrives.
    pub fn is_early_data_accepted(&self) -> bool {
        self.inner.dtls().early_data_accepted()
    }

    /// The 0-RTT data that came in the same datagram as the ClientHello
    /// from which [`super::Acceptor::accept`] created this connection, one
    /// entry per record, in order. `accept` cannot report it through a
    /// [`super::Received`], so the connection keeps it (within
    /// `max_early_data_size`) until this call takes it; it is empty
    /// afterwards and on connections not created that way. Early data in
    /// later datagrams is reported by [`super::Received::early_data`].
    pub fn take_acceptor_early_data(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.inner.dtls_mut().early.held)
    }

    /// Whether this server answered the client without the cookie
    /// exchange ([`Settings::with_early_data_without_cookie`]).
    pub fn skipped_cookie_exchange(&self) -> bool {
        self.inner.dtls().skipped_cookie()
    }

    /// Whether the client's address is validated: always, except on a
    /// connection that skipped the cookie exchange, until a record under
    /// the client's handshake keys arrives. Until then the connection
    /// sends at most three times what it received (RFC 9147 §5.1).
    ///
    /// A connection kept for an accepted Encrypted Client Hello offer
    /// ([`super::Accepted::EchRetry`]) also reports `true`, although its
    /// address is verified only when the second ClientHello repeats the
    /// random cookie of its HelloRetryRequest; until then it sends only its
    /// HelloRetryRequest (again for each retransmitted first ClientHello)
    /// and at most a fatal alert.
    pub fn is_address_validated(&self) -> bool {
        self.inner.dtls().send_allowance().is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common_state::Side;

    #[test]
    fn the_allowance_is_three_times_what_was_received() {
        let mut dtls = Dtls::new(Side::Server, Settings::default());
        dtls.note_received_datagram(100);
        assert_eq!(dtls.send_allowance(), None);
        assert_eq!(dtls.datagram_limit(), dtls.mtu());
        dtls.skip_cookie();
        assert!(dtls.skipped_cookie());
        assert_eq!(dtls.send_allowance(), Some(300));
        assert_eq!(dtls.datagram_limit(), 300);
        dtls.note_sent_datagram(250);
        assert_eq!(dtls.send_allowance(), Some(50));
        assert!(dtls.amplification_blocked());
        assert!(dtls.check_application_allowance(100).is_err());
        assert!(dtls.check_application_allowance(10).is_ok());
        dtls.note_received_datagram(10);
        assert_eq!(dtls.send_allowance(), Some(80));
        assert!(!dtls.amplification_blocked());
        dtls.note_sent_datagram(1000);
        assert_eq!(dtls.send_allowance(), Some(0));
        dtls.early.address_validated();
        assert_eq!(dtls.send_allowance(), None);
        assert!(!dtls.amplification_blocked());
        assert!(dtls.skipped_cookie());
    }
}
