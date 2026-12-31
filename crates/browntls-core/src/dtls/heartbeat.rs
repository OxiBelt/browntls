//! Heartbeats (RFC 6520) over DTLS: requests retransmitted with the DTLS
//! timer (§3), path MTU probes (§5.1), and the single answer kept for the
//! next datagram. See [`crate::heartbeat`].
//!
//! Each heartbeat record goes out as a datagram of its own, from
//! [`ConnectionCommon::write_datagram`] once everything else queued has
//! gone, protected like application data under the current sending epoch
//! and counted against the same key usage limits.

use alloc::vec::Vec;
use core::time::Duration;

use super::connection::{ConnectionCommon, dtls_of};
use super::flight::MAX_RETRANSMISSIONS;
use super::state::{APPLICATION_EPOCH, Dtls, MAX_MTU};
use crate::conn::SideData;
use crate::enums::ContentType;
use crate::error::Error;
use crate::heartbeat::{HeartbeatError, MAX_MESSAGE_LEN, message_len};
use crate::log::debug;

#[cfg(all(test, feature = "native"))]
mod tests;

/// How many times a request is sent before the connection fails: as many
/// as a handshake flight (RFC 6520 §3).
const MAX_TRANSMISSIONS: u32 = 1 + MAX_RETRANSMISSIONS;

/// How many times a path MTU probe is sent before it is abandoned
/// (RFC 4821 §7.2, `MAX_PROBES`).
const MAX_PROBES: u32 = 3;

/// The longest retransmission timeout (RFC 9147 §5.8.2).
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// What waits for the next datagrams, and the retransmission timer of our
/// request in flight.
#[derive(Debug, Default)]
pub(crate) struct HeartbeatOutput {
    /// Our answer to the peer's latest request. A newer request replaces
    /// an answer not sent yet: one answer is kept at most.
    response: Option<Vec<u8>>,
    /// The request in flight is to be (re)transmitted.
    request_due: bool,
    /// When the request in flight is retransmitted or given up.
    deadline: Option<Duration>,
    timeout: Duration,
    transmissions: u32,
    /// The request is a path MTU probe: larger than the datagram size.
    probe: bool,
    /// The kind and length of the latest heartbeat datagram written, to
    /// tell which one the transport refuses as too big.
    last_written: Option<(Written, usize)>,
}

/// What a heartbeat datagram carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Written {
    /// Our request.
    Request,
    /// Our answer to the peer's request, which may itself be a probe.
    Response,
}

impl HeartbeatOutput {
    /// The request is no longer in flight: answered, or given up.
    pub(crate) fn stop(&mut self) {
        self.request_due = false;
        self.deadline = None;
        self.transmissions = 0;
        self.probe = false;
    }
}

impl Dtls {
    /// The largest HeartbeatMessage one record of the current sending
    /// epoch carries: within the peer's record size limit, not the
    /// datagram size, so that a request may probe a larger path MTU.
    fn heartbeat_max_len(&self) -> usize {
        self.outbound_content_limit(self.write_epoch())
            .min(MAX_MESSAGE_LEN)
    }
}

impl<Data: SideData> ConnectionCommon<Data> {
    /// Sends a HeartbeatRequest (RFC 6520 §3): `payload` followed by
    /// `padding` random bytes (at least 16). It goes out from the next
    /// [`Self::write_datagram`], as a datagram of its own, and is
    /// retransmitted on the DTLS timer ([`Self::next_timeout`],
    /// [`Self::handle_timeout`]) until its response arrives through
    /// [`Self::read_datagram`]; then
    /// [`CommonState::take_heartbeat_response`](crate::CommonState::take_heartbeat_response)
    /// returns that response's payload. After ten transmissions without an
    /// answer the connection fails with
    /// [`HeartbeatError::Unanswered`].
    ///
    /// The message may be larger than [`Self::mtu`], up to the peer's
    /// record size limit: such a request is a path MTU probe (RFC 6520
    /// §5.1). A probe is sent at most three times and then abandoned
    /// without failing the connection, or at once when the transport
    /// refuses it as too big ([`Self::datagram_too_big`]). Probing is
    /// meaningful only over a transport that sets Don't Fragment; see
    /// [`crate::heartbeat`].
    ///
    /// Fails, queueing nothing, before the handshake completed
    /// ([`Error::HandshakeNotComplete`]), and with an [`Error::Heartbeat`]
    /// when the extension was not negotiated, the peer does not accept
    /// requests, a request is in flight, the padding is too short, the
    /// message does not fit one record, or the connection is closing.
    pub fn send_heartbeat_request(&mut self, payload: &[u8], padding: usize) -> Result<(), Error> {
        if let Err(err) = &self.core.state {
            return Err(err.clone());
        }
        let dtls = self.dtls();
        let max_len = dtls.heartbeat_max_len();
        let timeout = dtls.out.timeout();
        let probe = message_len(payload.len(), padding)
            .and_then(|len| dtls.record_len(dtls.write_epoch(), len))
            .is_none_or(|len| len > dtls.mtu());
        let heartbeat = self.core.common_state.heartbeat_for_request()?;
        heartbeat.request(payload, padding, max_len)?;
        heartbeat.dtls = HeartbeatOutput {
            response: heartbeat.dtls.response.take(),
            request_due: true,
            deadline: None,
            timeout,
            transmissions: 0,
            probe,
            last_written: heartbeat.dtls.last_written,
        };
        Ok(())
    }

    /// Takes a heartbeat record the DTLS layer delivered (negotiated, in
    /// the current application epoch).
    pub(super) fn receive_heartbeat(&mut self, record: &[u8]) {
        let common = &mut self.core.common_state;
        let handshaking = common.is_handshaking() || common.has_sent_close_notify();
        let max_len = dtls_of(common).heartbeat_max_len();
        if let Some(heartbeat) = common.heartbeat.as_deref_mut()
            && let Some(response) = heartbeat.receive(record, handshaking, max_len)
        {
            heartbeat.dtls.response = Some(response);
        }
    }

    /// Whether a heartbeat record waits for [`Self::write_datagram`].
    pub(super) fn heartbeat_wants_write(&self) -> bool {
        self.core
            .common_state
            .heartbeat
            .as_ref()
            .is_some_and(|heartbeat| {
                heartbeat.dtls.response.is_some() || heartbeat.dtls.request_due
            })
    }

    /// When the request in flight is next retransmitted or given up.
    pub(super) fn heartbeat_deadline(&self) -> Option<Duration> {
        self.core
            .common_state
            .heartbeat
            .as_ref()
            .and_then(|heartbeat| heartbeat.dtls.deadline)
    }

    /// Appends one datagram with a heartbeat record, if one waits: our
    /// answer first, then our request. Nothing goes out after either side
    /// closed or after a failure.
    pub(super) fn write_heartbeat(&mut self, out: &mut Vec<u8>, now: Duration) -> bool {
        let failed = self.core.state.is_err();
        let common = &mut self.core.common_state;
        let closed = common.has_sent_close_notify() || common.has_received_close_notify;
        let Some(heartbeat) = common.heartbeat.as_deref_mut() else {
            return false;
        };
        if failed || closed {
            heartbeat.dtls.response = None;
            heartbeat.dtls.stop();
            heartbeat.in_flight = None;
            return false;
        }
        let (written, message) = if let Some(response) = heartbeat.dtls.response.take() {
            (Written::Response, response)
        } else if let Some(in_flight) = heartbeat.in_flight.as_ref()
            && heartbeat.dtls.request_due
        {
            let schedule = &mut heartbeat.dtls;
            schedule.request_due = false;
            schedule.transmissions += 1;
            schedule.deadline = Some(now.saturating_add(schedule.timeout));
            (Written::Request, in_flight.message.clone())
        } else {
            return false;
        };
        let Some(dtls) = common.dtls.as_deref_mut() else {
            return false;
        };
        let start = out.len();
        match dtls.seal_application_record_within(out, ContentType::Heartbeat, &message, MAX_MTU) {
            Ok(refresh) => {
                let len = out.len() - start;
                heartbeat.dtls.last_written = Some((written, len));
                dtls.note_sent_datagram(len);
                if refresh {
                    common.dtls_keys_running_out();
                }
                true
            }
            Err(err) => {
                // Out of keys: the record is lost, as on the path; the
                // timer retransmits a request.
                debug!("DTLS heartbeat record not sealed: {:?}", err);
                out.truncate(start);
                false
            }
        }
    }

    /// The retransmission timer of the request in flight (RFC 6520 §3):
    /// another transmission with the timeout doubled, or the end. An
    /// unanswered probe is abandoned; any other request fails the
    /// connection.
    ///
    /// Once the connection failed or either side closed, nothing more is
    /// sent: the request is dropped, never failing a closing connection.
    pub(super) fn heartbeat_timeout(&mut self, now: Duration) -> Result<(), Error> {
        let failed = self.core.state.is_err();
        let common = &mut self.core.common_state;
        let closed = common.has_sent_close_notify() || common.has_received_close_notify;
        let Some(heartbeat) = common.heartbeat.as_deref_mut() else {
            return Ok(());
        };
        if failed || closed {
            heartbeat.dtls.response = None;
            heartbeat.dtls.stop();
            heartbeat.in_flight = None;
            return Ok(());
        }
        let schedule = &mut heartbeat.dtls;
        if schedule.deadline.is_none_or(|deadline| deadline > now) {
            return Ok(());
        }
        schedule.deadline = None;
        let probe = schedule.probe;
        let limit = if probe { MAX_PROBES } else { MAX_TRANSMISSIONS };
        if schedule.transmissions >= limit {
            schedule.stop();
            heartbeat.in_flight = None;
            if probe {
                debug!("DTLS path MTU probe went unanswered");
                return Ok(());
            }
            return Err(self.fail(HeartbeatError::Unanswered.into()));
        }
        schedule.timeout = schedule.timeout.saturating_mul(2).min(MAX_TIMEOUT);
        schedule.request_due = true;
        Ok(())
    }

    /// Whether the latest heartbeat datagram written was `len` bytes long:
    /// a refused datagram of that length is taken to be it.
    pub(super) fn wrote_heartbeat_of(&self, len: usize) -> bool {
        let heartbeat = self.core.common_state.heartbeat.as_deref();
        heartbeat.is_some_and(|heartbeat| {
            heartbeat
                .dtls
                .last_written
                .is_some_and(|(_, written)| written == len)
        })
    }

    /// The transport refused the latest heartbeat datagram, `len` bytes
    /// long and larger than [`Self::mtu`]: our probe, or our answer to the
    /// peer's probe. The datagram is lost and the size is left alone; our
    /// request, if it was that, is abandoned.
    pub(super) fn abandon_refused_heartbeat(&mut self, len: usize) {
        let Some(heartbeat) = self.core.common_state.heartbeat.as_deref_mut() else {
            return;
        };
        if heartbeat.dtls.last_written == Some((Written::Request, len))
            && heartbeat.in_flight.is_some()
        {
            debug!("DTLS path MTU probe refused as too big");
            heartbeat.dtls.stop();
            heartbeat.in_flight = None;
        }
    }
}

impl Dtls {
    /// Whether a heartbeat record of `epoch` is read: only in the newest
    /// application epoch (RFC 6520 §3 discards older ones). This drops a
    /// response sent before the peer's KeyUpdate too: the request's
    /// retransmission, answered in the new epoch, recovers it.
    pub(super) fn reads_heartbeat(&self, epoch: u64, latest: bool) -> bool {
        self.heartbeat && latest && epoch >= APPLICATION_EPOCH
    }
}
