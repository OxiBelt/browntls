//! The TLS and DTLS Heartbeat extension (RFC 6520): keep-alive messages,
//! and the probes of DTLS path MTU discovery.
//!
//! Off by default. Set [`ClientConfig::heartbeat`] and
//! [`ServerConfig::heartbeat`] to the [`HeartbeatMode`] this endpoint
//! advertises: [`HeartbeatMode::PeerAllowedToSend`] lets the peer send
//! HeartbeatRequest messages, which are then answered automatically;
//! [`HeartbeatMode::PeerNotAllowedToSend`] only lets this endpoint send
//! them, and requests the peer sends anyway are dropped silently (RFC 6520
//! §2). Either way this endpoint may send requests when the peer allowed
//! it.
//!
//! The extension goes in the ClientHello and, when the client sent it and
//! the server is configured, in the TLS 1.2 ServerHello or the TLS 1.3
//! EncryptedExtensions. DTLS 1.2 and DTLS 1.3 negotiate it the same way.
//! It is never sent or answered over QUIC, which has no record layer. A
//! client that did not offer it refuses it with `unsupported_extension`;
//! a malformed extension, or one with an unknown mode, fails the handshake
//! with `illegal_parameter` (RFC 6520 §2) when this endpoint is configured.
//! An endpoint that is not configured treats the extension and heartbeat
//! records exactly as before: it ignores the client's offer, and a
//! heartbeat record is an `unexpected_message` (TLS, DTLS 1.3) or, over
//! DTLS 1.2, a record of an unknown type whose plain header ends the
//! reading of the rest of its datagram.
//!
//! # Messages
//!
//! Once negotiated, heartbeat records (content type 24, encrypted with
//! inner content type 24 in TLS 1.3 and DTLS 1.3) carry one
//! HeartbeatMessage each (RFC 6520 §4): a type, a payload of the sender's
//! choice and at least 16 bytes of random padding, at most 2^14 bytes in
//! all and never more than the peer's record size limit (RFC 8449) or our
//! `max_fragment_size`.
//!
//! What is received is checked before it is used, and anything wrong is
//! discarded silently, as RFC 6520 §4 requires: a message whose
//! `payload_length` leaves less than 16 bytes of padding in the record
//! (the check whose absence was Heartbleed), a message of an unknown
//! type, a message received during the handshake (§3), from an older
//! DTLS epoch (§3), after our `close_notify`, or a response that does not
//! carry the payload of our request in flight (§4).
//!
//! A request is answered with a response that copies its payload, with 16
//! fresh random bytes of padding: never larger than the request, so a
//! peer gains no amplification. A response that would not fit the records
//! we may send (the peer's own limit is smaller than its request) is not
//! sent. Answers count towards the key usage limits like any record.
//!
//! # Sending requests
//!
//! `send_heartbeat_request` on each connection type sends one request,
//! after the handshake, when the peer advertised
//! [`HeartbeatMode::PeerAllowedToSend`]. At most one request is in flight
//! (RFC 6520 §3): until its response arrives
//! ([`CommonState::take_heartbeat_response`]) another one is refused with
//! [`HeartbeatError::RequestInFlight`]. Over TLS the request stays in
//! flight until it is answered; an application that gets no answer in its
//! own time ends the connection (§3: TCP retransmits, the library does
//! not).
//!
//! Over DTLS the request is retransmitted with the DTLS retransmission
//! timer (RFC 6520 §3, RFC 9147 §5.8.2): it starts at the connection's
//! current retransmission timeout and doubles up to 60 seconds. After ten
//! transmissions without an answer, the threshold of the handshake, the
//! connection fails with [`HeartbeatError::Unanswered`]. A request whose
//! datagram is larger than the connection's datagram size
//! ([`crate::dtls::ConnectionCommon::mtu`]) is a path MTU probe (RFC 6520
//! §5.1, RFC 4821): it is sent at most three times (RFC 4821 `MAX_PROBES`)
//! and then abandoned without failing the connection, as the loss of an
//! oversized probe says something about the path, not about the peer. A
//! probe the transport refuses as too big
//! ([`crate::dtls::ConnectionCommon::datagram_too_big`]) is abandoned at
//! once; so is our answer to the peer's probe, which copies its payload
//! and may be as large, without changing the datagram size. The
//! application then reads the outcome of a probe from
//! [`CommonState::heartbeat_request_in_flight`] and
//! [`CommonState::take_heartbeat_response`], and raises the datagram size
//! with [`crate::dtls::ConnectionCommon::set_mtu`] once a probe was
//! answered.
//!
//! A probe measures the path only when the transport sets Don't Fragment
//! (IPv4) or forbids fragmentation (IPv6): otherwise the IP layer fragments
//! an oversized datagram, which then usually arrives, and the transport
//! seldom refuses one as too big. The UDP adapters of this crate set no
//! such socket option; an application that probes sets it on the socket
//! it hands them (`IP_MTU_DISCOVER` with `IP_PMTUDISC_DO`,
//! `IPV6_DONTFRAG` or the platform's equivalent).
//!
//! # Resource bounds
//!
//! A peer that floods requests makes this endpoint answer each one, but
//! the answers are bounded like the other records the peer calls for: a
//! buffered TLS connection stops reading once its queued control records
//! exceed the send buffer limit (64 KiB at most), an unbuffered connection
//! hands each answer to the caller before it reads the next record, and a
//! DTLS connection keeps a single answer, the latest, for its next
//! datagram. One request of ours and one matched response wait at most.
//!
//! [`ClientConfig::heartbeat`]: crate::ClientConfig::heartbeat
//! [`ServerConfig::heartbeat`]: crate::ServerConfig::heartbeat
//! [`CommonState::take_heartbeat_response`]: crate::CommonState::take_heartbeat_response
//! [`CommonState::heartbeat_request_in_flight`]: crate::CommonState::heartbeat_request_in_flight

use alloc::vec::Vec;
use core::fmt;

use crate::common_state::{CommonState, MAX_KEY_UPDATES};
use crate::crypto::SecureRandom;
use crate::enums::{ContentType, ProtocolVersion};
use crate::error::Error;
use crate::msgs::base::Payload;
use crate::msgs::message::PlainMessage;
use crate::record_layer::PreEncryptAction;

mod api;
#[cfg(all(test, feature = "std", feature = "native"))]
mod conn_tests;
pub(crate) mod handshake;
#[cfg(test)]
mod tests;

/// The least padding a HeartbeatMessage carries (RFC 6520 §4).
pub const MIN_PADDING: usize = 16;

/// The largest HeartbeatMessage (RFC 6520 §4): 2^14 bytes, the type,
/// length, payload and padding together.
pub const MAX_MESSAGE_LEN: usize = 16_384;

/// The type and `payload_length` fields of a HeartbeatMessage.
const HEADER_LEN: usize = 3;

/// `heartbeat_request` (RFC 6520 §3).
const REQUEST: u8 = 1;

/// `heartbeat_response` (RFC 6520 §3).
const RESPONSE: u8 = 2;

/// What an endpoint advertises in its heartbeat extension (RFC 6520 §2):
/// whether the peer may send it HeartbeatRequest messages.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatMode {
    /// `peer_allowed_to_send`: the peer may send requests, and this
    /// endpoint answers them.
    PeerAllowedToSend,
    /// `peer_not_allowed_to_send`: this endpoint only sends requests; the
    /// peer's requests are dropped silently.
    PeerNotAllowedToSend,
}

impl HeartbeatMode {
    /// The wire value.
    pub(crate) fn to_u8(self) -> u8 {
        match self {
            Self::PeerAllowedToSend => 1,
            Self::PeerNotAllowedToSend => 2,
        }
    }

    /// Reads an extension body: exactly one byte of a known mode.
    pub(crate) fn from_extension_body(body: &[u8]) -> Option<Self> {
        match body {
            [1] => Some(Self::PeerAllowedToSend),
            [2] => Some(Self::PeerNotAllowedToSend),
            _ => None,
        }
    }
}

/// Why a heartbeat request was not sent, or why a DTLS connection failed
/// for want of an answer.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatError {
    /// The handshake did not negotiate the heartbeat extension: one side
    /// is not configured for it, or the connection is a QUIC one.
    NotNegotiated,
    /// The peer advertised `peer_not_allowed_to_send` (RFC 6520 §2).
    PeerRefusesRequests,
    /// A request is still in flight (RFC 6520 §3).
    RequestInFlight,
    /// Less than [`MIN_PADDING`] bytes of padding were asked for.
    PaddingTooShort,
    /// The message would be larger than [`MAX_MESSAGE_LEN`], than the
    /// peer's record size limit or than our `max_fragment_size`.
    MessageTooLarge,
    /// The connection is closing: a `close_notify` was sent or received.
    Closed,
    /// DTLS only: the peer answered none of the transmissions of a request
    /// (RFC 6520 §3). The connection failed.
    Unanswered,
}

impl fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotNegotiated => "the heartbeat extension was not negotiated",
            Self::PeerRefusesRequests => "the peer does not accept heartbeat requests",
            Self::RequestInFlight => "a heartbeat request is already in flight",
            Self::PaddingTooShort => "heartbeat padding is shorter than 16 bytes",
            Self::MessageTooLarge => "the heartbeat message does not fit one record",
            Self::Closed => "the connection is closing",
            Self::Unanswered => "the peer answered no heartbeat request",
        })
    }
}

impl From<HeartbeatError> for Error {
    fn from(e: HeartbeatError) -> Self {
        Self::Heartbeat(e)
    }
}

/// A HeartbeatMessage received, checked (RFC 6520 §4).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Message<'a> {
    Request(&'a [u8]),
    Response(&'a [u8]),
}

impl<'a> Message<'a> {
    /// Reads a whole record. `None` for anything to discard silently: an
    /// unknown type, a record too short for the header, and a
    /// `payload_length` that leaves less than [`MIN_PADDING`] bytes of
    /// padding in the record.
    pub(crate) fn read(record: &'a [u8]) -> Option<Self> {
        let [typ, len_hi, len_lo, rest @ ..] = record else {
            return None;
        };
        let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        // Heartbleed: the payload must lie within the record, followed by
        // the padding.
        if rest.len() < len.checked_add(MIN_PADDING)? {
            return None;
        }
        let payload = &rest[..len];
        match *typ {
            REQUEST => Some(Self::Request(payload)),
            RESPONSE => Some(Self::Response(payload)),
            _ => None,
        }
    }
}

/// Encodes a HeartbeatMessage of type `typ` with `padding` random bytes.
fn encode(
    typ: u8,
    payload: &[u8],
    padding: usize,
    random: &dyn SecureRandom,
) -> Result<Vec<u8>, Error> {
    let len = u16::try_from(payload.len()).map_err(|_| HeartbeatError::MessageTooLarge)?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len() + padding);
    out.push(typ);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    let start = out.len();
    out.resize(start + padding, 0);
    random
        .fill(&mut out[start..])
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(out)
}

/// The length of a message with `payload_len` bytes of payload and
/// `padding` of padding, if it can be expressed.
pub(crate) fn message_len(payload_len: usize, padding: usize) -> Option<usize> {
    HEADER_LEN.checked_add(payload_len)?.checked_add(padding)
}

/// Our request in flight (RFC 6520 §3).
pub(crate) struct InFlight {
    /// The payload a matching response carries.
    pub(crate) payload: Vec<u8>,
    /// The encoded message, which DTLS retransmits as it is.
    pub(crate) message: Vec<u8>,
}

/// The negotiated heartbeat state of a connection
/// ([`CommonState::heartbeat`]).
pub(crate) struct Heartbeat {
    /// What we advertised.
    pub(crate) local: HeartbeatMode,
    /// What the peer advertised.
    pub(crate) peer: HeartbeatMode,
    random: &'static dyn SecureRandom,
    pub(crate) in_flight: Option<InFlight>,
    /// The payload of the latest matched response, for the application.
    pub(crate) response: Option<Vec<u8>>,
    /// DTLS only: what waits for the next datagrams, and the timer.
    pub(crate) dtls: crate::dtls::HeartbeatOutput,
}

impl Heartbeat {
    pub(crate) fn new(
        local: HeartbeatMode,
        peer: HeartbeatMode,
        random: &'static dyn SecureRandom,
    ) -> Self {
        Self {
            local,
            peer,
            random,
            in_flight: None,
            response: None,
            dtls: Default::default(),
        }
    }

    /// Takes a received message and returns the response to send, if
    /// any, which must fit `max_len` bytes. `None` when there is nothing
    /// to send: the message was discarded (see the
    /// [module documentation](self)), or it was the response to our
    /// request.
    pub(crate) fn receive(
        &mut self,
        record: &[u8],
        handshaking: bool,
        max_len: usize,
    ) -> Option<Vec<u8>> {
        if handshaking {
            return None;
        }
        match Message::read(record)? {
            Message::Request(payload) => {
                if self.local != HeartbeatMode::PeerAllowedToSend {
                    return None;
                }
                if message_len(payload.len(), MIN_PADDING)? > max_len {
                    return None;
                }
                encode(RESPONSE, payload, MIN_PADDING, self.random).ok()
            }
            Message::Response(payload) => {
                if self
                    .in_flight
                    .as_ref()
                    .is_some_and(|req| req.payload == payload)
                {
                    self.in_flight = None;
                    self.dtls.stop();
                    self.response = Some(payload.to_vec());
                }
                None
            }
        }
    }

    /// Checks and encodes a request of ours, which goes in flight.
    pub(crate) fn request(
        &mut self,
        payload: &[u8],
        padding: usize,
        max_len: usize,
    ) -> Result<&InFlight, Error> {
        if self.peer != HeartbeatMode::PeerAllowedToSend {
            return Err(HeartbeatError::PeerRefusesRequests.into());
        }
        if self.in_flight.is_some() {
            return Err(HeartbeatError::RequestInFlight.into());
        }
        if padding < MIN_PADDING {
            return Err(HeartbeatError::PaddingTooShort.into());
        }
        if message_len(payload.len(), padding).is_none_or(|len| len > max_len) {
            return Err(HeartbeatError::MessageTooLarge.into());
        }
        let message = encode(REQUEST, payload, padding, self.random)?;
        Ok(self.in_flight.insert(InFlight {
            payload: payload.to_vec(),
            message,
        }))
    }
}

impl fmt::Debug for Heartbeat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Heartbeat")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .field("in_flight", &self.in_flight.is_some())
            .finish_non_exhaustive()
    }
}

impl CommonState {
    /// The largest HeartbeatMessage we may send over TLS: one record.
    pub(crate) fn heartbeat_max_len(&self) -> usize {
        self.max_fragment_len().min(MAX_MESSAGE_LEN)
    }

    /// TLS (and kernel offload): handles a heartbeat record, when the
    /// extension was negotiated. Returns `false`, leaving the record to the
    /// usual handling (an `unexpected_message`), when it was not.
    pub(crate) fn receive_heartbeat(&mut self, record: &[u8]) -> bool {
        let handshaking = self.is_handshaking() || self.has_sent_close_notify();
        let max_len = self.heartbeat_max_len();
        let Some(heartbeat) = self.heartbeat.as_deref_mut() else {
            return false;
        };
        if let Some(response) = heartbeat.receive(record, handshaking, max_len) {
            self.send_heartbeat_record(response);
        }
        true
    }

    /// TLS: sends `message` in one encrypted record, within the key usage
    /// limits like application data: when they call for new keys, TLS 1.3
    /// refreshes them after this record and TLS 1.2 closes instead of
    /// sending. Returns whether the record was queued.
    pub(crate) fn send_heartbeat_record(&mut self, message: Vec<u8>) -> bool {
        match self.record_layer.pre_encrypt_action(1) {
            PreEncryptAction::Nothing => {}
            PreEncryptAction::RefreshOrClose if self.is_tls13() => {
                self.refresh_traffic_keys_pending = true;
            }
            PreEncryptAction::RefreshOrClose => {
                self.send_close_notify();
                return false;
            }
            PreEncryptAction::Refuse => {
                // As application data: TLS 1.3 waits for the key refresh,
                // unless no refresh is possible any more (RFC 9846 §4.7.3).
                if self.is_tls13() && self.sent_key_updates < MAX_KEY_UPDATES {
                    self.refresh_traffic_keys_pending = true;
                } else {
                    self.send_close_notify();
                }
                return false;
            }
        }
        self.send_msg_encrypt(PlainMessage {
            typ: ContentType::Heartbeat,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(message),
        });
        true
    }

    /// Checks that a request of ours may go now, and returns the state.
    pub(crate) fn heartbeat_for_request(&mut self) -> Result<&mut Heartbeat, Error> {
        if self.is_handshaking() {
            return Err(Error::HandshakeNotComplete);
        }
        if self.has_sent_close_notify() || self.has_received_close_notify {
            return Err(HeartbeatError::Closed.into());
        }
        self.heartbeat
            .as_deref_mut()
            .ok_or_else(|| HeartbeatError::NotNegotiated.into())
    }
}
