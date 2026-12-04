//! Per-connection OpenPGP state, and the record reader's hook: a TLS 1.2
//! Certificate message is not a certificate list once OpenPGP is
//! negotiated (RFC 6091 §3.3).

use alloc::boxed::Box;

use super::OpenPgpPeer;
use crate::enums::{HandshakeType, ProtocolVersion};
use crate::error::InvalidMessage;
use crate::msgs::base::Payload;
use crate::msgs::codec::{Codec, Reader, u24};
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload, MAX_HANDSHAKE_SIZE};

/// What this connection negotiated and learnt; present only when the
/// `cert_type` exchange selected OpenPGP.
#[derive(Debug, Default)]
pub(crate) struct OpenPgpState {
    /// The peer's certificate, validated and accepted by the verifier, but
    /// its handshake signature not yet verified.
    pub(crate) pending: Option<OpenPgpPeer>,
    /// The authenticated peer.
    pub(crate) peer: Option<OpenPgpPeer>,
}

impl OpenPgpState {
    pub(crate) fn negotiated() -> Option<Box<Self>> {
        Some(Box::default())
    }
}

/// Reads one complete handshake message when OpenPGP certificates are
/// expected: a TLS 1.2 Certificate message is kept as an opaque body for
/// the state machine to decode. `None` leaves every other message, and
/// every message when OpenPGP is not negotiated, to the usual reader.
pub(crate) fn read_handshake<'a>(
    bytes: &'a [u8],
    vers: ProtocolVersion,
    state: Option<&OpenPgpState>,
) -> Option<Result<HandshakeMessagePayload<'a>, InvalidMessage>> {
    if state.is_none() || vers != ProtocolVersion::TLSv1_2 {
        return None;
    }
    let mut r = Reader::init(bytes);
    if HandshakeType::read(&mut r).ok()? != HandshakeType::Certificate {
        return None;
    }
    Some((|| {
        let len = u24::read(&mut r)?.0;
        if len > MAX_HANDSHAKE_SIZE {
            return Err(InvalidMessage::HandshakePayloadTooLarge);
        }
        let mut sub = r.sub(len as usize)?;
        Ok(HandshakeMessagePayload(HandshakePayload::Unknown((
            HandshakeType::Certificate,
            Payload::Borrowed(sub.rest()),
        ))))
    })())
}
