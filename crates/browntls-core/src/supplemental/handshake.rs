//! The SupplementalData message in the TLS 1.2 full handshake (RFC 4680
//! §3): what each side agreed to receive, the receiving hook of the first
//! state after the server's ServerHello and after its ServerHelloDone, and
//! sending.

use alloc::vec::Vec;

use super::codec::{SupplementalData, SupplementalDataEntry, SupplementalDataType};
use crate::common_state::CommonState;
use crate::enums::{AlertDescription, ProtocolVersion};
use crate::error::{Error, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
use crate::msgs::message::{Message, MessagePayload};

/// A supplemental data type the peer may send, and whether it must.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Expected {
    pub(crate) typ: SupplementalDataType,
    pub(crate) required: bool,
}

/// What one side of a TLS 1.2 connection agreed on about supplemental
/// data, and what it received.
#[derive(Debug, Default)]
pub(crate) struct SupplementalState {
    /// The types the peer may send in its SupplementalData message. Emptied
    /// when the message, or the message in its place, has been processed:
    /// a second SupplementalData message is then unexpected.
    pub(crate) expected: Vec<Expected>,
    /// The full handshake negotiated a supplemental data type in either
    /// direction. Its session is not resumable: an abbreviated handshake
    /// carries no SupplementalData, and must not offer the application
    /// other data than the original handshake did (RFC 5878 §2).
    pub(crate) negotiated: bool,
    /// RFC 4681.
    pub(crate) user_mapping: super::user_mapping::UserMappingState,
    /// RFC 5878.
    pub(crate) authz: super::authz::AuthzState,
}

impl SupplementalState {
    /// Whether the session of this connection may be resumed later.
    pub(crate) fn allows_resumption(&self) -> bool {
        !self.negotiated
    }
}

/// The alert and error for a message that should have been in the peer's
/// SupplementalData, or a message in place of it.
type Failure = (AlertDescription, Error);

/// Handles `m` in the first state after where the peer's SupplementalData
/// message may come. Returns `true` when `m` was that message: it has been
/// checked, its data kept in `state`, and it has been added to the
/// transcript; the caller stays in its state. Returns `false` for any
/// other message, after checking that nothing required was missing.
pub(crate) fn intercept(
    common: &mut CommonState,
    state: &mut SupplementalState,
    m: &Message<'_>,
    transcript: &mut HandshakeHash,
) -> Result<bool, Error> {
    if state.expected.is_empty() {
        // Nothing agreed: a SupplementalData message is unexpected and the
        // caller's state refuses it as such (RFC 4680 §2).
        return Ok(false);
    }
    let expected = core::mem::take(&mut state.expected);
    let body = match &m.payload {
        MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::SupplementalData(body)),
            ..
        } => body.bytes(),
        _ => {
            check_complete(&expected, &[])
                .map_err(|(desc, err)| common.send_fatal_alert(desc, err))?;
            return Ok(false);
        }
    };
    receive(state, &expected, body).map_err(|(desc, err)| common.send_fatal_alert(desc, err))?;
    transcript.add_message(m);
    Ok(true)
}

/// Decodes and checks a SupplementalData body against `expected`, keeping
/// what it carries in `state`.
pub(crate) fn receive(
    state: &mut SupplementalState,
    expected: &[Expected],
    body: &[u8],
) -> Result<(), Failure> {
    let data = SupplementalData::read_bytes(body)
        .map_err(|err| (AlertDescription::DecodeError, Error::InvalidMessage(err)))?;
    let mut seen = Vec::with_capacity(data.0.len());
    for entry in &data.0 {
        // RFC 4680 §2: every type needs an explicit agreement in the hello
        // extensions; data of any other is as unexpected as the message.
        if !expected.iter().any(|e| e.typ == entry.typ) {
            return Err((
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::UnnegotiatedSupplementalDataType.into(),
            ));
        }
        if seen.contains(&entry.typ) {
            return Err((
                AlertDescription::IllegalParameter,
                PeerMisbehaved::DuplicateSupplementalDataType.into(),
            ));
        }
        seen.push(entry.typ);
        receive_entry(state, entry)?;
    }
    check_complete(expected, &seen)
}

/// Processes one entry of a negotiated type.
fn receive_entry(
    state: &mut SupplementalState,
    entry: &SupplementalDataEntry,
) -> Result<(), Failure> {
    match entry.typ {
        // RFC 4681 §3: only a server that agreed expects it.
        SupplementalDataType::UserMappingData => {
            state.user_mapping.received =
                super::user_mapping::read_list(&entry.data).map_err(user_mapping_failure)?;
            Ok(())
        }
        // RFC 5878 §3: the formats agreed for the peer's direction.
        SupplementalDataType::AuthzData => {
            state.authz.received = super::authz::read_data(&entry.data, &state.authz.receive)
                .map_err(authz_failure)?;
            Ok(())
        }
        // Never agreed on, so `receive` never gets here.
        SupplementalDataType::Unknown(_) => Err((
            AlertDescription::UnexpectedMessage,
            PeerMisbehaved::UnnegotiatedSupplementalDataType.into(),
        )),
    }
}

/// The alert for a malformed `UserMappingDataList`: `decode_error` for its
/// framing, `illegal_parameter` for a hint that breaks RFC 4681 §6.
pub(crate) fn user_mapping_failure(err: super::user_mapping::ReceiveError) -> Failure {
    match err {
        super::user_mapping::ReceiveError::Decode(err) => {
            (AlertDescription::DecodeError, Error::InvalidMessage(err))
        }
        super::user_mapping::ReceiveError::Illegal(_) => (
            AlertDescription::IllegalParameter,
            PeerMisbehaved::InvalidUserMappingData.into(),
        ),
    }
}

/// The alert for RFC 5878 data (RFC 5878 §4): `certificate_unknown` for
/// an `AuthorizationData` that does not parse, `unsupported_certificate`
/// for an entry of a format not agreed on. In a ServerHello answer, a
/// malformed list is `decode_error` and an unoffered format
/// `illegal_parameter`: see [`authz_answer_failure`].
pub(crate) fn authz_failure(err: super::authz::AuthzReceiveError) -> Failure {
    use super::authz::AuthzReceiveError;
    match err {
        AuthzReceiveError::Decode(_) | AuthzReceiveError::Illegal(_) => (
            AlertDescription::CertificateUnknown,
            PeerMisbehaved::InvalidAuthorizationData.into(),
        ),
        AuthzReceiveError::Unnegotiated(_) => (
            AlertDescription::UnsupportedCertificate,
            PeerMisbehaved::UnnegotiatedAuthzDataFormat.into(),
        ),
    }
}

/// The alert for an `authz_format_list` in a hello message: `decode_error`
/// for its framing, `illegal_parameter` for a format the client did not
/// offer.
pub(crate) fn authz_answer_failure(err: super::authz::AuthzReceiveError) -> Failure {
    use super::authz::AuthzReceiveError;
    match err {
        AuthzReceiveError::Decode(err) => {
            (AlertDescription::DecodeError, Error::InvalidMessage(err))
        }
        AuthzReceiveError::Illegal(_) | AuthzReceiveError::Unnegotiated(_) => (
            AlertDescription::IllegalParameter,
            PeerMisbehaved::SelectedUnofferedAuthzDataFormat.into(),
        ),
    }
}

/// Checks that every required type is among `received`.
fn check_complete(expected: &[Expected], received: &[SupplementalDataType]) -> Result<(), Failure> {
    match expected
        .iter()
        .find(|e| e.required && !received.contains(&e.typ))
    {
        Some(missing) => Err(missing_failure(missing.typ)),
        None => Ok(()),
    }
}

/// The alert for a required type the peer did not send.
fn missing_failure(typ: SupplementalDataType) -> Failure {
    match typ {
        // RFC 5878 §4: agreed on, but no AuthorizationData provided.
        SupplementalDataType::AuthzData => (
            AlertDescription::BadCertificate,
            PeerMisbehaved::MissingAuthorizationData.into(),
        ),
        // Never required.
        SupplementalDataType::UserMappingData | SupplementalDataType::Unknown(_) => (
            AlertDescription::HandshakeFailure,
            Error::General(alloc::format!("missing supplemental data {typ:?}")),
        ),
    }
}

/// Sends a SupplementalData message with `entries`, unless there are none
/// (RFC 4680 §2: a SupplementalData message is never empty).
pub(crate) fn emit(
    common: &mut CommonState,
    transcript: &mut HandshakeHash,
    entries: Vec<SupplementalDataEntry>,
) {
    if entries.is_empty() {
        return;
    }
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::SupplementalData(Payload::new(
                SupplementalData(entries).get_encoding(),
            )),
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
}
