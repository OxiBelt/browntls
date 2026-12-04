//! Which certificate status request a TLS 1.2 server answers, and its
//! CertificateStatus message: `status_request` (RFC 6066 §8) or
//! `status_request_v2` (RFC 6961 §2.2).
//!
//! RFC 6961 does not rank the two extensions. When the client sent both,
//! this server answers `status_request_v2` if it has a response for one of
//! the client's status types there (taken in the client's order of
//! preference), and `status_request` otherwise. It acknowledges exactly one
//! of them, so the CertificateStatus it sends "corresponds" to an
//! extension in its ServerHello, as §2.2 requires.

use alloc::vec::Vec;

use super::super::server_conn::ServerConfig;
use crate::common_state::CommonState;
use crate::enums::{AlertDescription, CertificateType, ProtocolVersion};
use crate::error::Error;
use crate::hash_hs::HandshakeHash;
use crate::msgs::base::Payload;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::CertificateStatusType;
use crate::msgs::handshake::{
    CertificateStatus, CertificateStatusRequestListV2, ClientHelloPayload, HandshakeMessagePayload,
    HandshakePayload, MAX_HANDSHAKE_SIZE, OcspResponseList,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::sign::CertifiedKey;

/// The certificate status this handshake sends, if any.
pub(super) enum CertStatusAnswer<'a> {
    None,
    /// `status_request` acknowledged; the end entity's response.
    V1(&'a [u8]),
    /// `status_request_v2` acknowledged; an `ocsp` CertificateStatus.
    V2Ocsp(&'a [u8]),
    /// `status_request_v2` acknowledged; an `ocsp_multi` CertificateStatus.
    V2Multi(OcspResponseList<'a>),
}

impl<'a> CertStatusAnswer<'a> {
    /// Decides the answer for a full handshake with `key`. Fails with
    /// `decode_error` for a malformed `status_request_v2`, which is parsed
    /// only when [`ServerConfig::enable_status_request_v2`] is on.
    pub(super) fn choose(
        common: &mut CommonState,
        config: &ServerConfig,
        client_hello: &ClientHelloPayload,
        key: &'a CertifiedKey,
        server_cert_type: Option<CertificateType>,
    ) -> Result<Self, Error> {
        if let Some(answer) = v2(common, config, client_hello, key, server_cert_type)? {
            return Ok(answer);
        }
        Ok(match client_hello.extensions.certificate_status_request {
            Some(_) => key.ocsp_for(0).map_or(Self::None, Self::V1),
            None => Self::None,
        })
    }

    pub(super) fn status_request_ack(&self) -> Option<()> {
        matches!(self, Self::V1(_)).then_some(())
    }

    /// RFC 6961 §2.2: an empty `status_request_v2` in the ServerHello.
    pub(super) fn status_request_v2_ack(&self) -> Option<Payload<'static>> {
        matches!(self, Self::V2Ocsp(_) | Self::V2Multi(_)).then(|| Payload::new(Vec::new()))
    }

    /// Sends the CertificateStatus, if any, adding it to the transcript.
    pub(super) fn emit(self, transcript: &mut HandshakeHash, common: &mut CommonState) {
        let payload = match self {
            Self::None => return,
            Self::V1(ocsp) | Self::V2Ocsp(ocsp) => {
                HandshakePayload::CertificateStatus(CertificateStatus::new(ocsp))
            }
            Self::V2Multi(list) => HandshakePayload::CertificateStatusMulti(list),
        };
        let m = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(payload)),
        };
        common.hash_tls12(transcript, &m);
        common.send_msg(m, false);
    }
}

/// The `status_request_v2` answer, if the server answers it.
fn v2<'a>(
    common: &mut CommonState,
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    key: &'a CertifiedKey,
    server_cert_type: Option<CertificateType>,
) -> Result<Option<CertStatusAnswer<'a>>, Error> {
    let Some(body) = &client_hello.extensions.status_request_v2 else {
        return Ok(None);
    };
    if !config.enable_status_request_v2 {
        return Ok(None);
    }
    // The extension body is exactly one list.
    let mut r = Reader::init(body.bytes());
    let list = CertificateStatusRequestListV2::read(&mut r)
        .and_then(|list| {
            r.expect_empty("CertificateStatusRequestListV2")?;
            Ok(list)
        })
        .map_err(|err| common.send_fatal_alert(AlertDescription::DecodeError, err))?;
    // A raw public key (RFC 7250) has no chain for OCSP to speak of.
    if server_cert_type == Some(CertificateType::RawPublicKey) {
        return Ok(None);
    }
    for status_type in list.status_types() {
        match status_type {
            CertificateStatusType::OCSPMulti => {
                if let Some(list) = multi(key) {
                    return Ok(Some(CertStatusAnswer::V2Multi(list)));
                }
            }
            CertificateStatusType::OCSP => {
                if let Some(ocsp) = key.ocsp_for(0) {
                    return Ok(Some(CertStatusAnswer::V2Ocsp(ocsp)));
                }
            }
            // RFC 6961 §2.2: the server picks among the methods it knows.
            _ => {}
        }
    }
    Ok(None)
}

/// An `ocsp_multi` list for the chain of `key`: one entry per certificate
/// up to the last one with a response, an empty entry for one without
/// (§2.2 allows both). `None` without any response, or if the message
/// would be longer than the handshake messages peers accept
/// (`MAX_HANDSHAKE_SIZE`, which browntls also enforces): the server then
/// goes on to the client's next status type, then to `status_request`.
fn multi(key: &CertifiedKey) -> Option<OcspResponseList<'_>> {
    let last = (0..key.cert.len())
        .rev()
        .find(|index| key.ocsp_for(*index).is_some())?;
    let list = OcspResponseList::new((0..=last).map(|index| key.ocsp_for(index).unwrap_or(&[])));
    (list.encoded_len() <= MAX_HANDSHAKE_SIZE as usize).then_some(list)
}
