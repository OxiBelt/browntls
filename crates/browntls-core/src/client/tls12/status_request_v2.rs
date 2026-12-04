//! The TLS 1.2 client side of `status_request_v2` (RFC 6961): the offer,
//! the server's acknowledgement and the CertificateStatus that follows.

use alloc::vec::Vec;

use super::ClientHelloDetails;
use crate::common_state::CommonState;
use crate::enums::{AlertDescription, HandshakeType};
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::log::trace;
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::handshake::{
    CertificateStatusRequestListV2, HandshakeMessagePayload, HandshakePayload, ServerExtensions,
};
use crate::msgs::message::{Message, MessagePayload};

/// The `status_request_v2` body we send: `ocsp_multi`, then `ocsp`, each
/// naming no responder and carrying no request extensions.
pub(in crate::client) fn offer() -> Payload<'static> {
    Payload::new(CertificateStatusRequestListV2::offer().get_encoding())
}

/// Records whether the ServerHello of a full handshake acknowledged
/// `status_request_v2`. An acknowledgement we did not solicit was already
/// refused as unsolicited; its body must be empty (RFC 6961 §2.2).
pub(super) fn process_server_hello(
    common: &mut CommonState,
    hello: &mut ClientHelloDetails,
    extensions: &ServerExtensions,
) -> Result<(), Error> {
    hello.status_request_v2_acked = match &extensions.status_request_v2_ack {
        Some(body) if !body.bytes().is_empty() => {
            return Err(common.send_fatal_alert(
                AlertDescription::DecodeError,
                InvalidMessage::TrailingData("status_request_v2"),
            ));
        }
        Some(_) => true,
        None => false,
    };
    Ok(())
}

/// The stapled OCSP responses of a CertificateStatus message, one per
/// certificate of the server's chain of `chain_len` certificates, in its
/// order; `None` where there is none.
///
/// An `ocsp` response is for the end entity, whichever extension the server
/// answered. An `ocsp_multi` list is accepted only after the server
/// acknowledged `status_request_v2`; otherwise it is refused with
/// `decode_error`, as before this extension was implemented. A list longer
/// than the chain is `illegal_parameter` (RFC 6961 §2.2: "there MUST NOT be
/// more responses than there were certificates").
pub(super) fn certificate_status(
    common: &mut CommonState,
    hello: &ClientHelloDetails,
    chain_len: usize,
    m: &Message<'_>,
) -> Result<Vec<Option<Vec<u8>>>, Error> {
    let list = match &m.payload {
        MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::CertificateStatus(status)),
            ..
        } => {
            let response = status.ocsp_response.0.bytes().to_vec();
            trace!("Server stapled OCSP response is {:?}", response.len());
            return Ok(alloc::vec![Some(response)]);
        }
        MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::CertificateStatusMulti(list)),
            ..
        } => list,
        payload => {
            return Err(crate::check::inappropriate_handshake_message(
                payload,
                &[crate::enums::ContentType::Handshake],
                &[HandshakeType::CertificateStatus],
            ));
        }
    };
    if !hello.status_request_v2_acked {
        return Err(common.send_fatal_alert(
            AlertDescription::DecodeError,
            InvalidMessage::InvalidCertificateStatusType,
        ));
    }
    if list.0.len() > chain_len {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::TooManyOcspResponses,
        ));
    }
    trace!("Server stapled {} OCSP responses", list.0.len());
    Ok(list
        .responses()
        .map(|response| response.map(<[u8]>::to_vec))
        .collect())
}
