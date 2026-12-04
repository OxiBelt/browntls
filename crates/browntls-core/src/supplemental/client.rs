//! The client side of supplemental data in a TLS 1.2 full handshake.

use alloc::vec::Vec;

use super::codec::{SupplementalDataEntry, SupplementalDataType};
use super::handshake::{SupplementalState, user_mapping_failure};
use super::user_mapping::{self, UserMappingType};
use crate::client::ClientConfig;
use crate::common_state::CommonState;
use crate::error::Error;
use crate::msgs::handshake::{ClientExtensions, ServerExtensions};

/// Adds the hello extensions that offer supplemental data to a ClientHello
/// that offers TLS 1.2 over a stream (never DTLS or QUIC).
pub(crate) fn offer(config: &ClientConfig, exts: &mut ClientExtensions) {
    // RFC 4681 §1: a hint for mapping a client certificate, so only from
    // a client that has one.
    if config.user_mapping_hint.is_some() && config.client_auth_cert_resolver.has_certs() {
        exts.supplemental.user_mapping = Some(user_mapping::type_list());
    }
}

/// What the ServerHello of a TLS 1.2 full handshake agreed on. An answer
/// to an extension we did not send was refused before, as unsolicited.
pub(crate) fn negotiate(
    common: &mut CommonState,
    _config: &ClientConfig,
    exts: &ServerExtensions,
) -> Result<SupplementalState, Error> {
    let mut state = SupplementalState::default();
    // RFC 4681 §2: the server lists a subset of our types.
    if let Some(body) = &exts.supplemental.user_mapping {
        state.user_mapping.negotiated =
            user_mapping::read_type_list(body, Some(&[UserMappingType::UpnDomainHint])).map_err(
                |err| {
                    let (desc, err) = user_mapping_failure(err);
                    common.send_fatal_alert(desc, err)
                },
            )?;
    }
    state.negotiated = state.user_mapping.negotiated;
    Ok(state)
}

/// The entries of our SupplementalData message, sent after the server's
/// ServerHelloDone and before our Certificate (RFC 4680 §3).
/// `sending_certificate` says whether a non-empty certificate follows.
pub(crate) fn entries(
    config: &ClientConfig,
    state: &mut SupplementalState,
    sending_certificate: bool,
) -> Vec<SupplementalDataEntry> {
    let mut entries = Vec::new();
    // RFC 4681 §4: the hint is optional even when agreed on; it serves
    // the mapping of a certificate, so none goes with an empty one.
    if state.user_mapping.negotiated
        && sending_certificate
        && let Some(hint) = &config.user_mapping_hint
    {
        entries.push(SupplementalDataEntry {
            typ: SupplementalDataType::UserMappingData,
            data: user_mapping::encode_list(hint),
        });
        state.user_mapping.sent = true;
    }
    entries
}
