//! The server side of supplemental data in a TLS 1.2 full handshake.

use alloc::vec::Vec;

use super::codec::{SupplementalDataEntry, SupplementalDataType};
use super::handshake::{Expected, SupplementalState, user_mapping_failure};
use super::user_mapping;
use crate::common_state::CommonState;
use crate::error::Error;
use crate::msgs::handshake::{ClientExtensions, ServerExtensions};
use crate::server::ServerConfig;

/// What we agree to for a TLS 1.2 full handshake over a stream, from the
/// client's offer. `requests_certificate` says whether we send a
/// CertificateRequest.
pub(crate) fn negotiate(
    common: &mut CommonState,
    config: &ServerConfig,
    offer: &ClientExtensions,
    requests_certificate: bool,
) -> Result<SupplementalState, Error> {
    let mut state = SupplementalState::default();
    // RFC 4681 §1: the hint maps a client certificate, so it is agreed on
    // only when we ask for one.
    if config.accept_user_mapping
        && requests_certificate
        && let Some(body) = &offer.supplemental.user_mapping
    {
        state.user_mapping.negotiated =
            user_mapping::read_type_list(body, None).map_err(|err| {
                let (desc, err) = user_mapping_failure(err);
                common.send_fatal_alert(desc, err)
            })?;
        if state.user_mapping.negotiated {
            // RFC 4681 §4: the client may still send nothing.
            state.expected.push(Expected {
                typ: SupplementalDataType::UserMappingData,
                required: false,
            });
        }
    }
    state.negotiated = state.user_mapping.negotiated;
    Ok(state)
}

/// Adds our answers to the ServerHello of a full handshake.
pub(crate) fn answer(state: &SupplementalState, exts: &mut ServerExtensions) {
    // RFC 4681 §2: the types we prefer, a subset of the client's.
    if state.user_mapping.negotiated {
        exts.supplemental.user_mapping = Some(user_mapping::type_list());
    }
}

/// The entries of our SupplementalData message, sent directly after the
/// ServerHello (RFC 4680 §3).
pub(crate) fn entries(
    _config: &ServerConfig,
    _state: &SupplementalState,
) -> Vec<SupplementalDataEntry> {
    Vec::new()
}
