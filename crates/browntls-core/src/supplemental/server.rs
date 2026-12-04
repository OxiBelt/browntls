//! The server side of supplemental data in a TLS 1.2 full handshake.

use alloc::vec::Vec;

use super::authz;
use super::codec::{SupplementalDataEntry, SupplementalDataType};
use super::handshake::{Expected, SupplementalState, user_mapping_failure};
use super::user_mapping;
use crate::common_state::CommonState;
use crate::enums::AlertDescription;
use crate::error::Error;
use crate::msgs::handshake::{ClientExtensions, ServerExtensions};
use crate::server::ServerConfig;

/// What we agree to for a TLS 1.2 full handshake over a stream, from the
/// client's offer. `requests_certificate` says whether we send a
/// CertificateRequest for an X.509 certificate.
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
    // RFC 5878 §2.1, §2.2: of the client's formats, those we take and
    // those we provide. A list is decoded only when we take part.
    let offered = |common: &mut CommonState, body: &[u8]| {
        authz::read_format_list(body).map_err(|err| {
            common.send_fatal_alert(AlertDescription::DecodeError, Error::InvalidMessage(err))
        })
    };
    if !config.authz.accept().is_empty()
        && let Some(body) = &offer.supplemental.client_authz
    {
        state.authz.receive = authz::select_formats(&offered(common, body)?, config.authz.accept());
        if !state.authz.receive.is_empty() {
            // RFC 5878 §4: the client must now send data of these formats.
            state.expected.push(Expected {
                typ: SupplementalDataType::AuthzData,
                required: true,
            });
        }
    }
    let provided = config.authz.provided_formats();
    if !provided.is_empty()
        && let Some(body) = &offer.supplemental.server_authz
    {
        state.authz.send = authz::select_formats(&offered(common, body)?, &provided);
    }
    state.negotiated = state.user_mapping.negotiated || state.authz.negotiated();
    Ok(state)
}

/// Adds our answers to the ServerHello of a full handshake.
pub(crate) fn answer(state: &SupplementalState, exts: &mut ServerExtensions) {
    // RFC 4681 §2: the types we prefer, a subset of the client's.
    if state.user_mapping.negotiated {
        exts.supplemental.user_mapping = Some(user_mapping::type_list());
    }
    // RFC 5878 §2.1, §2.2: omitted when nothing is left of a list.
    if !state.authz.receive.is_empty() {
        exts.supplemental.client_authz = Some(authz::encode_format_list(&state.authz.receive));
    }
    if !state.authz.send.is_empty() {
        exts.supplemental.server_authz = Some(authz::encode_format_list(&state.authz.send));
    }
}

/// The entries of our SupplementalData message, sent directly after the
/// ServerHello (RFC 4680 §3).
pub(crate) fn entries(
    config: &ServerConfig,
    state: &SupplementalState,
) -> Vec<SupplementalDataEntry> {
    // RFC 5878 §3.2: our data of the formats the client asked for.
    authz::encode_data(&config.authz, &state.authz.send)
        .map(|data| SupplementalDataEntry {
            typ: SupplementalDataType::AuthzData,
            data,
        })
        .into_iter()
        .collect()
}
