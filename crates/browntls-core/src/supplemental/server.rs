//! The server side of supplemental data in a TLS 1.2 full handshake.

use alloc::vec::Vec;

use super::codec::SupplementalDataEntry;
use super::handshake::SupplementalState;
use crate::msgs::handshake::{ClientExtensions, ServerExtensions};
use crate::server::ServerConfig;

/// What we agree to for a TLS 1.2 full handshake over a stream, from the
/// client's offer. `requests_certificate` says whether we send a
/// CertificateRequest.
pub(crate) fn negotiate(
    _config: &ServerConfig,
    _offer: &ClientExtensions,
    _requests_certificate: bool,
) -> SupplementalState {
    SupplementalState::default()
}

/// Adds our answers to the ServerHello of a full handshake.
pub(crate) fn answer(_state: &SupplementalState, _exts: &mut ServerExtensions) {}

/// The entries of our SupplementalData message, sent directly after the
/// ServerHello (RFC 4680 §3).
pub(crate) fn entries(
    _config: &ServerConfig,
    _state: &SupplementalState,
) -> Vec<SupplementalDataEntry> {
    Vec::new()
}
