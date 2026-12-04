//! The client side of supplemental data in a TLS 1.2 full handshake.

use alloc::vec::Vec;

use super::codec::SupplementalDataEntry;
use super::handshake::SupplementalState;
use crate::client::ClientConfig;
use crate::common_state::CommonState;
use crate::error::Error;
use crate::msgs::handshake::{ClientExtensions, ServerExtensions};

/// Adds the hello extensions that offer supplemental data to a ClientHello
/// that offers TLS 1.2 over a stream (never DTLS or QUIC).
pub(crate) fn offer(_config: &ClientConfig, _exts: &mut ClientExtensions) {}

/// What the ServerHello of a TLS 1.2 full handshake agreed on. An answer
/// to an extension we did not send was refused before, as unsolicited.
pub(crate) fn negotiate(
    _common: &mut CommonState,
    _config: &ClientConfig,
    _exts: &ServerExtensions,
) -> Result<SupplementalState, Error> {
    Ok(SupplementalState::default())
}

/// The entries of our SupplementalData message, sent after the server's
/// ServerHelloDone and before our Certificate (RFC 4680 §3).
/// `sending_certificate` says whether a non-empty certificate follows.
pub(crate) fn entries(
    _config: &ClientConfig,
    _state: &SupplementalState,
    _sending_certificate: bool,
) -> Vec<SupplementalDataEntry> {
    Vec::new()
}
