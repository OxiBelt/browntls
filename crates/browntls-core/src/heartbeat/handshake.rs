//! RFC 6520 §2 in the handshake: what the client offers, what the server
//! answers, and the checks of the peer's mode (see the
//! [module documentation](super)).

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{Heartbeat, HeartbeatMode};
use crate::common_state::CommonState;
use crate::crypto::SecureRandom;
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::handshake::{ClientExtensions, ServerExtensions};

/// The body of a heartbeat extension as it was received or is to be sent.
///
/// It is kept as received and only checked by an endpoint configured for
/// heartbeats: an endpoint that is not configured ignores the extension
/// in a ClientHello (and refuses it as unsolicited elsewhere) exactly as
/// before, whatever its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeartbeatExtension(pub(crate) Vec<u8>);

impl HeartbeatExtension {
    pub(crate) fn new(mode: HeartbeatMode) -> Self {
        Self(alloc::vec![mode.to_u8()])
    }
}

/// Adds the client's extension to a ClientHello being built (the first, or
/// the second after a HelloRetryRequest: the same value). Never over QUIC.
pub(crate) fn client_offer(
    mode: Option<HeartbeatMode>,
    common: &CommonState,
    exts: &mut ClientExtensions,
) {
    exts.heartbeat = mode
        .filter(|_| !common.is_quic())
        .map(HeartbeatExtension::new);
}

/// Checks the server's extension in the TLS 1.2 ServerHello or the TLS 1.3
/// EncryptedExtensions and records the negotiation.
///
/// The unsolicited-extension check has run: the server only sent the
/// extension if we did.
pub(crate) fn client_check(
    common: &mut CommonState,
    mode: Option<HeartbeatMode>,
    random: &'static dyn SecureRandom,
    exts: &ServerExtensions,
) -> Result<(), Error> {
    let (Some(local), Some(ext)) = (mode, &exts.heartbeat) else {
        return Ok(());
    };
    let peer = peer_mode(common, ext)?;
    negotiate(common, local, peer, random);
    Ok(())
}

/// Checks the client's extension in a ClientHello (each one, the second
/// after a HelloRetryRequest included) and records the negotiation, which
/// [`server_answer`] then acknowledges.
pub(crate) fn server_check(
    common: &mut CommonState,
    mode: Option<HeartbeatMode>,
    random: &'static dyn SecureRandom,
    exts: &ClientExtensions,
) -> Result<(), Error> {
    common.heartbeat = None;
    if let Some(dtls) = common.dtls.as_deref_mut() {
        dtls.heartbeat = false;
    }
    let (Some(local), Some(ext)) = (mode, &exts.heartbeat) else {
        return Ok(());
    };
    if common.is_quic() {
        return Ok(());
    }
    let peer = peer_mode(common, ext)?;
    negotiate(common, local, peer, random);
    Ok(())
}

/// Adds the server's answer: our mode, when [`server_check`] negotiated.
pub(crate) fn server_answer(common: &CommonState, exts: &mut ServerExtensions) {
    exts.heartbeat = common
        .heartbeat
        .as_ref()
        .map(|heartbeat| HeartbeatExtension::new(heartbeat.local));
}

/// RFC 6520 §2: an unknown mode is `illegal_parameter`, and so is a body
/// that is not exactly one mode byte.
fn peer_mode(common: &mut CommonState, ext: &HeartbeatExtension) -> Result<HeartbeatMode, Error> {
    HeartbeatMode::from_extension_body(&ext.0).ok_or_else(|| {
        common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::IllegalHeartbeatMode,
        )
    })
}

fn negotiate(
    common: &mut CommonState,
    local: HeartbeatMode,
    peer: HeartbeatMode,
    random: &'static dyn SecureRandom,
) {
    if let Some(dtls) = common.dtls.as_deref_mut() {
        dtls.heartbeat = true;
    }
    common.heartbeat = Some(Box::new(Heartbeat::new(local, peer, random)));
}
