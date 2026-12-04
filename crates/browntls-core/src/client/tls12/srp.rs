//! The TLS 1.2 client side of SRP (RFC 5054): the ServerKeyExchange with
//! the server's group, salt and `B`, and our `A` in the ClientKeyExchange.

use super::{
    AlertDescription, ClientConfig, ClientContext, ConnectionRandoms, ConnectionSecrets, Error,
    HandshakeHash, HandshakeMessagePayload, HandshakePayload, Message, MessagePayload, Payload,
    ProtocolVersion, ServerKxDetails, ServerKxParams, Tls12CipherSuite,
};
use crate::msgs::handshake::ServerKeyExchangePayload;
use crate::srp::{ServerSrpParams, SrpClientKx};

/// Decodes the SRP ServerKeyExchange; the group must be an accepted one
/// (`insufficient_security` otherwise, RFC 5054 §2.5.3).
pub(super) fn decode_server_kx(
    cx: &mut ClientContext<'_>,
    suite: &Tls12CipherSuite,
    payload: &ServerKeyExchangePayload,
) -> Result<ServerKxDetails, Error> {
    let (params, sig) = crate::srp::decode_server_kx(cx.common, suite, payload)?;
    Ok(ServerKxDetails {
        params: ServerKxParams::Srp(params),
        sig,
    })
}

/// Computes the premaster secret `S` (RFC 5054 §2.6), sends `A` and
/// derives the master secret. `B % N = 0` is refused with
/// `illegal_parameter` before `A` is sent (RFC 5054 §2.5.3).
pub(super) fn key_exchange(
    cx: &mut ClientContext<'_>,
    config: &ClientConfig,
    params: &ServerSrpParams,
    transcript: &mut HandshakeHash,
    using_ems: bool,
    randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
) -> Result<ConnectionSecrets, Error> {
    let Some(credentials) = &config.srp else {
        return Err(Error::General("SRP suite without credentials".into()));
    };
    // `B % N = 0` aborts before `A` is sent.
    let kx = SrpClientKx::start(credentials, params).map_err(|err| match err {
        Error::PeerMisbehaved(_) => cx
            .common
            .send_fatal_alert(AlertDescription::IllegalParameter, err),
        other => other,
    })?;
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ClientKeyExchange(Payload::new(kx.encode_public())),
        )),
    };
    cx.common.hash_tls12(transcript, &m);
    cx.common.send_msg(m, false);

    // RFC 7627 §4: the session hash covers the ClientKeyExchange.
    let ems_seed = using_ems.then(|| transcript.current_hash());
    ConnectionSecrets::from_key_exchange(kx, params.public(), ems_seed, randoms, suite)
}
