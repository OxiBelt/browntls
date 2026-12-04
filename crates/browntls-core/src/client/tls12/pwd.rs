//! The TLS 1.2 client side of TLS-PWD (RFC 8492): the ServerKeyExchange
//! with the salt, the group and the server's commit, and our commit in the
//! ClientKeyExchange.

use super::{
    AlertDescription, ClientConfig, ClientContext, ConnectionRandoms, ConnectionSecrets, Error,
    HandshakeHash, HandshakeMessagePayload, HandshakePayload, Message, MessagePayload, Payload,
    ProtocolVersion, ServerKxDetails, ServerKxParams, Tls12CipherSuite,
};
use crate::msgs::handshake::ServerKeyExchangePayload;
use crate::pwd::{PwdClientKx, ServerPwdParams};

/// Decodes the TLS-PWD ServerKeyExchange, which carries no signature; the
/// group must be one we offered (`illegal_parameter` otherwise).
pub(super) fn decode_server_kx(
    cx: &mut ClientContext<'_>,
    config: &ClientConfig,
    payload: &ServerKeyExchangePayload,
) -> Result<ServerKxDetails, Error> {
    let params = crate::pwd::decode_server_kx(cx.common, payload, |group| {
        config
            .find_kx_group(group, ProtocolVersion::TLSv1_2)
            .is_some()
    })?;
    Ok(ServerKxDetails {
        params: ServerKxParams::Pwd(params),
        sig: None,
    })
}

/// Derives the password element with the server's salt, checks the
/// server's commit (`illegal_parameter` for an invalid or reflected one,
/// before ours is sent), sends our commit and derives the master secret
/// (RFC 8492 §4.5.1.3, §4.6).
pub(super) fn key_exchange(
    cx: &mut ClientContext<'_>,
    config: &ClientConfig,
    params: &ServerPwdParams,
    transcript: &mut HandshakeHash,
    using_ems: bool,
    randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
) -> Result<ConnectionSecrets, Error> {
    let Some(credentials) = &config.pwd else {
        return Err(Error::General("TLS-PWD suite without credentials".into()));
    };
    let kx = PwdClientKx::start(credentials, params, suite, &randoms).map_err(|err| match err {
        Error::PeerMisbehaved(_) => cx
            .common
            .send_fatal_alert(AlertDescription::IllegalParameter, err),
        other => other,
    })?;
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ClientKeyExchange(Payload::new(kx.body().to_vec())),
        )),
    };
    cx.common.hash_tls12(transcript, &m);
    cx.common.send_msg(m, false);

    // RFC 7627 §4: the session hash covers the ClientKeyExchange.
    let ems_seed = using_ems.then(|| transcript.current_hash());
    ConnectionSecrets::from_key_exchange(kx, &[], ems_seed, randoms, suite)
}
