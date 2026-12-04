//! The TLS 1.2 server side of TLS-PWD (RFC 8492): the user lookup, the
//! password element and the ServerKeyExchange carrying the salt, the group
//! and the server's commit.

use alloc::boxed::Box;

use super::super::hs::ServerContext;
use super::super::server_conn::ServerConfig;
use crate::common_state::{CommonState, ConnectionRandoms};
use crate::crypto::{ActiveKeyExchange, KeyExchangeAlgorithm};
use crate::enums::ProtocolVersion;
use crate::error::Error;
use crate::hash_hs::HandshakeHash;
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, ServerKeyExchangePayload,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::pwd::ServerStart;
use crate::tls12::Tls12CipherSuite;

/// For a TLS-PWD suite, looks the user up, derives the password element
/// and commits; records the name of a known user for
/// [`ServerConnection::pwd_username`].
///
/// [`ServerConnection::pwd_username`]: crate::server::ServerConnection::pwd_username
pub(super) fn start(
    cx: &mut ServerContext<'_>,
    config: &ServerConfig,
    suite: &Tls12CipherSuite,
    client_hello: &ClientHelloPayload,
    randoms: &ConnectionRandoms,
) -> Result<Option<ServerStart>, Error> {
    if suite.kx != KeyExchangeAlgorithm::ECCPWD {
        return Ok(None);
    }
    let Some(pwd) = &config.pwd else {
        return Err(Error::General(
            "TLS-PWD suite selected without TLS-PWD".into(),
        ));
    };
    let Some(curve) = crate::pwd::choose_curve(pwd, client_hello.named_groups()) else {
        return Err(Error::General(
            "TLS-PWD suite selected without a group".into(),
        ));
    };
    let start = crate::pwd::server_start(
        cx.common,
        pwd,
        &client_hello.extensions,
        curve,
        suite,
        randoms,
    )?;
    cx.data.pwd_username = start.username.clone();
    Ok(Some(start))
}

/// Sends the (unsigned) ServerKeyExchange and returns the key exchange to
/// complete with the client's commit.
pub(super) fn emit_server_kx(
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
    start: ServerStart,
) -> Box<dyn ActiveKeyExchange> {
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ServerKeyExchange(ServerKeyExchangePayload::Unknown(
                start.params.server_kx(),
            )),
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
    start.kx
}
