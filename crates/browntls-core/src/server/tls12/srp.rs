//! The TLS 1.2 server side of SRP (RFC 5054): the user lookup and the
//! ServerKeyExchange carrying the group, the salt and `B`, signed for the
//! SRP_RSA suites as an ECDHE_RSA one is (RFC 5246 §7.4.3).

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::super::hs::ServerContext;
use super::super::server_conn::ServerConfig;
use crate::common_state::{CommonState, ConnectionRandoms};
use crate::crypto::{ActiveKeyExchange, KeyExchangeAlgorithm};
use crate::enums::{AlertDescription, ProtocolVersion, SignatureScheme};
use crate::error::{Error, PeerIncompatible};
use crate::hash_hs::HandshakeHash;
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, ServerKeyExchangePayload,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::srp::ServerStart;
use crate::tls12::Tls12CipherSuite;
use crate::verify::DigitallySignedStruct;

/// For an SRP suite, looks the user up and computes `B`; records the
/// name of a known user for [`ServerConnection::srp_username`].
///
/// [`ServerConnection::srp_username`]: crate::server::ServerConnection::srp_username
pub(super) fn start(
    cx: &mut ServerContext<'_>,
    config: &ServerConfig,
    suite: &Tls12CipherSuite,
    client_hello: &ClientHelloPayload,
) -> Result<Option<ServerStart>, Error> {
    if suite.kx != KeyExchangeAlgorithm::SRP {
        return Ok(None);
    }
    let Some(srp) = &config.srp else {
        return Err(Error::General("SRP suite selected without SRP".into()));
    };
    let start = crate::srp::server_start(cx.common, srp, client_hello.extensions.srp.as_ref())?;
    cx.data.srp_username = start.username.clone();
    Ok(Some(start))
}

/// Sends the ServerKeyExchange, signed with `signing_key` when there is one
/// (SRP_RSA), and returns the key exchange to complete with `A`.
pub(super) fn emit_server_kx(
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
    sigschemes: &[SignatureScheme],
    signing_key: Option<&dyn crate::sign::SigningKey>,
    randoms: &ConnectionRandoms,
    start: ServerStart,
) -> Result<Box<dyn ActiveKeyExchange>, Error> {
    let dss = match signing_key {
        None => None,
        Some(key) => {
            // RFC 5246 §7.4.3: client_random || server_random || params.
            let mut msg = Vec::with_capacity(64 + start.params.encoded().len());
            msg.extend_from_slice(&randoms.client);
            msg.extend_from_slice(&randoms.server);
            msg.extend_from_slice(start.params.encoded());
            let signer = key.choose_scheme(sigschemes).ok_or_else(|| {
                common.send_fatal_alert(
                    AlertDescription::HandshakeFailure,
                    PeerIncompatible::NoSignatureSchemesInCommon,
                )
            })?;
            if signer.scheme().is_tls13_only() {
                return Err(common.send_fatal_alert(
                    AlertDescription::InternalError,
                    Error::general("signing key chose a TLS 1.3-only signature scheme"),
                ));
            }
            let sig = signer.sign(&msg)?;
            Some(DigitallySignedStruct::new(signer.scheme(), sig))
        }
    };
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ServerKeyExchange(ServerKeyExchangePayload::Unknown(
                crate::srp::encode_server_kx(&start.params, dss.as_ref()),
            )),
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
    Ok(start.kx)
}
