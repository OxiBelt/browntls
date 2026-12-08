//! A TLS 1.2 server without the `openpgp` feature: `cert_type` is ignored,
//! as an X.509-only server may ignore it (RFC 6091 §3.2), so OpenPGP is
//! never negotiated (`CommonState::openpgp` is always `None`, its type
//! having no value). The functions the handshake calls only once OpenPGP
//! is negotiated are never reached; they fail closed rather than panic.

use alloc::vec::Vec;

use super::client_auth::{ExpectCertificate, ExpectCertificateVerify};
use super::client_auth_schemes;
use crate::common_state::CommonState;
use crate::enums::{HandshakeType, ProtocolVersion, SignatureScheme};
use crate::error::Error;
use crate::msgs::base::Payload;
use crate::msgs::handshake::{
    CertificateRequestPayload, ClientHelloPayload, HandshakeMessagePayload, HandshakePayload,
};
use crate::msgs::message::Message;
use crate::server::hs::{NextStateOrError, ServerContext};
use crate::server::server_conn::ServerConfig;
use crate::sign::CertifiedKey;
use crate::sync::Arc;
use crate::tls12::Tls12CipherSuite;
use crate::verify::DigitallySignedStruct;

/// The X.509 key: the extension is ignored.
pub(in crate::server) fn select(
    _config: &ServerConfig,
    _client_hello: &ClientHelloPayload,
    _version: ProtocolVersion,
    _signs: bool,
    _common: &mut CommonState,
    certkey: Option<Arc<CertifiedKey>>,
) -> Result<Option<Arc<CertifiedKey>>, Error> {
    Ok(certkey)
}

/// No answer: the extension is ignored.
pub(super) fn server_hello_answer(
    _config: &ServerConfig,
    _client_hello: &ClientHelloPayload,
    _common: &CommonState,
    _suite: &Tls12CipherSuite,
    _resuming: bool,
) -> Option<Payload<'static>> {
    None
}

/// Never sent: an empty body that no client would take for a certificate.
pub(super) fn certificate_message(_config: &ServerConfig) -> HandshakeMessagePayload<'static> {
    HandshakeMessagePayload(HandshakePayload::Unknown((
        HandshakeType::Certificate,
        Payload::new(Vec::new()),
    )))
}

pub(super) fn certificate_request(
    _config: &ServerConfig,
) -> Result<Option<CertificateRequestPayload>, Error> {
    Ok(None)
}

/// The schemes of the X.509 client verifier, which the CertificateRequest
/// listed.
pub(super) fn requested_schemes(
    config: &ServerConfig,
    _common: &CommonState,
) -> Vec<SignatureScheme> {
    client_auth_schemes(config)
}

pub(super) fn accept_client_certificate(
    _st: ExpectCertificate,
    cx: &mut ServerContext<'_>,
    _m: &Message<'_>,
) -> NextStateOrError {
    match cx.common.openpgp.as_deref() {
        Some(state) => match *state {},
        None => Err(Error::General(
            "OpenPGP certificates were not negotiated".into(),
        )),
    }
}

/// `None`: the X.509 client certificate is verified as usual.
pub(super) fn verify_client_signature(
    _st: &ExpectCertificateVerify,
    _common: &mut CommonState,
    _message: &[u8],
    _sig: &DigitallySignedStruct,
) -> Option<Result<(), Error>> {
    None
}
