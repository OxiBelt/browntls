//! A TLS 1.2 client without the `openpgp` feature: `cert_type` is never
//! offered, so OpenPGP is never negotiated (`CommonState::openpgp` is
//! always `None`, its type having no value). The functions the handshake
//! calls only once OpenPGP is negotiated are never reached; they fail
//! closed rather than panic.

use super::{
    ClientAuthDetails, ClientConfig, ClientContext, ClientHelloDetails, ExpectServerDone,
    NextStateOrError,
};
use crate::common_state::CommonState;
use crate::enums::SignatureScheme;
use crate::error::Error;
use crate::hash_hs::HandshakeHash;
use crate::msgs::base::Payload;
use crate::msgs::enums::ClientCertificateType;
use crate::msgs::handshake::{CertificateRequestPayload, ServerHelloPayload};
use crate::msgs::message::Message;
use crate::tls12::Tls12CipherSuite;

/// No OpenPGP policy is active without the feature.
pub(in crate::client) fn blocks_x509_resumption(
    _config: &ClientConfig,
    _stream_tls: bool,
    _explicit_service_identity: bool,
    _suite: &Tls12CipherSuite,
) -> bool {
    false
}

fn not_negotiated(common: &CommonState) -> Error {
    match common.openpgp.as_deref() {
        Some(state) => match *state {},
        None => Error::General("OpenPGP certificates were not negotiated".into()),
    }
}

/// Nothing to offer.
pub(in crate::client) fn offer(
    _config: &ClientConfig,
    _offers_tls12: bool,
    _stream_tls: bool,
    _explicit_service_identity: bool,
) -> Option<Payload<'static>> {
    None
}

/// Nothing to check: without an offer, a `cert_type` answer was refused
/// before as unsolicited.
pub(super) fn process_server_hello(
    _common: &mut CommonState,
    _config: &ClientConfig,
    _hello: &ClientHelloDetails,
    _server_hello: &ServerHelloPayload,
    _suite: &Tls12CipherSuite,
    _resuming: bool,
    _explicit_service_identity: bool,
) -> Result<(), Error> {
    Ok(())
}

pub(super) fn take_server_certificate(
    cx: &mut ClientContext<'_>,
    _config: &ClientConfig,
    _server_name: &browntls_pki::ServerName<'static>,
    _m: &Message<'_>,
) -> Result<(), Error> {
    Err(not_negotiated(cx.common))
}

pub(super) fn verify_server(_st: ExpectServerDone, cx: &mut ClientContext<'_>) -> NextStateOrError {
    Err(not_negotiated(cx.common))
}

pub(super) fn check_certificate_request(
    common: &mut CommonState,
    _certreq: &CertificateRequestPayload,
) -> Result<(), Error> {
    Err(not_negotiated(common))
}

pub(super) fn client_auth(
    _config: &ClientConfig,
    _certtypes: &[ClientCertificateType],
    _sigschemes: &[SignatureScheme],
) -> ClientAuthDetails {
    ClientAuthDetails::Empty {
        auth_context_tls13: None,
    }
}

pub(super) fn emit_client_certificate(
    _transcript: &mut HandshakeHash,
    client_auth: ClientAuthDetails,
    _config: &ClientConfig,
    common: &mut CommonState,
) -> ClientAuthDetails {
    match common.openpgp.as_deref() {
        Some(state) => match *state {},
        None => client_auth,
    }
}
