//! OpenPGP certificates on a TLS 1.2 server (RFC 6091): selecting the
//! certificate type, sending the server's certificate, requesting and
//! accepting the client's.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use super::client_auth::{ExpectCertificate, ExpectCertificateVerify};
use super::{ExpectClientKx, client_auth_schemes};
use crate::common_state::CommonState;
use crate::crypto::KeyExchangeAlgorithm;
use crate::enums::{
    AlertDescription, CertificateType, ProtocolVersion, SignatureAlgorithm, SignatureScheme,
};
use crate::error::{Error, PeerIncompatible};
use crate::log::debug;
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::enums::ClientCertificateType;
use crate::msgs::handshake::{
    CertificateChain, CertificateRequestPayload, ClientHelloPayload, HandshakeMessagePayload,
    HandshakePayload,
};
use crate::msgs::message::Message;
use crate::openpgp::state::OpenPgpState;
use crate::openpgp::wire::{self, Acceptance, OpenPgpCertificatePayload};
use crate::revocation::RevocationCheck;
use crate::server::common::ClientCertAwaitingProof;
use crate::server::hs::{NextStateOrError, ServerContext};
use crate::server::server_conn::ServerConfig;
use crate::sign::CertifiedKey;
use crate::suites::SupportedCipherSuite;
use crate::sync::Arc;
use crate::tls12::Tls12CipherSuite;
use crate::verify::DigitallySignedStruct;

/// Whether the ClientHello asks this server about `cert_type` at all: a
/// configured OpenPGP server, TLS 1.2 over TCP, the extension present, no
/// RFC 7250 extension beside it (the two answers could contradict each
/// other; with them, `cert_type` is ignored as an X.509-only server may),
/// and a suite that sends a certificate to choose (RFC 6091 §3.2 applies
/// only to those; a handshake that can only use a PSK, plain SRP or
/// TLS-PWD suite ignores the extension).
fn considered(
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    version: ProtocolVersion,
    common: &CommonState,
) -> bool {
    config.openpgp.is_some()
        && version == ProtocolVersion::TLSv1_2
        && !common.is_dtls()
        && !common.is_quic()
        && client_hello.extensions.cert_type.is_some()
        && client_hello.extensions.client_certificate_types.is_none()
        && client_hello.extensions.server_certificate_types.is_none()
        && certificate_suite_offered(config, client_hello, None)
}

/// Whether `suite` authenticates the server without a certificate: a PSK
/// suite (RFC 4279), plain SRP (RFC 5054 §2.7) or TLS-PWD (RFC 8492).
fn sends_no_certificate(suite: &Tls12CipherSuite) -> bool {
    suite.psk.is_some()
        || (suite.kx == KeyExchangeAlgorithm::SRP && suite.sign.is_empty())
        || suite.kx == KeyExchangeAlgorithm::ECCPWD
}

/// Whether the client offers a TLS 1.2 suite of ours that sends a
/// certificate, allowed beside `require_external_psk` (which leaves only
/// PSK suites). With `openpgp_key`, the suite must also suit an OpenPGP
/// key of that algorithm: no SRP suite, and one that signs with it.
/// The later filters of the suite choice (groups, encrypt_then_mac, ...)
/// are not applied here: if they leave no counted suite, the handshake
/// fails closed with handshake_failure.
fn certificate_suite_offered(
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    openpgp_key: Option<SignatureAlgorithm>,
) -> bool {
    !config.require_external_psk
        && config
            .provider
            .cipher_suites
            .iter()
            .any(|suite| match suite {
                SupportedCipherSuite::Tls12(inner) => {
                    !sends_no_certificate(inner)
                        && client_hello.cipher_suites.contains(&inner.common.suite)
                        && openpgp_key.is_none_or(|alg| {
                            inner.kx != KeyExchangeAlgorithm::SRP
                                && suite.usable_for_signature_algorithm(alg)
                        })
                }
                SupportedCipherSuite::Tls13(_) => false,
            })
}

/// Selects the certificate type (RFC 6091 §3.2): the first type in the
/// client's list that this server can serve. OpenPGP can be served with
/// a credential, and only if client authentication is not lost by it: when
/// the X.509 client verifier offers client authentication, an OpenPGP
/// client verifier must be configured; and only when the handshake has a
/// signature scheme to sign with (`signs`) and a suite, neither PSK, SRP
/// nor TLS-PWD, that signs with the OpenPGP key. X.509 can be served when
/// the resolver found a chain. With neither, unsupported_certificate.
/// Once OpenPGP is selected, the suite choice leaves out PSK, SRP and
/// TLS-PWD suites.
///
/// Returns the key to sign with: the OpenPGP credential's when OpenPGP is
/// selected (and recorded in `common`), `certkey` otherwise.
pub(in crate::server) fn select(
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    version: ProtocolVersion,
    signs: bool,
    common: &mut CommonState,
    certkey: Option<Arc<CertifiedKey>>,
) -> Result<Option<Arc<CertifiedKey>>, Error> {
    let (Some(ours), Some(offered)) = (&config.openpgp, &client_hello.extensions.cert_type) else {
        return Ok(certkey);
    };
    if !considered(config, client_hello, version, common) {
        return Ok(certkey);
    }
    // Read only now: without OpenPGP settings the extension is ignored,
    // malformed or not, as any unknown one.
    let offered = wire::read_offer(offered.bytes())
        .map_err(|err| common.send_fatal_alert(AlertDescription::DecodeError, err))?;
    let openpgp_usable = signs
        && certificate_suite_offered(
            config,
            client_hello,
            Some(ours.credential.certified_key().key.algorithm()),
        )
        && (!config.verifier.offer_client_auth() || ours.client_verifier.is_some());
    for typ in &offered {
        match typ {
            CertificateType::OpenPgp if openpgp_usable => {
                debug!("Selected OpenPGP certificates");
                common.openpgp = OpenPgpState::negotiated();
                return Ok(Some(ours.credential.certified_key().clone()));
            }
            CertificateType::X509 if certkey.is_some() => return Ok(certkey),
            _ => {}
        }
    }
    Err(common.send_fatal_alert(
        AlertDescription::UnsupportedCertificate,
        PeerIncompatible::IncorrectCertificateTypeExtension,
    ))
}

/// The `cert_type` answer of the ServerHello: OpenPGP when selected, X.509
/// when the client asked and X.509 was selected; nothing on resumption
/// or with a `suite` that sends no certificate, or when the question was
/// not considered.
pub(super) fn server_hello_answer(
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    common: &CommonState,
    suite: &Tls12CipherSuite,
    resuming: bool,
) -> Option<Payload<'static>> {
    if resuming
        || sends_no_certificate(suite)
        || !considered(config, client_hello, ProtocolVersion::TLSv1_2, common)
    {
        return None;
    }
    let selected = match common.openpgp {
        Some(_) => CertificateType::OpenPgp,
        None => CertificateType::X509,
    };
    Some(Payload::new(vec![u8::from(selected)]))
}

/// The server's Certificate message (RFC 6091 §3.3, `subkey_cert`).
pub(super) fn certificate_message(config: &ServerConfig) -> HandshakeMessagePayload<'static> {
    let ours = config.openpgp.as_deref();
    let payload = wire::certificate_payload(
        ours.map(|o| &*o.credential),
        ours.is_some_and(|o| o.send_fingerprint),
    );
    HandshakeMessagePayload(HandshakePayload::Unknown((
        crate::enums::HandshakeType::Certificate,
        Payload::new(payload.get_encoding()),
    )))
}

/// The CertificateRequest when OpenPGP is selected and a client verifier
/// is configured: certificate_authorities empty (§3.4), the same schemes
/// as for X.509 clients.
pub(super) fn certificate_request(
    config: &ServerConfig,
) -> Result<Option<CertificateRequestPayload>, Error> {
    if config
        .openpgp
        .as_ref()
        .is_none_or(|o| o.client_verifier.is_none())
    {
        return Ok(None);
    }
    let sigschemes = openpgp_schemes(config);
    if sigschemes.is_empty() {
        return Err(Error::general(
            "the provider verifies no signature schemes for TLS 1.2",
        ));
    }
    Ok(Some(CertificateRequestPayload {
        certtypes: vec![
            ClientCertificateType::RSASign,
            ClientCertificateType::ECDSASign,
        ],
        sigschemes,
        canames: Vec::new(),
    }))
}

/// The schemes asked of OpenPGP clients: those the provider verifies,
/// without TLS 1.3-only ones (the X.509 client verifier is not involved).
fn openpgp_schemes(config: &ServerConfig) -> Vec<SignatureScheme> {
    config
        .provider
        .signature_verification_algorithms
        .supported_schemes()
        .into_iter()
        .filter(|scheme| !scheme.is_tls13_only())
        .collect()
}

/// The schemes the CertificateRequest listed: [`openpgp_schemes`] under
/// OpenPGP, those of the X.509 client verifier otherwise.
pub(super) fn requested_schemes(
    config: &ServerConfig,
    common: &CommonState,
) -> Vec<SignatureScheme> {
    match common.openpgp {
        Some(_) => openpgp_schemes(config),
        None => client_auth_schemes(config),
    }
}

/// Whether an OpenPGP client must authenticate: when the OpenPGP settings
/// say so, and also when the X.509 client verifier makes client
/// authentication mandatory, so that selecting OpenPGP never relaxes it.
fn client_auth_mandatory(config: &ServerConfig) -> bool {
    config
        .openpgp
        .as_ref()
        .is_some_and(|o| o.client_auth_mandatory)
        || (config.verifier.offer_client_auth() && config.verifier.client_auth_mandatory())
}

/// Takes the client's Certificate message: `empty_cert` goes on without
/// client authentication unless it is mandatory (handshake_failure,
/// §3.5); a certificate must validate and satisfy the client verifier,
/// and is proven by CertificateVerify.
pub(super) fn accept_client_certificate(
    mut st: ExpectCertificate,
    cx: &mut ServerContext<'_>,
    m: &Message<'_>,
) -> NextStateOrError {
    let payload = wire::read_certificate(cx.common, m)?;
    st.transcript.add_message(m);
    let Some(ours) = st.config.openpgp.clone() else {
        return Err(Error::General("OpenPGP negotiated without settings".into()));
    };
    let client_cert = match (payload, &ours.client_verifier) {
        (OpenPgpCertificatePayload::Empty, _) | (_, None) => {
            if client_auth_mandatory(&st.config) {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::HandshakeFailure,
                    Error::NoCertificatesPresented,
                ));
            }
            debug!("client sent no OpenPGP certificate");
            None
        }
        (payload, Some(verifier)) => {
            let now = st.config.current_time()?;
            let peer = wire::accept(
                cx.common,
                payload,
                &Acceptance {
                    verifier: &**verifier,
                    resolver: ours.fingerprint_resolver.as_deref(),
                    hashes: &ours.hashes,
                    algorithms: &st.config.provider.signature_verification_algorithms,
                    server_name: None,
                    now,
                },
            )?;
            if let Some(state) = cx.common.openpgp.as_deref_mut() {
                state.pending = Some(peer);
            }
            Some(ClientCertAwaitingProof {
                chain: CertificateChain::default(),
                revocation: RevocationCheck::Complete(None),
                delegated_credential: None,
            })
        }
    };
    Ok(Box::new(ExpectClientKx {
        config: st.config,
        transcript: st.transcript,
        randoms: st.randoms,
        session_id: st.session_id,
        suite: st.suite,
        using_ems: st.using_ems,
        using_etm: st.using_etm,
        server_kx: st.server_kx,
        client_cert,
        send_ticket: st.send_ticket,
    }))
}

/// Verifies the client's CertificateVerify with its OpenPGP key, when an
/// OpenPGP certificate is awaiting its proof: `None` when none is, and the
/// X.509 path applies. On success the peer becomes authenticated.
pub(super) fn verify_client_signature(
    st: &ExpectCertificateVerify,
    common: &mut CommonState,
    message: &[u8],
    sig: &DigitallySignedStruct,
) -> Option<Result<(), Error>> {
    let state = common.openpgp.as_deref_mut()?;
    let peer = state.pending.take()?;
    let verified = crate::webpki::verify_tls12_signature_with_raw_key(
        message,
        &peer.subject_public_key_info(),
        sig,
        &st.config.provider.signature_verification_algorithms,
    );
    Some(match verified {
        Ok(_) => {
            state.peer = Some(peer);
            Ok(())
        }
        Err(err) => Err(crate::client::tls13::send_cert_verify_error_alert(
            common, err,
        )),
    })
}
