//! OpenPGP certificates on a TLS 1.2 client (RFC 6091): the offer, the
//! server's answer, the server's certificate and signature, and our own
//! certificate.

use alloc::vec::Vec;

use super::{
    ClientAuthDetails, ClientConfig, ClientContext, ClientHelloDetails, ExpectServerDone,
    NextStateOrError, is_certless,
};
use crate::common_state::CommonState;
use crate::crypto::KeyExchangeAlgorithm;
use crate::enums::{AlertDescription, CertificateType, SignatureAlgorithm, SignatureScheme};
use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::log::debug;
use crate::msgs::base::Payload;
use crate::msgs::enums::{ClientCertificateType, ExtensionType};
use crate::msgs::handshake::{CertificateRequestPayload, ServerHelloPayload};
use crate::msgs::message::Message;
use crate::openpgp::OpenPgpClientConfig;
use crate::openpgp::state::OpenPgpState;
use crate::openpgp::wire::{self, Acceptance, OpenPgpCertificatePayload};
use crate::tls12::Tls12CipherSuite;
use crate::verify::HandshakeSignatureValid;

/// The `cert_type` list to offer (RFC 6091 §3.1): OpenPGP first, then
/// X.509 if still acceptable. Only with OpenPGP settings, a TLS 1.2 offer
/// over TCP, and no RFC 7250 raw public keys in either direction.
fn eligible_config(
    config: &ClientConfig,
    offers_tls12: bool,
    stream_tls: bool,
    explicit_service_identity: bool,
) -> Option<&OpenPgpClientConfig> {
    let ours = config.openpgp.as_ref()?;
    if !offers_tls12
        || !stream_tls
        || explicit_service_identity
        || config.client_auth_cert_resolver.only_raw_public_keys()
        || config.verifier.requires_raw_public_keys()
    {
        return None;
    }
    Some(ours)
}

/// An X.509 session cannot authenticate a certificate-bearing handshake
/// after the client has stopped offering X.509.
pub(in crate::client) fn blocks_x509_resumption(
    config: &ClientConfig,
    stream_tls: bool,
    explicit_service_identity: bool,
    suite: &Tls12CipherSuite,
) -> bool {
    eligible_config(config, true, stream_tls, explicit_service_identity)
        .is_some_and(|ours| !ours.offer_x509 && super::authenticates_server_certificate(suite))
}

pub(in crate::client) fn offer(
    config: &ClientConfig,
    offers_tls12: bool,
    stream_tls: bool,
    explicit_service_identity: bool,
) -> Option<Payload<'static>> {
    let ours = eligible_config(config, offers_tls12, stream_tls, explicit_service_identity)?;
    Some(wire::encode_offer(match ours.offer_x509 {
        true => &[CertificateType::OpenPgp, CertificateType::X509],
        false => &[CertificateType::OpenPgp],
    }))
}

/// Checks the server's `cert_type` answer (§3.2). OpenPGP selected starts
/// the OpenPGP handshake; X.509 selected, or no answer from an X.509-only
/// server, is accepted only if we offered X.509 (unsupported_certificate
/// otherwise). OpenPGP on a resumed session, which has no certificate,
/// or a type we did not offer, is illegal_parameter, and so is OpenPGP
/// with a PSK, SRP or TLS-PWD suite (SRP_RSA aside, none sends a
/// certificate). No answer with a PSK, plain SRP or TLS-PWD suite is
/// accepted either way: §3.2 asks for a type only with a suite that sends
/// a certificate. An answer we did not ask
/// for was refused before as unsolicited.
pub(super) fn process_server_hello(
    common: &mut CommonState,
    config: &ClientConfig,
    hello: &ClientHelloDetails,
    server_hello: &ServerHelloPayload,
    suite: &Tls12CipherSuite,
    resuming: bool,
    explicit_service_identity: bool,
) -> Result<(), Error> {
    let Some(ours) = &config.openpgp else {
        return Ok(());
    };
    if !hello
        .sent_extensions
        .contains(&ExtensionType::CertificateType)
    {
        return Ok(());
    }
    let answer = match server_hello.extensions.cert_type.as_ref() {
        Some(body) => Some(
            wire::read_answer(body.bytes())
                .map_err(|err| common.send_fatal_alert(AlertDescription::DecodeError, err))?,
        ),
        None => None,
    };
    match answer {
        Some(CertificateType::OpenPgp) if explicit_service_identity => Err(common
            .send_fatal_alert(
                AlertDescription::HandshakeFailure,
                Error::NoCertificatesPresented,
            )),
        Some(CertificateType::OpenPgp)
            if !resuming
                && suite.psk.is_none()
                && suite.kx != KeyExchangeAlgorithm::SRP
                && suite.kx != KeyExchangeAlgorithm::ECCPWD =>
        {
            // RFC 7924 replaces X.509 messages; a server selecting
            // OpenPGP has no cached information to use.
            if server_hello.extensions.cached_info.is_some() {
                return Err(common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::UnsolicitedServerHelloExtension,
                ));
            }
            debug!("Server selected OpenPGP certificates");
            common.openpgp = OpenPgpState::negotiated();
            Ok(())
        }
        None if suite.psk.is_some() || is_certless(suite) => Ok(()),
        Some(CertificateType::X509) | None if ours.offer_x509 => Ok(()),
        Some(CertificateType::X509) | None => Err(common.send_fatal_alert(
            AlertDescription::UnsupportedCertificate,
            PeerIncompatible::IncorrectCertificateTypeExtension,
        )),
        Some(_) => Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::UnsolicitedServerHelloExtension,
        )),
    }
}

/// Takes the server's Certificate message: its certificate must validate
/// and satisfy our verifier. The server is authenticated only once its
/// ServerKeyExchange signature verified ([`verify_server`]).
pub(super) fn take_server_certificate(
    cx: &mut ClientContext<'_>,
    config: &ClientConfig,
    server_name: &browntls_pki::ServerName<'static>,
    m: &Message<'_>,
) -> Result<(), Error> {
    let Some(ours) = &config.openpgp else {
        return Err(Error::General("OpenPGP negotiated without settings".into()));
    };
    let payload = wire::read_certificate(cx.common, m)?;
    if payload == OpenPgpCertificatePayload::Empty {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::BadCertificate,
            Error::NoCertificatesPresented,
        ));
    }
    let now = config.current_time()?;
    let peer = wire::accept(
        cx.common,
        payload,
        &Acceptance {
            verifier: &*ours.verifier,
            resolver: ours.fingerprint_resolver.as_deref(),
            hashes: &ours.hashes,
            algorithms: &config.provider.signature_verification_algorithms,
            server_name: Some(server_name),
            now,
        },
    )?;
    if let Some(state) = cx.common.openpgp.as_deref_mut() {
        state.pending = Some(peer);
    }
    Ok(())
}

/// Verifies the ServerKeyExchange signature with the server's OpenPGP key
/// and goes on with our flight; the server is then authenticated.
pub(super) fn verify_server(st: ExpectServerDone, cx: &mut ClientContext<'_>) -> NextStateOrError {
    let peer = cx
        .common
        .openpgp
        .as_deref_mut()
        .and_then(|s| s.pending.take())
        .ok_or_else(|| Error::General("no OpenPGP server certificate".into()))?;
    // As for X.509 (RFC 5246 §7.4.3, RFC 9155): an offered scheme of the
    // suite, never a TLS 1.3-only one.
    let Some(sig) = &st.server_kx.sig else {
        return Err(Error::General("unsigned ServerKeyExchange".into()));
    };
    if !st.hello.offered_sigschemes.contains(&sig.scheme)
        || !st.suite.sign.contains(&sig.scheme)
        || sig.scheme.is_tls13_only()
    {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::SignedKxWithWrongAlgorithm,
        ));
    }
    let mut message = Vec::with_capacity(64 + 128);
    message.extend_from_slice(&st.randoms.client);
    message.extend_from_slice(&st.randoms.server);
    st.server_kx.params.encode(&mut message);
    let sig_verified: HandshakeSignatureValid = crate::webpki::verify_tls12_signature_with_raw_key(
        &message,
        &peer.subject_public_key_info(),
        sig,
        &st.config.provider.signature_verification_algorithms,
    )
    .map_err(|err| crate::client::tls13::send_cert_verify_error_alert(cx.common, err))?;
    if let Some(state) = cx.common.openpgp.as_deref_mut() {
        state.peer = Some(peer);
    }
    st.finish_client_flight(cx, sig_verified)
}

/// Checks a CertificateRequest under OpenPGP: certificate_authorities
/// must be empty (§3.4).
pub(super) fn check_certificate_request(
    common: &mut CommonState,
    certreq: &CertificateRequestPayload,
) -> Result<(), Error> {
    if common.openpgp.is_some() && !certreq.canames.is_empty() {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::UnsolicitedServerHelloExtension,
        ));
    }
    Ok(())
}

/// How to answer a CertificateRequest with our OpenPGP credential: sign
/// with it if its key can use one of `sigschemes` and its type is among
/// the request's `certificate_types`; otherwise send `empty_cert`.
pub(super) fn client_auth(
    config: &ClientConfig,
    certtypes: &[ClientCertificateType],
    sigschemes: &[SignatureScheme],
) -> ClientAuthDetails {
    let empty = ClientAuthDetails::Empty {
        auth_context_tls13: None,
    };
    let Some(credential) = config.openpgp.as_ref().and_then(|o| o.credential.clone()) else {
        return empty;
    };
    let certkey = credential.certified_key().clone();
    let wanted = match certkey.key.algorithm() {
        SignatureAlgorithm::RSA => ClientCertificateType::RSASign,
        _ => ClientCertificateType::ECDSASign,
    };
    if !certtypes.contains(&wanted) {
        return empty;
    }
    match certkey
        .key
        .choose_scheme(sigschemes)
        .filter(|s| sigschemes.contains(&s.scheme()) && !s.scheme().is_tls13_only())
    {
        Some(signer) => ClientAuthDetails::Verify {
            certkey,
            signer,
            auth_context_tls13: None,
            delegated: None,
        },
        None => empty,
    }
}

/// Sends our OpenPGP Certificate message: the credential when we will
/// sign, `empty_cert` otherwise (§3.5).
pub(super) fn emit_client_certificate(
    transcript: &mut HandshakeHash,
    client_auth: ClientAuthDetails,
    config: &ClientConfig,
    common: &mut CommonState,
) -> ClientAuthDetails {
    let credential = match &client_auth {
        ClientAuthDetails::Verify { .. } => config
            .openpgp
            .as_ref()
            .and_then(|o| o.credential.as_deref()),
        ClientAuthDetails::Empty { .. } => None,
    };
    let send_fingerprint = config.openpgp.as_ref().is_some_and(|o| o.send_fingerprint);
    wire::emit_certificate(transcript, common, credential, send_fingerprint);
    client_auth
}
