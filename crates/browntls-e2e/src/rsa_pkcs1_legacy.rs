//! The legacy RSASSA-PKCS1-v1_5 schemes of RFC 9963 in TLS 1.3 client
//! authentication (`rsa_pkcs1_sha256_legacy`, `rsa_pkcs1_sha384_legacy`,
//! `rsa_pkcs1_sha512_legacy`): `--rsa-pkcs1-legacy` on `client` and
//! `server`, each side's opt-in.
//!
//! - A server (with `--client-ca`) builds its client verifier with the
//!   native provider's `SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`, so that
//!   its TLS 1.3 CertificateRequest lists the three schemes and it accepts
//!   a CertificateVerify signed with one.
//! - A client (with `--cert` and an RSA `--key`) loads its key with
//!   `any_rsa_pkcs1_legacy_type`, as for a key that cannot sign with
//!   RSASSA-PSS: it signs with a legacy scheme the request lists, and
//!   sends no certificate when the request lists none.
//!
//! The blocking streams' `connection` event then reports
//! `client_signature_scheme`: the scheme of the client's CertificateVerify,
//! as the server's verifier checked it or as the client's key chose it
//! (`none` if there was none). Each side records it by wrapping the
//! verifier or the key; nothing else changes.

use std::sync::{Arc, Mutex};

use browntls::client::danger::HandshakeSignatureValid;
use browntls::crypto::native;
use browntls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, UnixTime};
use browntls::revocation::{PeerEvidence, RevocationCheck};
use browntls::server::WebPkiClientVerifier;
use browntls::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use browntls::{
    DigitallySignedStruct, DistinguishedName, Error, SignatureAlgorithm, SignatureScheme,
};

use super::output::Value;
use super::{Options, Result, roots};

/// The scheme of the last client CertificateVerify this process signed or
/// verified, taken by [`fields`].
static SCHEME: Mutex<Option<SignatureScheme>> = Mutex::new(None);

fn record(scheme: SignatureScheme) {
    *SCHEME.lock().unwrap_or_else(|e| e.into_inner()) = Some(scheme);
}

/// Checks the option's companions on `command`.
pub(crate) fn check(o: &Options, command: &str) -> Result<()> {
    if !o.rsa_pkcs1_legacy {
        return Ok(());
    }
    match command {
        "server" if o.client_ca.is_none() => Err("--rsa-pkcs1-legacy needs --client-ca".into()),
        "client" if o.cert.is_none() => Err("--rsa-pkcs1-legacy needs --cert and --key".into()),
        "client" if o.delegated_credentials || super::certificate_url::enabled(o) => Err(
            "--rsa-pkcs1-legacy is not combined with --delegated-credentials or \
             --certificate-url"
                .into(),
        ),
        _ => Ok(()),
    }
}

/// The server's client verifier: the roots in `ca`, the legacy schemes
/// among the verification algorithms.
pub(super) fn verifier(o: &Options, ca: &str) -> Result<Arc<dyn ClientCertVerifier>> {
    let mut provider = (*o.provider()).clone();
    provider.signature_verification_algorithms = native::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY;
    let inner = WebPkiClientVerifier::builder_with_provider(roots(ca)?, Arc::new(provider))
        .build()
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(Recording(inner)))
}

/// The client's credential: `chain` with `key` loaded as a key that signs
/// with the legacy schemes alone.
pub(super) fn client_resolver(
    chain: Vec<CertificateDer<'static>>,
    key: &PrivateKeyDer<'static>,
) -> Result<Arc<SingleCertAndKey>> {
    let key = native::sign::any_rsa_pkcs1_legacy_type(key).map_err(|e| e.to_string())?;
    let key: Arc<dyn SigningKey> = Arc::new(RecordingKey(key));
    Ok(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
        chain, key,
    ))))
}

/// The `connection` event's field, with the option.
pub(super) fn fields(o: &Options) -> Vec<(&'static str, Value)> {
    if !o.rsa_pkcs1_legacy {
        return Vec::new();
    }
    let scheme = SCHEME.lock().unwrap_or_else(|e| e.into_inner()).take();
    let value = scheme.map_or_else(|| "none".to_owned(), |s| format!("{s:?}"));
    vec![("client_signature_scheme", value.into())]
}

/// A verifier that records the scheme of each signature it is given.
#[derive(Debug)]
struct Recording(Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for Recording {
    fn offer_client_auth(&self) -> bool {
        self.0.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.0.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.0.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_client_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.0
            .verify_client_cert_with_evidence(end_entity, intermediates, evidence, now)
    }

    fn revocation_enabled(&self) -> bool {
        self.0.revocation_enabled()
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        record(dss.scheme);
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        record(dss.scheme);
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.0.requires_raw_public_keys()
    }

    fn verify_tls13_signature_with_delegated_key(
        &self,
        message: &[u8],
        public_key: &SubjectPublicKeyInfoDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        record(dss.scheme);
        self.0
            .verify_tls13_signature_with_delegated_key(message, public_key, dss)
    }
}

/// A key that records the scheme it chooses.
#[derive(Debug)]
struct RecordingKey(Arc<dyn SigningKey>);

impl SigningKey for RecordingKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.0.choose_scheme(offered)?;
        record(signer.scheme());
        Some(signer)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}
