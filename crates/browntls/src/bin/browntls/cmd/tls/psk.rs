//! Pre-shared keys for `connect` and `serve`: TLS 1.3 external PSKs (RFC
//! 9846 §4.3.11) and the keys of the TLS 1.2 PSK cipher suites (RFC 4279),
//! kept apart as RFC 9258 §1 asks.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use browntls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use browntls::crypto::hash::HashAlgorithm;
use browntls::crypto::{CryptoProvider, native};
use browntls::pki_types::{CertificateDer, ServerName, UnixTime};
use browntls::psk::{ExternalPsk, Tls12Psk};
use browntls::{
    CertificateError, CommonState, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    SupportedCipherSuite,
};
use clap::{Args, ValueEnum};

use crate::error::{Error, Result};
use crate::output::Report;

/// The hash of a TLS 1.3 external PSK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum PskHash {
    /// SHA-256 (the default of RFC 9846 §4.3.11).
    Sha256,
    /// SHA-384.
    Sha384,
}

/// Pre-shared key options shared by `connect` and `serve`.
#[derive(Args, Debug)]
pub(crate) struct PskArgs {
    /// Identity of a TLS 1.3 external PSK (sent in clear in the
    /// ClientHello). With it, a client accepts only a server that
    /// authenticates with the key; a server also accepts clients that
    /// offer it (and only them without `--cert`).
    #[arg(long, value_name = "IDENTITY", requires = "psk_key")]
    psk_identity: Option<String>,
    /// File holding the TLS 1.3 external PSK in hexadecimal (at least 16
    /// bytes).
    #[arg(long, value_name = "FILE", requires = "psk_identity")]
    psk_key: Option<PathBuf>,
    /// Hash of the TLS 1.3 external PSK: its cipher suites use it.
    #[arg(
        long,
        value_enum,
        default_value_t = PskHash::Sha256,
        requires = "psk_identity"
    )]
    psk_hash: PskHash,
    /// Identity of a TLS 1.2 PSK (RFC 4279; needs `--tls-version` with
    /// 1.2). It enables the PSK cipher suites: ECDHE_PSK and PSK with
    /// AES-GCM and ChaCha20-Poly1305 (`--all-suites` adds AES-CCM,
    /// AES-CCM-8 and AES-CBC). A client then accepts only those suites.
    #[arg(long, value_name = "IDENTITY", requires = "tls12_psk_key")]
    tls12_psk_identity: Option<String>,
    /// File holding the TLS 1.2 PSK in hexadecimal (at least 16 bytes); a
    /// key separate from the TLS 1.3 one.
    #[arg(long, value_name = "FILE", requires = "tls12_psk_identity")]
    tls12_psk_key: Option<PathBuf>,
}

impl PskArgs {
    /// Whether any key is configured.
    pub(super) fn any(&self) -> bool {
        self.psk_identity.is_some() || self.tls12_psk_identity.is_some()
    }

    /// Whether a TLS 1.2 key is configured.
    pub(super) fn tls12(&self) -> bool {
        self.tls12_psk_identity.is_some()
    }

    /// The TLS 1.3 external PSK, if any.
    pub(super) fn tls13_key(&self) -> Result<Option<Arc<ExternalPsk>>> {
        let (Some(identity), Some(path)) = (&self.psk_identity, &self.psk_key) else {
            return Ok(None);
        };
        let hash = match self.psk_hash {
            PskHash::Sha256 => HashAlgorithm::SHA256,
            PskHash::Sha384 => HashAlgorithm::SHA384,
        };
        let key = ExternalPsk::new(identity.as_bytes().to_vec(), read_key(path)?, hash)
            .map_err(|e| Error::new(format!("unusable --psk-key: {e}")))?;
        Ok(Some(Arc::new(key)))
    }

    /// The TLS 1.2 PSK, if any.
    pub(super) fn tls12_key(&self) -> Result<Option<Arc<Tls12Psk>>> {
        let (Some(identity), Some(path)) = (&self.tls12_psk_identity, &self.tls12_psk_key) else {
            return Ok(None);
        };
        let key = Tls12Psk::new(identity.as_bytes().to_vec(), read_key(path)?)
            .map_err(|e| Error::new(format!("unusable --tls12-psk-key: {e}")))?;
        Ok(Some(Arc::new(key)))
    }
}

/// The TLS 1.2 PSK suites to enable: the AEAD ones of the default tier, or
/// every one with `--all-suites`.
pub(super) fn tls12_suites(all: bool) -> Vec<SupportedCipherSuite> {
    use browntls::crypto::native::cipher_suite as cs;
    if all {
        return native::TLS12_PSK_CIPHER_SUITES.to_vec();
    }
    vec![
        cs::TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
        cs::TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
        cs::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
        cs::TLS_PSK_WITH_AES_256_GCM_SHA384,
        cs::TLS_PSK_WITH_AES_128_GCM_SHA256,
        cs::TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
    ]
}

/// Reads a key file in hexadecimal into a buffer of its final size, so
/// that no partial copy is left behind.
fn read_key(path: &Path) -> Result<Vec<u8>> {
    let text = crate::io::read_secret(path)?;
    let text = text.trim_ascii();
    let bad = || Error::new(format!("{}: not a hexadecimal key", path.display()));
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return Err(bad());
    }
    let mut key = Vec::with_capacity(text.len() / 2);
    for pair in text.chunks(2) {
        let digit = |b: u8| char::from(b).to_digit(16);
        match (digit(pair[0]), digit(pair[1])) {
            (Some(hi), Some(lo)) => key.push(((hi << 4) | lo) as u8),
            _ => {
                browntls_crypto::zeroize::Zeroize::zeroize(&mut key);
                return Err(bad());
            }
        }
    }
    Ok(key)
}

/// Adds the external PSK of the session, if one authenticated it.
pub(super) fn report(report: Report, state: &CommonState) -> Report {
    match state.external_psk_identity() {
        Some(identity) => report.str("PSK identity", String::from_utf8_lossy(identity)),
        None => report,
    }
}

/// The server certificate verifier of a PSK client given no trust
/// anchors: it refuses every certificate, since the server must
/// authenticate with the key.
#[derive(Debug)]
pub(super) struct NoServerCertificates {
    /// The provider, for the schemes to list.
    provider: Arc<CryptoProvider>,
}

impl NoServerCertificates {
    /// A verifier listing the schemes of `provider`.
    pub(super) fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for NoServerCertificates {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Err(CertificateError::UnknownIssuer.into())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(CertificateError::UnknownIssuer.into())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(CertificateError::UnknownIssuer.into())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
