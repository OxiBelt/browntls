//! Raw public keys (RFC 7250) for `connect` and `serve`: a peer
//! authenticates with a bare `SubjectPublicKeyInfo` instead of a
//! certificate, and the other side accepts it only if it is one of the
//! keys it was given ("pinned").

use std::path::{Path, PathBuf};
use std::sync::Arc;

use browntls::client::ResolvesClientCert;
use browntls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use browntls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature_with_raw_key,
    verify_tls13_signature_with_raw_key,
};
use browntls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use browntls::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls::server::{ClientHello, ResolvesServerCert};
use browntls::sign::CertifiedKey;
use browntls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme,
};
use clap::Args;

use crate::cmd::key::{load_private_key, load_public_key};
use crate::error::{Error, Result};
use crate::key::PublicKey;

/// A result of the library's verifier traits.
type TlsResult<T> = std::result::Result<T, TlsError>;

/// The raw public key options of `connect`.
#[derive(Args, Debug)]
pub(crate) struct RpkClientArgs {
    /// Authenticate the server by its raw public key (RFC 7250) instead of
    /// a certificate: accept only a server presenting this public key (PEM
    /// or DER, or a private key file); repeatable to accept any of
    /// several. A raw key carries no name, so `--server-name` is sent but
    /// not checked.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = [
            "roots", "insecure", "ocsp", "ct_log", "psk_identity", "tls12_psk_identity",
        ]
    )]
    server_public_key: Vec<PathBuf>,
    /// Authenticate to the server with the raw public key (RFC 7250) of
    /// this private key instead of a certificate.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["cert", "key"])]
    raw_key: Option<PathBuf>,
}

impl RpkClientArgs {
    /// Whether the server is to present a raw public key.
    pub(super) fn server_keys(&self) -> bool {
        !self.server_public_key.is_empty()
    }

    /// The verifier of `--server-public-key`.
    pub(super) fn verifier(&self, provider: &CryptoProvider) -> Result<Arc<PinnedRawKeys>> {
        PinnedRawKeys::load(
            &self.server_public_key,
            provider.signature_verification_algorithms,
        )
    }

    /// The resolver of `--raw-key`, if given.
    pub(super) fn resolver(&self, provider: &CryptoProvider) -> Result<Option<Arc<RawKey>>> {
        self.raw_key
            .as_deref()
            .map(|path| RawKey::load(path, provider))
            .transpose()
    }
}

/// The raw public key options of `serve`.
#[derive(Args, Debug)]
pub(crate) struct RpkServerArgs {
    /// Present the raw public key (RFC 7250) of this private key instead of
    /// a certificate chain. Only clients that accept raw public keys can
    /// connect.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["cert", "key"])]
    raw_key: Option<PathBuf>,
    /// Require clients to authenticate with a raw public key (RFC 7250),
    /// and accept only this one (PEM or DER, or a private key file);
    /// repeatable to accept any of several.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["client_ca", "psk_identity", "tls12_psk_identity"]
    )]
    client_public_key: Vec<PathBuf>,
}

impl RpkServerArgs {
    /// The resolver of `--raw-key`, if given.
    pub(super) fn resolver(&self, provider: &CryptoProvider) -> Result<Option<Arc<RawKey>>> {
        self.raw_key
            .as_deref()
            .map(|path| RawKey::load(path, provider))
            .transpose()
    }

    /// The client verifier of `--client-public-key`, if given.
    pub(super) fn client_verifier(
        &self,
        provider: &CryptoProvider,
    ) -> Result<Option<Arc<PinnedRawKeys>>> {
        if self.client_public_key.is_empty() {
            return Ok(None);
        }
        PinnedRawKeys::load(
            &self.client_public_key,
            provider.signature_verification_algorithms,
        )
        .map(Some)
    }
}

/// Re-encodes a `SubjectPublicKeyInfo`, so that keys compare by value.
fn canonical_spki(der: &[u8]) -> Option<Vec<u8>> {
    PublicKey::from_spki_der(der).ok()?.to_spki_der().ok()
}

/// Accepts a peer presenting one of the pinned raw public keys, and
/// verifies its handshake signatures with that key.
#[derive(Debug)]
pub(crate) struct PinnedRawKeys {
    /// The pinned keys, re-encoded.
    keys: Vec<Vec<u8>>,
    /// The provider's signature verification algorithms.
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedRawKeys {
    /// The keys in `paths`, each one usable in TLS: a pinned SLH-DSA or
    /// composite ML-DSA key could never authenticate a peer, so it is
    /// refused here rather than failing every handshake.
    fn load(paths: &[PathBuf], algorithms: WebPkiSupportedAlgorithms) -> Result<Arc<Self>> {
        let keys = paths
            .iter()
            .map(|path| {
                let key = load_public_key(path)?;
                key.check_tls_usable(path)?;
                key.to_spki_der()
            })
            .collect::<Result<_>>()?;
        Ok(Arc::new(Self { keys, algorithms }))
    }

    /// The pinned copy of the peer's key, if it is a pinned raw public
    /// key: signatures are verified with that copy, not with the bytes the
    /// peer sent.
    fn pinned(&self, end_entity: &CertificateDer<'_>) -> TlsResult<SubjectPublicKeyInfoDer<'_>> {
        let presented = canonical_spki(end_entity.as_ref())
            .ok_or(CertificateError::ApplicationVerificationFailure)?;
        self.keys
            .iter()
            .find(|key| **key == presented)
            .map(|key| SubjectPublicKeyInfoDer::from(key.as_slice()))
            .ok_or_else(|| CertificateError::ApplicationVerificationFailure.into())
    }
}

impl ServerCertVerifier for PinnedRawKeys {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> TlsResult<ServerCertVerified> {
        if !intermediates.is_empty() {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        self.pinned(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> TlsResult<HandshakeSignatureValid> {
        verify_tls12_signature_with_raw_key(message, &self.pinned(cert)?, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> TlsResult<HandshakeSignatureValid> {
        verify_tls13_signature_with_raw_key(message, &self.pinned(cert)?, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for PinnedRawKeys {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> TlsResult<ClientCertVerified> {
        if !intermediates.is_empty() {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        self.pinned(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> TlsResult<HandshakeSignatureValid> {
        verify_tls12_signature_with_raw_key(message, &self.pinned(cert)?, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> TlsResult<HandshakeSignatureValid> {
        verify_tls13_signature_with_raw_key(message, &self.pinned(cert)?, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Presents one private key's raw public key, as a server or a client.
#[derive(Debug)]
pub(crate) struct RawKey(Arc<CertifiedKey>);

impl RawKey {
    /// The key at `path`, loaded into `provider`.
    fn load(path: &Path, provider: &CryptoProvider) -> Result<Arc<Self>> {
        let private = load_private_key(path)?;
        private.check_tls_usable(path)?;
        let spki = private.public_key().to_spki_der()?;
        let mut pkcs8 = private.to_pkcs8_der()?;
        // Moved, not copied: the loaded key wipes it.
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::mem::take(&mut pkcs8.0)));
        let key = provider
            .key_provider
            .load_private_key(der)
            .map_err(|e| Error::new(format!("{}: unusable key: {e}", path.display())))?;
        Ok(Arc::new(Self(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(spki)],
            key,
        )))))
    }
}

impl ResolvesServerCert for RawKey {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

impl ResolvesClientCert for RawKey {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}
