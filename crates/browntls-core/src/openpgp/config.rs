//! What the application configures: trust decisions, its own credential,
//! and the client and server settings.

use alloc::vec::Vec;
use core::fmt::Debug;

use browntls_pki::{ServerName, UnixTime};

use super::{Fingerprint, KeyId, OpenPgpCertificate, OpenPgpError, OpenPgpHashes, OpenPgpPeer};
use crate::crypto::CryptoProvider;
use crate::error::{CertificateError, Error};
use crate::sign::{CertifiedKey, SigningKey};
use crate::sync::Arc;

/// Decides whether to trust a peer's OpenPGP certificate.
///
/// The library calls it after [`OpenPgpCertificate::validate`] accepted the
/// certificate, and verifies the peer's handshake signature with
/// [`OpenPgpPeer::subject_public_key_info`] whatever it returns. Web of
/// trust, user ID matching and any other identity check are the
/// verifier's (RFC 6091 §4).
pub trait OpenPgpVerifier: Debug + Send + Sync {
    /// Accepts `peer`, or refuses it with the error whose alert the peer
    /// receives (for example `CertificateError::UnknownIssuer`,
    /// unknown_ca). `server_name` is the name a client connects to; a
    /// server verifying a client gets `None`.
    fn verify_peer(
        &self,
        peer: &OpenPgpPeer,
        server_name: Option<&ServerName<'_>>,
        now: UnixTime,
    ) -> Result<(), Error>;
}

/// Trusts the certificates whose primary key fingerprint is one of a fixed
/// set, and no other (unknown_ca).
#[derive(Clone, Debug)]
pub struct PinnedOpenPgpVerifier {
    /// The trusted primary key fingerprints.
    pub fingerprints: Vec<Fingerprint>,
}

impl OpenPgpVerifier for PinnedOpenPgpVerifier {
    fn verify_peer(
        &self,
        peer: &OpenPgpPeer,
        _server_name: Option<&ServerName<'_>>,
        _now: UnixTime,
    ) -> Result<(), Error> {
        match self.fingerprints.contains(&peer.fingerprint()) {
            true => Ok(()),
            false => Err(CertificateError::UnknownIssuer.into()),
        }
    }
}

/// Finds a certificate by its primary key fingerprint, for a peer that
/// sent only the fingerprint (`subkey_cert_fingerprint`, RFC 6091 §3.3).
///
/// Called during the handshake, synchronously: it should look in a local
/// store, not fetch over the network (RFC 6091 §4 refers to RFC 6066 §5
/// for the risks). Without a resolver, or when it finds nothing, the
/// handshake fails with certificate_unobtainable. What it returns goes
/// through the same validation as a certificate sent in full, and must
/// have that fingerprint.
pub trait ResolvesOpenPgpFingerprint: Debug + Send + Sync {
    /// The certificate with this primary key fingerprint, if known.
    fn resolve(&self, fingerprint: &Fingerprint) -> Option<Vec<u8>>;
}

/// This endpoint's OpenPGP certificate, the key ID of the key that signs
/// its handshakes, and that key.
#[derive(Debug)]
pub struct OpenPgpCredential {
    certificate: Vec<u8>,
    /// The primary key fingerprint, sent in place of the certificate by
    /// `send_fingerprint`.
    pub(super) fingerprint: Fingerprint,
    key_id: KeyId,
    /// The signing key, with no X.509 chain, as the handshake code takes
    /// keys.
    key: Arc<CertifiedKey>,
}

impl OpenPgpCredential {
    /// Checks that `certificate` is usable for TLS with the key `key_id`
    /// (as [`OpenPgpCertificate::validate`] does, without expiry checks)
    /// and that `key` is that key when the key exposes its public half.
    pub fn new(
        certificate: Vec<u8>,
        key_id: KeyId,
        key: Arc<dyn SigningKey>,
        provider: &CryptoProvider,
        hashes: &OpenPgpHashes,
    ) -> Result<Self, Error> {
        let parsed = OpenPgpCertificate::parse(&certificate, hashes)?;
        let peer = parsed.validate(
            key_id,
            &provider.signature_verification_algorithms,
            hashes,
            None,
        )?;
        if let Some(public) = key.public_key()
            && public.as_ref() != peer.subject_public_key_info().as_ref()
        {
            return Err(OpenPgpError::KeyMismatch.into());
        }
        Ok(Self {
            certificate,
            fingerprint: peer.fingerprint(),
            key_id,
            key: Arc::new(CertifiedKey::new(Vec::new(), key)),
        })
    }

    /// The certificate sent to peers.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The key ID sent with it.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    pub(crate) fn certified_key(&self) -> &Arc<CertifiedKey> {
        &self.key
    }
}

/// A client's OpenPGP settings
/// ([`ClientConfig::openpgp`](crate::ClientConfig::openpgp)).
///
/// With them, a client that offers TLS 1.2 (not over DTLS, and not with
/// raw public keys) sends `cert_type` with OpenPGP first and, when
/// `offer_x509`, X.509 second.
/// An explicit [`ClientServerIdentity`](crate::ClientServerIdentity) does not
/// offer OpenPGP: it uses X.509 when allowed, or excludes TLS 1.2 under an
/// OpenPGP-only policy. TLS 1.3 remains eligible.
///
/// The signature schemes the ClientHello offers are those of the
/// configuration's X.509 verifier
/// ([`ServerCertVerifier::supported_verify_schemes`](crate::client::danger::ServerCertVerifier::supported_verify_schemes)),
/// OpenPGP or not: it must list one the server's OpenPGP key signs with.
/// The built-in verifiers list every scheme of the provider.
#[derive(Clone, Debug)]
pub struct OpenPgpClientConfig {
    /// Decides on the server's certificate.
    pub verifier: Arc<dyn OpenPgpVerifier>,
    /// Sent when an OpenPGP server asks for a client certificate; without
    /// one the client answers with `empty_cert`.
    pub credential: Option<Arc<OpenPgpCredential>>,
    /// Finds a server certificate sent as a fingerprint.
    pub fingerprint_resolver: Option<Arc<dyn ResolvesOpenPgpFingerprint>>,
    /// Hashes for fingerprints and signatures.
    pub hashes: OpenPgpHashes,
    /// Whether X.509 stays acceptable (offered after OpenPGP). Without it,
    /// a server that does not select OpenPGP is refused. Previously saved
    /// X.509 sessions are not resumed under this policy.
    pub offer_x509: bool,
    /// Whether the credential is sent as its fingerprint only
    /// (`subkey_cert_fingerprint`, RFC 6091 §3.3), for a server known to
    /// hold the certificate.
    pub send_fingerprint: bool,
}

impl OpenPgpClientConfig {
    /// Settings that trust what `verifier` trusts, with no client
    /// credential and no fingerprint resolver, still accepting X.509.
    pub fn new(verifier: Arc<dyn OpenPgpVerifier>, hashes: OpenPgpHashes) -> Self {
        Self {
            verifier,
            credential: None,
            fingerprint_resolver: None,
            hashes,
            offer_x509: true,
            send_fingerprint: false,
        }
    }
}

/// A server's OpenPGP settings
/// ([`ServerConfig::openpgp`](crate::ServerConfig::openpgp)).
///
/// The server selects OpenPGP for a TLS 1.2 (not DTLS) full handshake when
/// the client's `cert_type` lists it before any type the server can serve
/// otherwise, and when the client sent no raw public key extension. When
/// the X.509 client verifier offers client authentication, OpenPGP is
/// selected only with a `client_verifier`, so that client authentication
/// is never skipped.
#[derive(Clone, Debug)]
pub struct OpenPgpServerConfig {
    /// The server's certificate and key.
    pub credential: Arc<OpenPgpCredential>,
    /// Decides on client certificates: with one, the server asks OpenPGP
    /// clients for a certificate (with no certificate authorities, RFC
    /// 6091 §3.4).
    pub client_verifier: Option<Arc<dyn OpenPgpVerifier>>,
    /// Whether a client that sends `empty_cert` is refused
    /// (handshake_failure, RFC 6091 §3.5). It is refused as well when the
    /// X.509 client verifier makes client authentication mandatory.
    pub client_auth_mandatory: bool,
    /// Finds a client certificate sent as a fingerprint.
    pub fingerprint_resolver: Option<Arc<dyn ResolvesOpenPgpFingerprint>>,
    /// Hashes for fingerprints and signatures.
    pub hashes: OpenPgpHashes,
    /// Whether the credential is sent as its fingerprint only
    /// (`subkey_cert_fingerprint`, RFC 6091 §3.3), for clients known to
    /// hold the certificate. A client without it in its
    /// [`ResolvesOpenPgpFingerprint`] ends the handshake with
    /// `certificate_unobtainable`, so this suits only deployments that
    /// provision every client.
    pub send_fingerprint: bool,
}

impl OpenPgpServerConfig {
    /// Settings that present `credential` and do not ask for client
    /// certificates.
    pub fn new(credential: Arc<OpenPgpCredential>, hashes: OpenPgpHashes) -> Self {
        Self {
            credential,
            client_verifier: None,
            client_auth_mandatory: false,
            fingerprint_resolver: None,
            hashes,
            send_fingerprint: false,
        }
    }
}
