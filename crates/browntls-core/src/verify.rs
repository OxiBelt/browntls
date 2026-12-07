//! Certificate and handshake-signature verification interfaces.

use alloc::vec::Vec;
use core::fmt::Debug;

use browntls_pki::{
    CertificateDer, ServerName, ServiceIdentity, SubjectPublicKeyInfoDer, UnixTime,
};

use crate::enums::SignatureScheme;
use crate::error::{Error, InvalidMessage};
use crate::msgs::base::PayloadU16;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::handshake::DistinguishedName;
use crate::revocation::{PeerEvidence, RevocationCheck, leaf_evidence};
use crate::transparency::TransparencyStatus;

/// A handshake signature was verified. Only verifiers can construct this.
#[derive(Debug)]
pub struct HandshakeSignatureValid(());

impl HandshakeSignatureValid {
    /// Asserts that a signature was verified.
    pub fn assertion() -> Self {
        Self(())
    }
}

/// A Finished message was verified.
#[derive(Debug)]
pub(crate) struct FinishedMessageVerified(());

impl FinishedMessageVerified {
    pub(crate) fn assertion() -> Self {
        Self(())
    }
}

/// A server certificate chain was verified.
#[derive(Debug)]
pub struct ServerCertVerified(());

impl ServerCertVerified {
    /// Asserts that a server certificate was verified.
    pub fn assertion() -> Self {
        Self(())
    }
}

/// A client certificate chain was verified.
#[derive(Debug)]
pub struct ClientCertVerified(());

impl ClientCertVerified {
    /// Asserts that a client certificate was verified.
    pub fn assertion() -> Self {
        Self(())
    }
}

/// The reference identities a server certificate must authenticate.
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum CertificateIdentity<'a> {
    /// The implicit DNS-ID or IP-ID of a legacy connection.
    Name(&'a ServerName<'a>),
    /// An explicit RFC 9525 reference set independent of the routing name.
    Service(&'a ServiceIdentity),
}

/// Where certificate verification is taking place.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerCertVerificationContext {
    /// Certificate authentication during a TLS, DTLS, or QUIC handshake.
    TlsHandshake {
        /// The effective ClientHello included `transparency_info`.
        offered_transparency_info: bool,
        /// The effective ClientHello included `status_request`.
        offered_status_request: bool,
        /// A TLS 1.2 or DTLS 1.2 server acknowledged `status_request_v2`
        /// (RFC 6961): an authenticated "revoked" response stapled for any
        /// certificate of the path must fail verification (§2.2), whatever
        /// the certificates a revocation policy otherwise covers. The
        /// WebPKI verifier then reports
        /// [`CertificateError::RevokedByStapledResponse`], whose alert is
        /// `bad_certificate_status_response`.
        ///
        /// [`CertificateError::RevokedByStapledResponse`]: crate::CertificateError::RevokedByStapledResponse
        acknowledged_status_request_v2: bool,
    },
    /// Explicit evidence evaluation outside handshake authentication.
    LocalEvidence {
        /// Permit a live revocation query if local evidence is insufficient.
        allow_live: bool,
    },
    /// Certificate authentication of an RFC 9261 exported authenticator.
    ExportedAuthenticator,
}

impl ServerCertVerificationContext {
    pub(crate) fn offered_transparency_info(self) -> bool {
        matches!(
            self,
            Self::TlsHandshake {
                offered_transparency_info: true,
                ..
            }
        )
    }

    pub(crate) fn acknowledged_status_request_v2(self) -> bool {
        matches!(
            self,
            Self::TlsHandshake {
                acknowledged_status_request_v2: true,
                ..
            }
        )
    }

    pub(crate) fn allow_live(self) -> bool {
        match self {
            Self::TlsHandshake { .. } => true,
            Self::LocalEvidence { allow_live } => allow_live,
            Self::ExportedAuthenticator => false,
        }
    }
}

/// Evidence and identity reported by a server certificate verifier.
#[derive(Debug)]
pub struct ServerCertificateVerification {
    /// The completed or pending revocation decision.
    pub revocation: RevocationCheck,
    /// The verified Certificate Transparency result, when available.
    pub transparency: Option<TransparencyStatus>,
    /// The matched reference index, or zero for an implicit DNS-ID or IP-ID.
    /// A verifier may omit the index only for implicit identities.
    pub matched_reference: Option<usize>,
}

/// Decides whether a server's certificate and handshake signatures are
/// acceptable.
pub trait ServerCertVerifier: Debug + Send + Sync {
    /// Verifies the server's certificate chain against `server_name` at `now`.
    ///
    /// `ocsp_response` is the stapled OCSP response, or empty.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error>;

    /// Verify the server certificate using the evidence presented with its
    /// chain.
    fn verify_server_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            leaf_evidence(evidence).ocsp.unwrap_or_default(),
            now,
        )?;
        Ok(RevocationCheck::Complete(None))
    }

    /// [`Self::verify_server_cert_with_evidence`], also returning what the
    /// verifier established about the certificate's Certificate
    /// Transparency 2.0 evidence (RFC 9162), which the connection reports
    /// ([`UnbufferedClientConnection::peer_transparency_status`]).
    ///
    /// The default calls [`Self::verify_server_cert_with_evidence`] and
    /// reports no transparency status. A WebPKI verifier configured with
    /// CT policy requires [`Self::verify_server_cert_with_context`].
    ///
    /// [`UnbufferedClientConnection::peer_transparency_status`]: crate::client::UnbufferedClientConnection::peer_transparency_status
    fn verify_server_cert_with_transparency(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<(RevocationCheck, Option<TransparencyStatus>), Error> {
        let check = self.verify_server_cert_with_evidence(
            end_entity,
            intermediates,
            server_name,
            evidence,
            now,
        )?;
        Ok((check, None))
    }

    /// Verifies the chain, evidence and certificate identity together.
    ///
    /// An explicit reference set requires an override. An override must
    /// verify the path and identify the reference it matched. When
    /// `allow_live` is false, only local revocation evidence may be used.
    fn verify_server_cert_with_identity(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        allow_live: bool,
    ) -> Result<ServerCertificateVerification, Error> {
        let CertificateIdentity::Name(name) = identity else {
            return Err(Error::General(
                "verifier does not support explicit service identities".into(),
            ));
        };
        let (revocation, transparency) = if allow_live {
            self.verify_server_cert_with_transparency(
                end_entity,
                intermediates,
                name,
                evidence,
                now,
            )?
        } else {
            self.verify_server_cert(
                end_entity,
                intermediates,
                name,
                leaf_evidence(evidence).ocsp.unwrap_or_default(),
                now,
            )?;
            (RevocationCheck::Complete(None), None)
        };
        Ok(ServerCertificateVerification {
            revocation,
            transparency,
            matched_reference: None,
        })
    }

    /// Verifies a certificate with its identity, evidence, and offer context.
    ///
    /// For handshake authentication the connection supplies the offer from
    /// the effective ClientHello. A wrapper around a verifier with CT policy
    /// must forward the context it received. Use
    /// [`ServerCertVerificationContext::LocalEvidence`] for standalone
    /// evaluation outside a handshake.
    ///
    /// The default delegates to [`Self::verify_server_cert_with_identity`].
    /// An exported authenticator with an implicit name uses
    /// [`Self::verify_server_cert`].
    fn verify_server_cert_with_context(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        context: ServerCertVerificationContext,
    ) -> Result<ServerCertificateVerification, Error> {
        if let (
            CertificateIdentity::Name(name),
            ServerCertVerificationContext::ExportedAuthenticator,
        ) = (identity, context)
        {
            self.verify_server_cert(
                end_entity,
                intermediates,
                name,
                leaf_evidence(evidence).ocsp.unwrap_or_default(),
                now,
            )?;
            return Ok(ServerCertificateVerification {
                revocation: RevocationCheck::Complete(None),
                transparency: None,
                matched_reference: None,
            });
        }
        self.verify_server_cert_with_identity(
            end_entity,
            intermediates,
            identity,
            evidence,
            now,
            context.allow_live(),
        )
    }

    /// Whether the client should offer the `transparency_info` extension
    /// (RFC 9162 §6.5), so that the server delivers Certificate
    /// Transparency 2.0 items in the handshake, passed to this verifier as
    /// [`CertificateEvidence::transparency_info`](crate::revocation::CertificateEvidence::transparency_info).
    /// RFC 9162 §8.1.6 forbids evaluating compliance when the extension
    /// was not offered. Ignored by a client whose verifier
    /// [requires raw public keys](Self::requires_raw_public_keys).
    ///
    /// A wrapper around a verifier with CT policy must forward this method
    /// and [`Self::verify_server_cert_with_context`].
    fn requests_transparency_info(&self) -> bool {
        false
    }

    /// Whether certificate authentication requires fresh revocation evaluation.
    ///
    /// Enabling this disables certificate-derived session resumption and offers
    /// the TLS signed-certificate-timestamp extension.
    fn revocation_enabled(&self) -> bool {
        false
    }

    /// Verifies a TLS 1.2 ServerKeyExchange signature.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error>;

    /// Verifies a TLS 1.3 CertificateVerify signature.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error>;

    /// The schemes this verifier can check; offered in `signature_algorithms`.
    ///
    /// The legacy RSASSA-PKCS1-v1_5 schemes of RFC 9963
    /// (`rsa_pkcs1_sha256_legacy` and the like) are never offered and
    /// never accepted in a server's `CertificateVerify`, even if listed
    /// here: they are for a client's `CertificateVerify` only.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme>;

    /// Whether the server must present a raw public key instead of a
    /// certificate (RFC 7250).
    fn requires_raw_public_keys(&self) -> bool {
        false
    }

    /// Subjects to send in `certificate_authorities`, if any.
    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        None
    }

    /// Verifies a TLS 1.3 CertificateVerify signature made with the key of
    /// a delegated credential (RFC 9345), given as a `SubjectPublicKeyInfo`.
    ///
    /// The default refuses, so a client with a verifier that does not
    /// implement this fails a handshake in which the server authenticates
    /// with a delegated credential; such a verifier should not be combined
    /// with `ClientConfig::enable_delegated_credentials`.
    fn verify_tls13_signature_with_delegated_key(
        &self,
        message: &[u8],
        public_key: &SubjectPublicKeyInfoDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let _ = (message, public_key, dss);
        Err(Error::General(
            "this certificate verifier cannot verify delegated credential signatures".into(),
        ))
    }
}

/// Decides whether a client's certificate and handshake signatures are
/// acceptable.
pub trait ClientCertVerifier: Debug + Send + Sync {
    /// Whether to send a CertificateRequest at all.
    fn offer_client_auth(&self) -> bool {
        true
    }

    /// Whether a client that sends no certificate is rejected.
    fn client_auth_mandatory(&self) -> bool {
        self.offer_client_auth()
    }

    /// Subjects to send in the CertificateRequest.
    fn root_hint_subjects(&self) -> &[DistinguishedName];

    /// Verifies the client's certificate chain at `now`.
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error>;

    /// Verify the client certificate using the evidence presented with its
    /// chain.
    fn verify_client_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_client_cert(end_entity, intermediates, now)?;
        Ok(RevocationCheck::Complete(None))
    }

    /// Whether certificate authentication requires fresh revocation evaluation.
    ///
    /// Enabling this disables certificate-derived session resumption and
    /// requests TLS 1.3 evidence from the client.
    fn revocation_enabled(&self) -> bool {
        false
    }

    /// Verifies a TLS 1.2 CertificateVerify signature.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error>;

    /// Verifies a TLS 1.3 CertificateVerify signature.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error>;

    /// The schemes this verifier can check; sent in the CertificateRequest.
    ///
    /// A TLS 1.3 CertificateRequest also lists the legacy RSASSA-PKCS1-v1_5
    /// schemes of RFC 9963 (`rsa_pkcs1_sha256_legacy`,
    /// `rsa_pkcs1_sha384_legacy`, `rsa_pkcs1_sha512_legacy`) that are
    /// among them, and the server then accepts a client's
    /// `CertificateVerify` signed with one, which
    /// [`Self::verify_tls13_signature`] must verify (see
    /// [`verify_tls13_client_signature`](crate::crypto::verify_tls13_client_signature)).
    /// That is an opt-in: RFC 9963 §3 says to leave them disabled by
    /// default, and the provider's default algorithms do not include
    /// them. A TLS 1.2 CertificateRequest never lists them.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme>;

    /// Whether the client must present a raw public key instead of a
    /// certificate (RFC 7250).
    fn requires_raw_public_keys(&self) -> bool {
        false
    }

    /// Verifies a TLS 1.3 CertificateVerify signature made with the key of
    /// a client's delegated credential (RFC 9345 §4.1.2), given as a
    /// `SubjectPublicKeyInfo`.
    ///
    /// The default refuses, so a server with a verifier that does not
    /// implement this fails a handshake in which the client authenticates
    /// with a delegated credential; such a verifier should not be combined
    /// with `ServerConfig::enable_delegated_credentials`.
    fn verify_tls13_signature_with_delegated_key(
        &self,
        message: &[u8],
        public_key: &SubjectPublicKeyInfoDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let _ = (message, public_key, dss);
        Err(Error::General(
            "this certificate verifier cannot verify delegated credential signatures".into(),
        ))
    }
}

/// A [`ClientCertVerifier`] that never requests client authentication.
#[derive(Debug)]
pub struct NoClientAuth;

impl ClientCertVerifier for NoClientAuth {
    fn offer_client_auth(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Err(Error::general("client authentication is not enabled"))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::general("client authentication is not enabled"))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::general("client authentication is not enabled"))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Vec::new()
    }
}

/// A signature and the scheme that produced it (RFC 8446 §4.4.3,
/// RFC 5246 §4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitallySignedStruct {
    /// The scheme.
    pub scheme: SignatureScheme,
    sig: PayloadU16,
}

impl DigitallySignedStruct {
    /// Builds a signature `sig` made with `scheme`.
    pub fn new(scheme: SignatureScheme, sig: Vec<u8>) -> Self {
        Self {
            scheme,
            sig: PayloadU16::new(sig),
        }
    }

    /// The signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.sig.0
    }
}

impl Codec<'_> for DigitallySignedStruct {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.scheme.encode(bytes);
        self.sig.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let scheme = SignatureScheme::read(r)?;
        let sig = PayloadU16::read(r)?;
        if sig.0.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self { scheme, sig })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dss_roundtrip() {
        let dss = DigitallySignedStruct::new(SignatureScheme::ED25519, alloc::vec![1, 2, 3]);
        assert_eq!(dss.get_encoding(), [0x08, 0x07, 0, 3, 1, 2, 3]);
        assert_eq!(
            DigitallySignedStruct::read_bytes(&dss.get_encoding()).unwrap(),
            dss
        );
        assert_eq!(
            DigitallySignedStruct::read_bytes(&[0x08, 0x07, 0, 0]),
            Err(InvalidMessage::IllegalEmptyValue)
        );
        assert_eq!(dss.signature(), [1, 2, 3]);
    }

    #[test]
    fn assertions_are_debug() {
        assert_eq!(
            alloc::format!("{:?}", ClientCertVerified::assertion()),
            "ClientCertVerified(())"
        );
        assert_eq!(
            alloc::format!("{:?}", ServerCertVerified::assertion()),
            "ServerCertVerified(())"
        );
        assert_eq!(
            alloc::format!("{:?}", HandshakeSignatureValid::assertion()),
            "HandshakeSignatureValid(())"
        );
        assert_eq!(
            alloc::format!("{:?}", FinishedMessageVerified::assertion()),
            "FinishedMessageVerified(())"
        );
        assert!(!NoClientAuth.offer_client_auth());
        assert!(!NoClientAuth.client_auth_mandatory());
    }
}
