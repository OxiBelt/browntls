//! Server certificate verification against a root store.

use alloc::vec::Vec;
use core::fmt;

use browntls_pki::{
    CertRevocationList, CertificateDer, CertificateRevocationListDer, ExpirationPolicy,
    OwnedCertRevocationList, RevocationCheckDepth, RevocationOptionsBuilder, ServerName, UnixTime,
    UnknownStatusPolicy,
};

use super::anchors::RootCertStore;
use super::verify::{
    ParsedCertificate, WebPkiSupportedAlgorithms, verify_cert_for_usage, verify_server_identity,
    verify_server_name,
};
use super::{VerifierBuilderError, crl_error};
use crate::crypto::CryptoProvider;
use crate::enums::SignatureScheme;
use crate::error::Error;
use crate::log::trace;
use crate::revocation::policy::{CrlConfig, PathRequest};
use crate::revocation::{
    CertificateEvidence, PeerEvidence, RevocationCheck, RevocationPolicy, require_local,
};
use crate::sync::Arc;
use crate::transparency::{CtV2Requirements, TransparencyStatus};
use crate::verify::{
    CertificateIdentity, DigitallySignedStruct, HandshakeSignatureValid,
    ServerCertVerificationContext, ServerCertVerified, ServerCertVerifier,
    ServerCertificateVerification,
};

/// Builds a [`WebPkiServerVerifier`].
#[derive(Debug, Clone)]
pub struct ServerCertVerifierBuilder {
    roots: Arc<RootCertStore>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    revocation_check_depth: RevocationCheckDepth,
    unknown_revocation_policy: UnknownStatusPolicy,
    revocation_expiration_policy: ExpirationPolicy,
    revocation_policy: Option<RevocationPolicy>,
    transparency: Option<CtV2Requirements>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifierBuilder {
    pub(crate) fn new(
        roots: Arc<RootCertStore>,
        supported_algs: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            roots,
            crls: Vec::new(),
            revocation_check_depth: RevocationCheckDepth::Chain,
            unknown_revocation_policy: UnknownStatusPolicy::Deny,
            revocation_expiration_policy: ExpirationPolicy::Ignore,
            revocation_policy: None,
            transparency: None,
            supported_algs,
        }
    }

    /// Requires Certificate Transparency 2.0 (RFC 9162) evidence for the
    /// server's certificate, as `requirements` describe, from the TLS
    /// `transparency_info` extension, a stapled OCSP response and the
    /// certificate itself. The verifier then asks the client to offer the
    /// extension ([`ServerCertVerifier::requests_transparency_info`]) and
    /// reports what it verified on the connection. See the
    /// [`transparency` module](crate::transparency).
    /// Direct callers must supply an explicit verification context with
    /// [`ServerCertVerifier::verify_server_cert_with_context`].
    ///
    /// Each log is checked by [`Self::build`], which also refuses two logs
    /// sharing an ID or a key.
    pub fn with_certificate_transparency(mut self, requirements: CtV2Requirements) -> Self {
        self.transparency = Some(requirements);
        self
    }

    /// Requires the revocation status of the server's certificates under
    /// `policy`, from the CRLs of this builder, stapled OCSP responses,
    /// CRLite and, if the policy allows them, live OCSP queries.
    ///
    /// The CRL options of this builder keep their meaning: unless
    /// [`Self::allow_unknown_revocation_status`] is set, every certificate
    /// they apply to must be covered by a CRL, whatever other evidence
    /// exists.
    pub fn with_revocation_policy(mut self, policy: RevocationPolicy) -> Self {
        self.revocation_policy = Some(policy);
        self
    }

    /// Adds CRLs to check revocation against. With any CRL present, every
    /// certificate in the chain must have a determinable revocation status.
    pub fn with_crls(
        mut self,
        crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
    ) -> Self {
        self.crls.extend(crls);
        self
    }

    /// Checks only the end-entity certificate against the CRLs.
    pub fn only_check_end_entity_revocation(mut self) -> Self {
        self.revocation_check_depth = RevocationCheckDepth::EndEntity;
        self
    }

    /// Accepts certificates whose revocation status no CRL covers.
    pub fn allow_unknown_revocation_status(mut self) -> Self {
        self.unknown_revocation_policy = UnknownStatusPolicy::Allow;
        self
    }

    /// Rejects CRLs past their `nextUpdate`.
    pub fn enforce_revocation_expiration(mut self) -> Self {
        self.revocation_expiration_policy = ExpirationPolicy::Enforce;
        self
    }

    /// Finishes the verifier.
    pub fn build(self) -> Result<Arc<WebPkiServerVerifier>, VerifierBuilderError> {
        if self.roots.is_empty() {
            return Err(VerifierBuilderError::NoRootAnchors);
        }
        let crls = self
            .crls
            .iter()
            .map(|der| {
                OwnedCertRevocationList::from_der(der.as_ref()).map(CertRevocationList::from)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(crl_error)?;
        if let Some(requirements) = &self.transparency {
            requirements.check()?;
        }
        let mut verifier = WebPkiServerVerifier::new(
            self.roots,
            crls,
            self.revocation_check_depth,
            self.unknown_revocation_policy,
            self.revocation_expiration_policy,
            self.supported_algs,
        );
        verifier.revocation_policy = self.revocation_policy;
        verifier.transparency = self.transparency;
        Ok(Arc::new(verifier))
    }
}

/// Verifies server certificates by building a path to a trusted root,
/// checking the server name against the subject alternative names, and
/// optionally checking revocation.
pub struct WebPkiServerVerifier {
    roots: Arc<RootCertStore>,
    crls: Arc<Vec<CertRevocationList<'static>>>,
    revocation_check_depth: RevocationCheckDepth,
    unknown_revocation_policy: UnknownStatusPolicy,
    revocation_expiration_policy: ExpirationPolicy,
    revocation_policy: Option<RevocationPolicy>,
    transparency: Option<CtV2Requirements>,
    supported: WebPkiSupportedAlgorithms,
}

impl WebPkiServerVerifier {
    /// Starts a builder using the process-default provider's algorithms.
    #[cfg(feature = "std")]
    pub fn builder(roots: Arc<RootCertStore>) -> ServerCertVerifierBuilder {
        let algs = CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms)
            .or_else(Self::crate_default_algorithms)
            .unwrap_or(EMPTY_ALGORITHMS);
        Self::builder_with_provider_algorithms(roots, algs)
    }

    /// Starts a builder using `provider`'s algorithms.
    pub fn builder_with_provider(
        roots: Arc<RootCertStore>,
        provider: Arc<CryptoProvider>,
    ) -> ServerCertVerifierBuilder {
        Self::builder_with_provider_algorithms(roots, provider.signature_verification_algorithms)
    }

    fn builder_with_provider_algorithms(
        roots: Arc<RootCertStore>,
        algs: WebPkiSupportedAlgorithms,
    ) -> ServerCertVerifierBuilder {
        ServerCertVerifierBuilder::new(roots, algs)
    }

    #[cfg(feature = "std")]
    fn crate_default_algorithms() -> Option<WebPkiSupportedAlgorithms> {
        #[cfg(all(feature = "rustcrypto", not(feature = "native")))]
        {
            return Some(crate::crypto::rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13);
        }
        #[allow(unreachable_code)]
        None
    }

    pub(crate) fn new_without_revocation(
        roots: impl Into<Arc<RootCertStore>>,
        supported: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self::new(
            roots,
            Vec::new(),
            RevocationCheckDepth::Chain,
            UnknownStatusPolicy::Allow,
            ExpirationPolicy::Ignore,
            supported,
        )
    }

    pub(crate) fn new(
        roots: impl Into<Arc<RootCertStore>>,
        crls: Vec<CertRevocationList<'static>>,
        revocation_check_depth: RevocationCheckDepth,
        unknown_revocation_policy: UnknownStatusPolicy,
        revocation_expiration_policy: ExpirationPolicy,
        supported: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            roots: roots.into(),
            crls: Arc::new(crls),
            revocation_check_depth,
            unknown_revocation_policy,
            revocation_expiration_policy,
            revocation_policy: None,
            transparency: None,
            supported,
        }
    }

    /// Verifies the path, with the builder's CRLs, and the server name,
    /// then the Certificate Transparency 2.0 requirements, if any, against
    /// the issuer of the path that validated.
    fn verify_without_policy(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<ServerCertificateVerification, Error> {
        let cert = ParsedCertificate::try_from(end_entity)?;

        let crl_refs: Vec<&CertRevocationList<'_>> = self.crls.iter().collect();
        let revocation = if self.crls.is_empty() {
            None
        } else {
            RevocationOptionsBuilder::new(&crl_refs).ok().map(|b| {
                b.with_depth(self.revocation_check_depth)
                    .with_status_policy(self.unknown_revocation_policy)
                    .with_expiration_policy(self.revocation_expiration_policy)
                    .build()
            })
        };

        let path = verify_cert_for_usage(
            &cert,
            &self.roots.roots,
            intermediates,
            now,
            self.supported.all,
            browntls_pki::KeyUsage::server_auth(),
            revocation,
        )?;

        let ocsp_response = crate::revocation::leaf_evidence(evidence)
            .ocsp
            .unwrap_or_default();
        if !ocsp_response.is_empty() {
            // Stapled responses are passed through to the application via
            // the verifier API; this verifier does not interpret them.
            trace!("Unvalidated OCSP response: {:?}", ocsp_response.len());
        }

        let matched_reference = verify_identity(&cert, identity)?;
        let transparency = self
            .transparency_context()
            .map(|context| {
                let issuer = super::transparency::Issuer::of(&path);
                context.verify_issued(&issuer, end_entity, evidence, now)
            })
            .transpose()?;
        Ok(ServerCertificateVerification {
            revocation: RevocationCheck::Complete(None),
            transparency,
            matched_reference: Some(matched_reference),
        })
    }

    fn transparency_context(&self) -> Option<super::transparency::Context<'_>> {
        Some(super::transparency::Context {
            requirements: self.transparency.as_ref()?,
            roots: &self.roots.roots,
            algs: self.supported.all,
            crls: &self.crls,
        })
    }

    /// Runs the Certificate Transparency 2.0 requirements, if any, over a
    /// certificate whose path a revocation policy validated.
    fn verify_transparency(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<Option<TransparencyStatus>, Error> {
        let Some(context) = self.transparency_context() else {
            return Ok(None);
        };
        context
            .verify(end_entity, intermediates, evidence, now)
            .map(Some)
    }

    /// Verifies the chain under `policy`. The `context` says whether the
    /// caller can transport the OCSP queries of a pending result, and
    /// whether a revoked staple for any certificate is fatal (RFC 6961).
    #[allow(clippy::too_many_arguments)]
    fn verify_with_policy(
        &self,
        policy: &RevocationPolicy,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        context: ServerCertVerificationContext,
    ) -> Result<ServerCertificateVerification, Error> {
        let allow_live = context.allow_live();
        let cert = ParsedCertificate::try_from(end_entity)?;
        let (server_name, matched_reference) = match identity {
            CertificateIdentity::Name(name) => (Some(name), 0),
            CertificateIdentity::Service(_) => (None, verify_identity(&cert, identity)?),
        };
        let revocation = policy.verify_path(&PathRequest {
            end_entity: &cert,
            roots: &self.roots.roots,
            intermediates,
            now,
            algs: self.supported.all,
            usage: browntls_pki::KeyUsage::server_auth(),
            crls: CrlConfig {
                crls: &self.crls,
                depth: self.revocation_check_depth,
                unknown_status: self.unknown_revocation_policy,
                expiration: self.revocation_expiration_policy,
            },
            server_name,
            evidence,
            allow_live,
            revoked_staples_fatal: context.acknowledged_status_request_v2(),
        })?;
        let revocation = if allow_live {
            revocation
        } else {
            RevocationCheck::Complete(require_local(revocation)?)
        };
        let transparency = self.verify_transparency(end_entity, intermediates, evidence, now)?;
        Ok(ServerCertificateVerification {
            revocation,
            transparency,
            matched_reference: Some(matched_reference),
        })
    }
}

fn verify_identity(
    cert: &ParsedCertificate<'_>,
    identity: CertificateIdentity<'_>,
) -> Result<usize, Error> {
    match identity {
        CertificateIdentity::Name(name) => {
            verify_server_name(cert, name)?;
            Ok(0)
        }
        CertificateIdentity::Service(policy) => {
            let matched = verify_server_identity(cert, policy)?;
            policy
                .references()
                .iter()
                .position(|reference| core::ptr::eq(reference, matched))
                .ok_or_else(|| Error::General("certificate identity match is missing".into()))
        }
    }
}

/// Placeholder algorithm table for a build with no default provider.
static EMPTY_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[],
    mapping: &[],
};

impl ServerCertVerifier for WebPkiServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let leaf = [CertificateEvidence {
            ocsp: Some(ocsp_response),
            ..Default::default()
        }];
        self.verify_server_cert_with_identity(
            end_entity,
            intermediates,
            CertificateIdentity::Name(server_name),
            &leaf,
            now,
            false,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_server_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_server_cert_with_transparency(
            end_entity,
            intermediates,
            server_name,
            evidence,
            now,
        )
        .map(|(check, _)| check)
    }

    fn verify_server_cert_with_transparency(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<(RevocationCheck, Option<TransparencyStatus>), Error> {
        let verification = self.verify_server_cert_with_identity(
            end_entity,
            intermediates,
            CertificateIdentity::Name(server_name),
            evidence,
            now,
            true,
        )?;
        Ok((verification.revocation, verification.transparency))
    }

    fn verify_server_cert_with_identity(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        allow_live: bool,
    ) -> Result<ServerCertificateVerification, Error> {
        if self.transparency.is_some() {
            return Err(Error::InvalidCertificate(
                crate::CertificateError::TransparencyOfferRequired,
            ));
        }
        self.verify_server_cert_with_context(
            end_entity,
            intermediates,
            identity,
            evidence,
            now,
            ServerCertVerificationContext::LocalEvidence { allow_live },
        )
    }

    fn verify_server_cert_with_context(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        context: ServerCertVerificationContext,
    ) -> Result<ServerCertificateVerification, Error> {
        if self.transparency.is_some()
            && matches!(
                context,
                ServerCertVerificationContext::TlsHandshake {
                    offered_transparency_info: false,
                    ..
                } | ServerCertVerificationContext::TlsHandshake {
                    offered_status_request: false,
                    ..
                }
            )
        {
            return Err(Error::InvalidCertificate(
                crate::CertificateError::TransparencyOfferRequired,
            ));
        }
        match &self.revocation_policy {
            Some(policy) => self.verify_with_policy(
                policy,
                end_entity,
                intermediates,
                identity,
                evidence,
                now,
                context,
            ),
            None => self.verify_without_policy(end_entity, intermediates, identity, evidence, now),
        }
    }

    fn revocation_enabled(&self) -> bool {
        self.revocation_policy.is_some()
    }

    fn requests_transparency_info(&self) -> bool {
        self.transparency.is_some()
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        super::verify::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        super::verify::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Without the legacy schemes of RFC 9963, which the algorithms may
        // map for a server's client verifier: no server signs with them.
        let mut schemes = self.supported.supported_schemes();
        schemes.retain(|scheme| !scheme.is_rsa_pkcs1_legacy());
        schemes
    }

    fn verify_tls13_signature_with_delegated_key(
        &self,
        message: &[u8],
        public_key: &browntls_pki::SubjectPublicKeyInfoDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        super::verify::verify_tls13_signature_with_raw_key(
            message,
            public_key,
            dss,
            &self.supported,
        )
    }
}

impl fmt::Debug for WebPkiServerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebPkiServerVerifier")
            .field("roots", &self.roots)
            .field("crls", &self.crls.len())
            .field("revocation_check_depth", &self.revocation_check_depth)
            .field("unknown_revocation_policy", &self.unknown_revocation_policy)
            .field(
                "revocation_expiration_policy",
                &self.revocation_expiration_policy,
            )
            .field("revocation_policy", &self.revocation_policy)
            .field("transparency", &self.transparency)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> Arc<RootCertStore> {
        let anchor = browntls_pki::TrustAnchor {
            subject: browntls_pki::Der::from_slice(&[]),
            subject_public_key_info: browntls_pki::Der::from_slice(&[]),
            name_constraints: None,
        };
        Arc::new([anchor.to_owned()].into_iter().collect())
    }

    #[test]
    fn builder_requires_roots() {
        let b = ServerCertVerifierBuilder::new(Arc::new(RootCertStore::empty()), EMPTY_ALGORITHMS);
        assert!(matches!(
            b.build(),
            Err(VerifierBuilderError::NoRootAnchors)
        ));
        let v = ServerCertVerifierBuilder::new(roots(), EMPTY_ALGORITHMS)
            .only_check_end_entity_revocation()
            .allow_unknown_revocation_status()
            .enforce_revocation_expiration()
            .build()
            .unwrap();
        assert!(v.supported_verify_schemes().is_empty());
        assert!(alloc::format!("{v:?}").contains("EndEntity"));
    }

    #[test]
    fn crls_must_parse() {
        let b = ServerCertVerifierBuilder::new(roots(), EMPTY_ALGORITHMS)
            .with_crls([CertificateRevocationListDer::from(alloc::vec![1u8, 2, 3])]);
        assert!(matches!(
            b.build(),
            Err(VerifierBuilderError::InvalidCrl(_))
        ));
    }
}
