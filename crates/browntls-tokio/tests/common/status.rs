//! A verifier that waits for a certificate status response, for the
//! adapters that answer its query.

use std::sync::Arc;

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use browntls_core::pki_types::{CertificateDer, ServerName, UnixTime};
use browntls_core::revocation::{
    PeerEvidence, RevocationCheck, RevocationResponse, RevocationStatus,
};
use browntls_core::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    SupportedProtocolVersion,
};

use super::{Pki, provider};

/// The response the verifier below takes for "good".
pub const GOOD: &[u8] = &[0x30, 0x03, 0x0A, 0x01, 0x00];

/// Verifies the chain, then asks for a status response and accepts
/// [`GOOD`] only.
#[derive(Debug)]
struct AsksForStatus {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for AsksForStatus {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_server_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_server_cert(end_entity, intermediates, server_name, &[], now)?;
        Ok(RevocationCheck::pending(
            [7; 32],
            vec!["http://ocsp.invalid/".into()],
            vec![0x30, 0x01, 0x07],
            |response| match response {
                RevocationResponse::Der(der) if der == GOOD => {
                    Ok(RevocationCheck::Complete(Some(RevocationStatus::Good)))
                }
                RevocationResponse::Der(_) => Err(Error::InvalidCertificate(
                    CertificateError::InvalidOcspResponse,
                )),
                _ => Err(Error::InvalidCertificate(
                    CertificateError::UnknownRevocationStatus,
                )),
            },
        ))
    }

    fn revocation_enabled(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A client configuration with the verifier above.
pub fn client_config(pki: &Pki, version: &'static SupportedProtocolVersion) -> ClientConfig {
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
        .build()
        .unwrap();
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AsksForStatus { inner }))
        .with_no_client_auth()
}
