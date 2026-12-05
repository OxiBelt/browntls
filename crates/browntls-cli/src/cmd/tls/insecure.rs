//! The server certificate verifier of `connect --insecure`: it accepts any
//! certificate chain for any name, but still checks the server's handshake
//! signature with the key of the certificate it sent, so the session is at
//! least bound to whoever holds that key.

use browntls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use browntls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use browntls::pki_types::{CertificateDer, ServerName, UnixTime};
use browntls::{DigitallySignedStruct, Error, SignatureScheme};

/// The warning printed whenever `--insecure` is in effect.
pub(crate) const WARNING: &str = "warning: --insecure: the server's certificate is not \
     checked; anyone on the network path can impersonate the server";

/// Accepts every server certificate; verifies handshake signatures.
#[derive(Debug)]
pub(crate) struct AcceptAnyServerCertificate {
    /// The provider's signature verification algorithms.
    algorithms: WebPkiSupportedAlgorithms,
}

impl AcceptAnyServerCertificate {
    /// A verifier that checks handshake signatures with `algorithms`.
    pub(crate) fn new(algorithms: WebPkiSupportedAlgorithms) -> Self {
        Self { algorithms }
    }
}

impl ServerCertVerifier for AcceptAnyServerCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Deliberately no check: this is what `--insecure` asks for.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use browntls::crypto::native;

    use super::*;
    use crate::key::{KeyAlgorithm, PrivateKey, SignOptions};
    use crate::x509::build::{CertFields, certificate};
    use crate::x509::name;

    /// An Ed25519 key and a self-signed certificate for it.
    fn key_and_cert() -> (PrivateKey, CertificateDer<'static>) {
        let key = PrivateKey::generate(KeyAlgorithm::Ed25519, 0).unwrap();
        let subject = name::parse("CN=insecure test").unwrap().der;
        let fields = CertFields {
            issuer: subject.clone(),
            subject,
            serial: vec![1],
            not_before: 0,
            not_after: 1,
            spki: key.public_key().to_spki_der().unwrap(),
            extensions: Vec::new(),
        };
        let cert = certificate(&fields, &key, &SignOptions::default()).unwrap();
        (key, CertificateDer::from(cert))
    }

    #[test]
    fn accepts_any_certificate_but_checks_signatures() {
        let verifier = AcceptAnyServerCertificate::new(
            native::default_provider().signature_verification_algorithms,
        );
        let (key, cert) = key_and_cert();
        // An expired, self-signed certificate for another name passes.
        let name = ServerName::try_from("example.com").unwrap();
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        // The handshake signature must still come from the certificate's
        // key.
        let message = b"handshake transcript";
        let mut signature = key.sign(message, &SignOptions::default()).unwrap();
        let good = DigitallySignedStruct::new(SignatureScheme::ED25519, signature.clone());
        assert!(
            verifier
                .verify_tls13_signature(message, &cert, &good)
                .is_ok()
        );
        assert!(
            verifier
                .verify_tls12_signature(message, &cert, &good)
                .is_ok()
        );
        signature[0] ^= 1;
        let bad = DigitallySignedStruct::new(SignatureScheme::ED25519, signature);
        assert!(
            verifier
                .verify_tls13_signature(message, &cert, &bad)
                .is_err()
        );
        assert!(
            verifier
                .verify_tls12_signature(message, &cert, &bad)
                .is_err()
        );
        assert!(
            verifier
                .supported_verify_schemes()
                .contains(&SignatureScheme::ED25519)
        );
    }
}
