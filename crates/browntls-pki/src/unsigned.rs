//! Unsigned X.509 certificates (RFC 9925).
//!
//! An unsigned certificate carries subject information without an issuer's
//! proof: its `signatureAlgorithm` and `tbsCertificate.signature` are
//! [`ALGORITHM`] (`id-alg-unsigned`, parameters absent) and its
//! `signatureValue` is an empty `BIT STRING`. It takes the place of a
//! self-signed certificate where nobody checks the self-signature, such as
//! a trust anchor, and lets a key that cannot or should not sign (a KEM
//! key, or an end entity's TLS key) appear in a certificate.
//!
//! # Consuming
//!
//! RFC 9925 section 4: an `id-alg-unsigned` signature is always invalid.
//! Every X.509 signature check in this crate (certificate paths, CRLs, OCSP
//! responses and their responder certificates, and
//! [`SignedData::verify_signature`](crate::SignedData::verify_signature))
//! refuses it with [`Error::UnsupportedSignatureAlgorithm`], as for any
//! unrecognised algorithm, whatever the supplied
//! [`SignatureVerificationAlgorithm`](crate::SignatureVerificationAlgorithm)s
//! claim to support. An unsigned certificate is therefore never accepted
//! as an end entity or intermediate of a path.
//!
//! Where no signature is checked, unsigned certificates are accepted:
//! [`Cert`](crate::Cert) parses them and
//! [`anchor_from_trusted_cert`](crate::anchor_from_trusted_cert) turns one
//! into a trust anchor exactly as it does a self-signed certificate (whose
//! signature it does not check either). [`Cert::is_unsigned`] tells them
//! apart, for an application that classifies certificates by
//! self-signedness (section 4). Unlike a self-signature, the empty
//! signature guards against no corruption (section 5): keep trust anchors
//! intact by other means.
//!
//! # Constructing
//!
//! The issuer may repeat the subject or be [`PLACEHOLDER_ISSUER`] (section
//! 3.2); the certificate is neither self-signed nor self-issued either way.
//! `issuerUniqueID` must be absent, and the authority key identifier and
//! issuer alternative name extensions should be (section 3.3).
//!
//! [`Error::UnsupportedSignatureAlgorithm`]: crate::Error::UnsupportedSignatureAlgorithm
//! [`Cert::is_unsigned`]: crate::Cert::is_unsigned

use crate::alg_id::AlgorithmIdentifier;

/// `id-alg-unsigned` (1.3.6.1.5.5.7.6.36) with its parameters absent, the
/// only form RFC 9925 section 3.1 allows: the contents of the
/// `AlgorithmIdentifier`, as the [`alg_id`](crate::alg_id) constants hold
/// them.
pub const ALGORITHM: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(ALGORITHM_OID_TLV);

/// The `OBJECT IDENTIFIER` element of `id-alg-unsigned`, tag and length
/// included.
const ALGORITHM_OID_TLV: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24];

/// The encoded contents of `id-rdna-unsigned` (1.3.6.1.5.5.7.25.1), the
/// attribute type of the placeholder issuer name.
pub const RDNA_UNSIGNED_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x01];

/// The placeholder issuer `Name` of RFC 9925 section 3.2, complete DER: one
/// relative distinguished name of one `id-rdna-unsigned` attribute whose
/// value is an empty `UTF8String` (`1.3.6.1.5.5.7.25.1=#0C00` in RFC 4514
/// form).
pub const PLACEHOLDER_ISSUER: &[u8] = &[
    0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x01,
    0x0c, 0x00,
];

/// Whether the contents of a signature `AlgorithmIdentifier` name
/// `id-alg-unsigned`, with or without (invalid) parameters.
#[must_use]
pub fn is_unsigned_algorithm(algorithm: &[u8]) -> bool {
    algorithm.starts_with(ALGORITHM_OID_TLV)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        assert_eq!(ALGORITHM.as_bytes(), ALGORITHM_OID_TLV);
        assert!(is_unsigned_algorithm(ALGORITHM.as_bytes()));
        // Parameters do not make it a signature algorithm.
        assert!(is_unsigned_algorithm(
            &[ALGORITHM_OID_TLV, &[0x05, 0x00]].concat()
        ));
        assert!(!is_unsigned_algorithm(crate::alg_id::ED25519.as_bytes()));
        // A longer OID under the same arc is another algorithm.
        let mut longer = ALGORITHM_OID_TLV.to_vec();
        longer[1] = 0x09;
        longer.push(0x01);
        assert!(!is_unsigned_algorithm(&longer));
        // The placeholder issuer is one RDN with an empty UTF8String.
        assert_eq!(&PLACEHOLDER_ISSUER[8..16], RDNA_UNSIGNED_OID);
        assert_eq!(&PLACEHOLDER_ISSUER[16..], &[0x0c, 0x00]);
    }
}
