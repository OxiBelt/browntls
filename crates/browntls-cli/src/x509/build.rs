//! Building and signing certificates (RFC 5280) and certification requests
//! (PKCS #10, RFC 2986).

use browntls_crypto::rand::{OsRng, SecureRandom};

use super::sigalg;
use super::time::DateTime;
use crate::der;
use crate::error::Result;
use crate::key::{PrivateKey, SignOptions};

/// `extensionRequest` (PKCS #9, RFC 2985 §5.4.2).
pub(crate) const OID_EXTENSION_REQUEST: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];

/// The fields of a certificate to issue.
#[derive(Clone, Debug)]
pub(crate) struct CertFields {
    /// The DER subject `Name`.
    pub(crate) subject: Vec<u8>,
    /// The DER issuer `Name`.
    pub(crate) issuer: Vec<u8>,
    /// The serial number's big-endian magnitude.
    pub(crate) serial: Vec<u8>,
    /// `notBefore`, in Unix seconds.
    pub(crate) not_before: u64,
    /// `notAfter`, in Unix seconds.
    pub(crate) not_after: u64,
    /// The subject's DER `SubjectPublicKeyInfo`.
    pub(crate) spki: Vec<u8>,
    /// Encoded `Extension`s.
    pub(crate) extensions: Vec<Vec<u8>>,
}

/// A random positive serial number of 16 octets (RFC 5280 §4.1.2.2 allows
/// up to 20; CA/Browser Forum rules ask for 64 random bits or more).
pub(crate) fn random_serial() -> Result<Vec<u8>> {
    let mut serial = vec![0u8; 16];
    OsRng.fill(&mut serial)?;
    // Positive, and the full 16 octets long.
    serial[0] = (serial[0] & 0x7f) | 0x01;
    Ok(serial)
}

/// Signs `tbs` with `signer` and wraps it as `SEQUENCE { tbs, algorithm,
/// signature }`.
fn sign_structure(
    tbs: &[u8],
    algorithm: &[u8],
    signer: &PrivateKey,
    options: &SignOptions,
) -> Result<Vec<u8>> {
    let signature = signer.sign(tbs, options)?;
    Ok(der::sequence(&[
        tbs,
        &der::tlv(der::tag::SEQUENCE, algorithm),
        &der::bit_string(&signature),
    ]))
}

/// Encodes and signs a version 3 certificate. `options` select the
/// signature scheme of `signer` as for `key sign`.
pub(crate) fn certificate(
    fields: &CertFields,
    signer: &PrivateKey,
    options: &SignOptions,
) -> Result<Vec<u8>> {
    let (algorithm, options) = sigalg::for_key(&signer.public_key(), options)?;
    let version = der::tlv(0xa0, &der::unsigned_integer(&[2]));
    let validity = der::sequence(&[
        &DateTime::from_unix(fields.not_before).to_der()?,
        &DateTime::from_unix(fields.not_after).to_der()?,
    ]);
    let mut parts: Vec<Vec<u8>> = vec![
        version,
        der::unsigned_integer(&fields.serial),
        der::tlv(der::tag::SEQUENCE, algorithm),
        fields.issuer.clone(),
        validity,
        fields.subject.clone(),
        fields.spki.clone(),
    ];
    if !fields.extensions.is_empty() {
        let refs: Vec<&[u8]> = fields.extensions.iter().map(Vec::as_slice).collect();
        parts.push(der::tlv(0xa3, &der::sequence(&refs)));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let tbs = der::sequence(&refs);
    sign_structure(&tbs, algorithm, signer, &options)
}

/// Encodes and signs a PKCS #10 request for `subject` (DER `Name`) with
/// `extensions` in an `extensionRequest` attribute.
pub(crate) fn request(
    subject: &[u8],
    extensions: &[Vec<u8>],
    signer: &PrivateKey,
    options: &SignOptions,
) -> Result<Vec<u8>> {
    let public = signer.public_key();
    let (algorithm, options) = sigalg::for_key(&public, options)?;
    let attributes = if extensions.is_empty() {
        Vec::new()
    } else {
        let refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        let value = der::tlv(0x31, &der::sequence(&refs));
        der::sequence(&[&der::oid(OID_EXTENSION_REQUEST), &value])
    };
    let tbs = der::sequence(&[
        &der::unsigned_integer(&[]),
        subject,
        &public.to_spki_der()?,
        &der::tlv(0xa0, &attributes),
    ]);
    sign_structure(&tbs, algorithm, signer, &options)
}
