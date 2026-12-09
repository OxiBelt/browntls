//! Building and signing certificates (RFC 5280) and certification requests
//! (PKCS #10, RFC 2986).

use browntls::pki_types::unsigned;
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
pub(crate) fn sign_structure(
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
    let tbs = tbs_certificate(fields, algorithm)?;
    sign_structure(&tbs, algorithm, signer, &options)
}

/// Encodes an unsigned version 3 certificate (RFC 9925 section 3):
/// `id-alg-unsigned` as both signature algorithms and an empty
/// `signatureValue`.
pub(crate) fn unsigned_certificate(fields: &CertFields) -> Result<Vec<u8>> {
    let algorithm = unsigned::ALGORITHM.as_bytes();
    let tbs = tbs_certificate(fields, algorithm)?;
    Ok(der::sequence(&[
        &tbs,
        &der::tlv(der::tag::SEQUENCE, algorithm),
        &der::bit_string(&[]),
    ]))
}

/// The DER `TBSCertificate` of `fields` with signature algorithm
/// identifier contents `algorithm`.
fn tbs_certificate(fields: &CertFields, algorithm: &[u8]) -> Result<Vec<u8>> {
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
    Ok(der::sequence(&refs))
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

/// `cRLNumber` (RFC 5280 §5.2.3).
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14];

/// The fields of a CRL to issue.
#[derive(Clone, Debug)]
pub(crate) struct CrlFields {
    /// The DER issuer `Name`.
    pub(crate) issuer: Vec<u8>,
    /// `thisUpdate`, in Unix seconds.
    pub(crate) this_update: u64,
    /// `nextUpdate`, in Unix seconds.
    pub(crate) next_update: u64,
    /// The serial numbers of the revoked certificates as the contents of
    /// their DER INTEGERs (as a certificate encodes them, so that a
    /// relying party's byte comparison matches), with their revocation
    /// times in Unix seconds.
    pub(crate) revoked: Vec<(Vec<u8>, u64)>,
    /// The CRL number's big-endian magnitude.
    pub(crate) number: Vec<u8>,
    /// The issuer's key identifier.
    pub(crate) authority_key_id: Vec<u8>,
}

/// Encodes and signs a version 2 CRL (RFC 5280 §5) with the
/// `authorityKeyIdentifier` and `cRLNumber` extensions RFC 5280 requires
/// of a conforming CA.
pub(crate) fn crl(
    fields: &CrlFields,
    signer: &PrivateKey,
    options: &SignOptions,
) -> Result<Vec<u8>> {
    let (algorithm, options) = sigalg::for_key(&signer.public_key(), options)?;
    let mut parts: Vec<Vec<u8>> = vec![
        der::unsigned_integer(&[1]),
        der::tlv(der::tag::SEQUENCE, algorithm),
        fields.issuer.clone(),
        DateTime::from_unix(fields.this_update).to_der()?,
        DateTime::from_unix(fields.next_update).to_der()?,
    ];
    if !fields.revoked.is_empty() {
        let mut entries = Vec::with_capacity(fields.revoked.len());
        for (serial, when) in &fields.revoked {
            entries.push(der::sequence(&[
                &der::tlv(der::tag::INTEGER, serial),
                &DateTime::from_unix(*when).to_der()?,
            ]));
        }
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        parts.push(der::sequence(&refs));
    }
    let number = der::sequence(&[
        &der::oid(OID_CRL_NUMBER),
        &der::octet_string(&der::unsigned_integer(&fields.number)),
    ]);
    let extensions = der::sequence(&[
        &super::ext::authority_key_identifier(&fields.authority_key_id),
        &number,
    ]);
    parts.push(der::tlv(0xa0, &extensions));
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let tbs = der::sequence(&refs);
    sign_structure(&tbs, algorithm, signer, &options)
}
