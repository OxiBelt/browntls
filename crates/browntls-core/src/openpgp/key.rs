//! Public key packets (RFC 9580 §5.5.2), their fingerprints and key IDs
//! (§5.5.4), and the conversion of usable keys to a DER
//! `SubjectPublicKeyInfo`.

use alloc::vec::Vec;

use browntls_pki::alg_id;

use super::packet::{Cursor, write_mpi};
use super::{Fingerprint, KeyId, OpenPgpError, OpenPgpHashes, PublicKeyAlgorithm};
use crate::x509::{asn1_wrap, wrap_in_bit_string, wrap_in_sequence};

/// OpenPGP public-key algorithm IDs (RFC 9580 §9.1).
pub(super) mod algorithm {
    pub(crate) const RSA: u8 = 1;
    pub(crate) const ECDSA: u8 = 19;
    pub(crate) const EDDSA_LEGACY: u8 = 22;
    pub(crate) const ED25519: u8 = 27;
}

/// Curve OIDs (RFC 9580 §9.2), without tag and length.
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ED25519_LEGACY: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];

/// The smallest and largest RSA moduli accepted, in bits.
const RSA_MIN_BITS: usize = 2048;
const RSA_MAX_BITS: usize = 8192;

/// A parsed public key or subkey packet.
#[derive(Clone, Debug)]
pub(super) struct Key {
    pub(super) version: u8,
    pub(super) created: u32,
    /// The algorithm ID as sent.
    pub(super) algorithm_id: u8,
    pub(super) algorithm: PublicKeyAlgorithm,
    /// The DER `SubjectPublicKeyInfo` of a usable key.
    pub(super) spki: Option<Vec<u8>>,
    pub(super) fingerprint: Fingerprint,
    pub(super) key_id: KeyId,
    /// The packet body, which fingerprints and signatures hash.
    pub(super) body: Vec<u8>,
}

impl Key {
    /// Parses a version 4 or 6 key packet body. A key of an algorithm this
    /// module cannot use still parses (a certificate may hold encryption
    /// subkeys); it only has no `spki`.
    pub(super) fn parse(body: &[u8], hashes: &OpenPgpHashes) -> Result<Self, OpenPgpError> {
        let mut r = Cursor::new(body);
        let version = r.u8()?;
        if version != 4 && version != 6 {
            return Err(OpenPgpError::UnsupportedVersion);
        }
        let created = r.u32()?;
        let algorithm_id = r.u8()?;
        let material = if version == 6 {
            let len = r.u32_len()?;
            let material = r.take(len)?;
            if !r.is_empty() {
                return Err(OpenPgpError::Malformed("version 6 key material length"));
            }
            material
        } else {
            r.rest()
        };
        let (algorithm, spki) = parse_material(version, algorithm_id, material)?;
        let fingerprint = fingerprint(version, body, hashes);
        Ok(Self {
            version,
            created,
            algorithm_id,
            algorithm,
            spki,
            key_id: fingerprint.key_id(),
            fingerprint,
            body: body.to_vec(),
        })
    }

    /// The bytes a signature over this key hashes (RFC 9580 §5.2.4): 0x99
    /// and a two-octet length for a version 4 key, 0x9B and a four-octet
    /// length for a version 6 key, then the body.
    pub(super) fn hash_prefix(&self, out: &mut Vec<u8>) {
        hash_prefix(self.version, &self.body, out);
    }
}

fn hash_prefix(version: u8, body: &[u8], out: &mut Vec<u8>) {
    if version == 6 {
        out.push(0x9b);
        out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    } else {
        out.push(0x99);
        out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    }
    out.extend_from_slice(body);
}

/// The fingerprint (RFC 9580 §5.5.4.2, §5.5.4.3): SHA-1 of the version 4
/// hash prefix, SHA-256 of the version 6 one.
fn fingerprint(version: u8, body: &[u8], hashes: &OpenPgpHashes) -> Fingerprint {
    let mut data = Vec::with_capacity(body.len() + 5);
    hash_prefix(version, body, &mut data);
    match version {
        6 => Fingerprint::v6((hashes.sha256)(&data)),
        _ => Fingerprint::v4((hashes.sha1)(&data)),
    }
}

/// The algorithm and, for a usable key, its `SubjectPublicKeyInfo`. The
/// key material of an algorithm used here must be exactly what it
/// specifies, nothing after it.
fn parse_material(
    version: u8,
    algorithm_id: u8,
    material: &[u8],
) -> Result<(PublicKeyAlgorithm, Option<Vec<u8>>), OpenPgpError> {
    let mut r = Cursor::new(material);
    let out = match algorithm_id {
        algorithm::RSA => {
            let n = r.mpi()?;
            let e = r.mpi()?;
            // A zero modulus or exponent is no key at all.
            let (Some(&top), false) = (n.first(), e.is_empty()) else {
                return Err(OpenPgpError::Malformed("RSA key material"));
            };
            // `mpi` returns canonical values: `top` is not zero.
            let bits = (n.len() - 1) * 8 + (8 - top.leading_zeros() as usize);
            if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                (PublicKeyAlgorithm::Other(algorithm_id), None)
            } else {
                let key = wrap_in_sequence(&[der_uint(n), der_uint(e)].concat());
                let alg = PublicKeyAlgorithm::Rsa(u16::try_from(bits).unwrap_or(u16::MAX));
                (alg, Some(spki(alg_id::RSA_ENCRYPTION.as_bytes(), &key)))
            }
        }
        algorithm::ECDSA => {
            let oid = read_oid(&mut r)?;
            let point = r.mpi()?;
            let found = [
                (
                    OID_P256,
                    PublicKeyAlgorithm::EcdsaP256,
                    alg_id::ECDSA_P256,
                    32,
                ),
                (
                    OID_P384,
                    PublicKeyAlgorithm::EcdsaP384,
                    alg_id::ECDSA_P384,
                    48,
                ),
                (
                    OID_P521,
                    PublicKeyAlgorithm::EcdsaP521,
                    alg_id::ECDSA_P521,
                    66,
                ),
            ]
            .into_iter()
            .find(|(curve, ..)| *curve == oid);
            match found {
                Some((_, alg, id, size)) => {
                    // §11.2.1: SEC1 uncompressed, 0x04 || x || y.
                    if point.len() != 1 + 2 * size || point[0] != 0x04 {
                        return Err(OpenPgpError::Malformed("ECDSA point"));
                    }
                    (alg, Some(spki(id.as_bytes(), point)))
                }
                None => (PublicKeyAlgorithm::Other(algorithm_id), None),
            }
        }
        // §5.5.5.5: version 4 keys only; the point is 0x40 || 32 octets.
        algorithm::EDDSA_LEGACY if version == 4 => {
            let oid = read_oid(&mut r)?;
            let point = r.mpi()?;
            if oid != OID_ED25519_LEGACY {
                (PublicKeyAlgorithm::Other(algorithm_id), None)
            } else if point.len() != 33 || point[0] != 0x40 {
                return Err(OpenPgpError::Malformed("Ed25519Legacy point"));
            } else {
                let alg = PublicKeyAlgorithm::Ed25519;
                (alg, Some(spki(alg_id::ED25519.as_bytes(), &point[1..])))
            }
        }
        algorithm::EDDSA_LEGACY => return Err(OpenPgpError::Malformed("EdDSALegacy in a v6 key")),
        algorithm::ED25519 => {
            let key = r.take(32)?;
            (
                PublicKeyAlgorithm::Ed25519,
                Some(spki(alg_id::ED25519.as_bytes(), key)),
            )
        }
        other => {
            r.rest();
            (PublicKeyAlgorithm::Other(other), None)
        }
    };
    if !r.is_empty() && out.1.is_some() {
        return Err(OpenPgpError::Malformed("trailing key material"));
    }
    Ok(out)
}

/// A curve OID: a length octet (0 and 0xFF are reserved) and the OID.
fn read_oid<'a>(r: &mut Cursor<'a>) -> Result<&'a [u8], OpenPgpError> {
    let len = r.u8()?;
    if len == 0 || len == 0xff {
        return Err(OpenPgpError::Malformed("curve OID length"));
    }
    r.take(usize::from(len))
}

/// A DER `SubjectPublicKeyInfo` from the contents of its algorithm
/// identifier and its key.
fn spki(alg: &[u8], key: &[u8]) -> Vec<u8> {
    wrap_in_sequence(&[wrap_in_sequence(alg), wrap_in_bit_string(key)].concat())
}

/// A DER `INTEGER` holding the unsigned big-endian `value`.
pub(super) fn der_uint(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|b| *b != 0).unwrap_or(value.len());
    let value = &value[start..];
    let mut body = Vec::with_capacity(value.len() + 1);
    if value.first().is_none_or(|b| b & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(value);
    asn1_wrap(0x02, &body)
}

/// The OpenPGP key material for a DER `SubjectPublicKeyInfo` that
/// [`parse_material`] would produce, with its algorithm ID; `None` for
/// anything else. Used to make certificates for signing keys.
pub(super) fn material_from_spki(spki: &[u8], version: u8) -> Option<(u8, Vec<u8>)> {
    let (alg, key) = crate::x509::split_spki(spki).ok()?;
    let mut out = Vec::new();
    if alg == alg_id::RSA_ENCRYPTION.as_bytes() {
        let (n, e) = rsa_public_key(key)?;
        write_mpi(&mut out, n);
        write_mpi(&mut out, e);
        return Some((algorithm::RSA, out));
    }
    if alg == alg_id::ED25519.as_bytes() && key.len() == 32 {
        if version == 6 {
            return Some((algorithm::ED25519, key.to_vec()));
        }
        out.push(u8::try_from(OID_ED25519_LEGACY.len()).ok()?);
        out.extend_from_slice(OID_ED25519_LEGACY);
        write_mpi(&mut out, &[&[0x40], key].concat());
        return Some((algorithm::EDDSA_LEGACY, out));
    }
    let oid = [
        (alg_id::ECDSA_P256, OID_P256),
        (alg_id::ECDSA_P384, OID_P384),
        (alg_id::ECDSA_P521, OID_P521),
    ]
    .into_iter()
    .find(|(id, _)| id.as_bytes() == alg)?
    .1;
    out.push(u8::try_from(oid.len()).ok()?);
    out.extend_from_slice(oid);
    write_mpi(&mut out, key);
    Some((algorithm::ECDSA, out))
}

/// The modulus and exponent of a DER `RSAPublicKey` (RFC 8017 §A.1.1).
fn rsa_public_key(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let body = der_value(key, 0x30)?;
    if body.1.is_empty() {
        let (n, rest) = der_value(body.0, 0x02)?;
        let (e, rest) = der_value(rest, 0x02)?;
        return rest.is_empty().then_some((n, e));
    }
    None
}

/// The contents of the DER element with `tag` that starts `data`, and
/// what follows it.
pub(super) fn der_value(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, rest) = data.split_first()?;
    if t != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&b, rest) = rest.split_first()?;
            (usize::from(b), rest)
        }
        0x82 => {
            let b = rest.get(..2)?;
            (usize::from(u16::from_be_bytes([b[0], b[1]])), &rest[2..])
        }
        _ => return None,
    };
    let value = rest.get(..len)?;
    Some((value, &rest[len..]))
}
