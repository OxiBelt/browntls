//! Version 4 and 6 signature packets (RFC 9580 §5.2.3): parsing, the data
//! they hash (§5.2.4) and verification with a provider's algorithms.

use alloc::vec::Vec;

use browntls_pki::{AlgorithmIdentifier, SignatureVerificationAlgorithm, alg_id};

use super::key::{Key, algorithm, der_uint};
use super::packet::{Cursor, read_length};
use super::{Fingerprint, KeyId, OpenPgpError, OpenPgpHashes, PublicKeyAlgorithm};
use crate::x509::wrap_in_sequence;

/// Signature type IDs (RFC 9580 §5.2.1).
pub(super) mod sig_type {
    pub(crate) const CERTIFICATION_MIN: u8 = 0x10;
    pub(crate) const CERTIFICATION_MAX: u8 = 0x13;
    pub(crate) const SUBKEY_BINDING: u8 = 0x18;
    pub(crate) const PRIMARY_KEY_BINDING: u8 = 0x19;
    pub(crate) const DIRECT_KEY: u8 = 0x1f;
    pub(crate) const KEY_REVOCATION: u8 = 0x20;
    pub(crate) const SUBKEY_REVOCATION: u8 = 0x28;
    pub(crate) const CERTIFICATION_REVOCATION: u8 = 0x30;
}

/// Hash algorithm IDs (RFC 9580 §9.5) accepted for signatures.
pub(super) mod hash {
    pub(crate) const SHA256: u8 = 8;
    pub(crate) const SHA384: u8 = 9;
    pub(crate) const SHA512: u8 = 10;
}

/// Signature subpacket types (RFC 9580 §5.2.3.7) this module reads.
mod subpacket {
    pub(super) const CREATION_TIME: u8 = 2;
    pub(super) const SIGNATURE_EXPIRATION: u8 = 3;
    pub(super) const KEY_EXPIRATION: u8 = 9;
    pub(super) const ISSUER_KEY_ID: u8 = 16;
    pub(super) const KEY_FLAGS: u8 = 27;
    pub(super) const EMBEDDED_SIGNATURE: u8 = 32;
    pub(super) const ISSUER_FINGERPRINT: u8 = 33;
    /// Types recognised, so that a critical one does not void the
    /// signature: the above, and those that carry preferences or
    /// advisory data (§5.2.3.8). Trust signatures, regular expressions,
    /// revocation keys, notations and signature targets are not: a
    /// critical one makes the signature invalid.
    pub(super) const RECOGNISED: &[u8] = &[
        2, 3, 4, 7, 9, 11, 16, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 32, 33, 35, 39,
    ];
}

/// The key flag that allows authentication (RFC 9580 §5.2.3.29).
pub(super) const FLAG_AUTHENTICATE: u8 = 0x20;

/// A parsed signature packet.
#[derive(Clone, Debug)]
pub(super) struct Signature<'a> {
    pub(super) version: u8,
    pub(super) sig_type: u8,
    pub(super) pk_algorithm: u8,
    pub(super) hash_algorithm: u8,
    /// The body from the version octet through the hashed subpackets.
    hashed_part: &'a [u8],
    left16: [u8; 2],
    salt: &'a [u8],
    material: &'a [u8],
    /// From the hashed area; `None` makes the signature invalid.
    pub(super) creation_time: Option<u32>,
    pub(super) signature_expiration: Option<u32>,
    pub(super) key_expiration: Option<u32>,
    pub(super) key_flags: Option<u8>,
    /// The issuer, from either area (advisory: the verification decides).
    pub(super) issuer_key_id: Option<KeyId>,
    pub(super) issuer_fingerprint: Option<Fingerprint>,
    /// An embedded signature body, from either area.
    pub(super) embedded: Option<&'a [u8]>,
    /// A critical subpacket of a type not recognised: invalid.
    critical_unknown: bool,
}

impl<'a> Signature<'a> {
    pub(super) fn parse(body: &'a [u8]) -> Result<Self, OpenPgpError> {
        let mut r = Cursor::new(body);
        let version = r.u8()?;
        if version != 4 && version != 6 {
            return Err(OpenPgpError::UnsupportedVersion);
        }
        let sig_type = r.u8()?;
        let pk_algorithm = r.u8()?;
        let hash_algorithm = r.u8()?;
        let hashed_len = match version {
            6 => r.u32_len()?,
            _ => usize::from(r.u16()?),
        };
        let hashed = r.take(hashed_len)?;
        let hashed_part = &body[..r.consumed()];
        let unhashed_len = match version {
            6 => r.u32_len()?,
            _ => usize::from(r.u16()?),
        };
        let unhashed = r.take(unhashed_len)?;
        let left = r.take(2)?;
        let salt = match version {
            6 => {
                let len = r.u8()?;
                r.take(usize::from(len))?
            }
            _ => &[],
        };
        let mut sig = Self {
            version,
            sig_type,
            pk_algorithm,
            hash_algorithm,
            hashed_part,
            left16: [left[0], left[1]],
            salt,
            material: r.rest(),
            creation_time: None,
            signature_expiration: None,
            key_expiration: None,
            key_flags: None,
            issuer_key_id: None,
            issuer_fingerprint: None,
            embedded: None,
            critical_unknown: false,
        };
        sig.read_subpackets(hashed, true)?;
        sig.read_subpackets(unhashed, false)?;
        Ok(sig)
    }

    /// Reads one subpacket area. The last instance of a hashed subpacket
    /// wins (§5.2.3.9); an unhashed area only supplies the issuer and an
    /// embedded signature, and never overrides a hashed one.
    fn read_subpackets(&mut self, area: &'a [u8], hashed: bool) -> Result<(), OpenPgpError> {
        let mut r = Cursor::new(area);
        while !r.is_empty() {
            let len = read_length(&mut r, "subpacket length")?;
            let mut body = Cursor::new(r.take(len)?);
            let typ = body.u8()?;
            let critical = typ & 0x80 != 0;
            let typ = typ & 0x7f;
            let data = body.rest();
            // Only the hashed area can void a signature: anyone can add
            // to the unhashed area of a signature they did not make, so
            // a critical bit there is ignored, as is everything there but
            // the issuer and an embedded signature.
            if hashed && critical && !subpacket::RECOGNISED.contains(&typ) {
                self.critical_unknown = true;
            }
            let time = || -> Result<u32, OpenPgpError> {
                <[u8; 4]>::try_from(data)
                    .map(u32::from_be_bytes)
                    .map_err(|_| OpenPgpError::Malformed("time subpacket"))
            };
            match (typ, hashed) {
                (subpacket::CREATION_TIME, true) => self.creation_time = Some(time()?),
                (subpacket::SIGNATURE_EXPIRATION, true) => {
                    self.signature_expiration = Some(time()?);
                }
                (subpacket::KEY_EXPIRATION, true) => self.key_expiration = Some(time()?),
                (subpacket::KEY_FLAGS, true) => {
                    // Flags beyond the first octet are not used here.
                    self.key_flags = Some(data.first().copied().unwrap_or(0));
                }
                (subpacket::ISSUER_KEY_ID, _) => {
                    let id = <[u8; 8]>::try_from(data)
                        .map_err(|_| OpenPgpError::Malformed("issuer key ID"))?;
                    if hashed || self.issuer_key_id.is_none() {
                        self.issuer_key_id = Some(KeyId(id));
                    }
                }
                (subpacket::ISSUER_FINGERPRINT, _) => {
                    let (&version, fpr) = data
                        .split_first()
                        .ok_or(OpenPgpError::Malformed("issuer fingerprint"))?;
                    let fpr = Fingerprint::from_slice(fpr)
                        .filter(|f| (version == 4) == (f.as_ref().len() == 20))
                        .ok_or(OpenPgpError::Malformed("issuer fingerprint"))?;
                    // §5.2.3.35: the version must be the signature's.
                    if version != self.version {
                        return Err(OpenPgpError::Malformed("issuer fingerprint version"));
                    }
                    if hashed || self.issuer_fingerprint.is_none() {
                        self.issuer_fingerprint = Some(fpr);
                    }
                }
                (subpacket::EMBEDDED_SIGNATURE, _) if hashed || self.embedded.is_none() => {
                    self.embedded = Some(data);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether `key` may have issued this signature, as far as its issuer
    /// subpackets say: a signature naming no issuer may be anyone's.
    pub(super) fn may_be_issued_by(&self, key: &Key) -> bool {
        self.issuer_fingerprint.is_none_or(|f| f == key.fingerprint)
            && self.issuer_key_id.is_none_or(|id| id == key.key_id)
    }

    /// Whether the signature has expired at `now` (seconds), or names no
    /// creation time (§5.2.3.11: it must). `None` skips the expiry check.
    pub(super) fn expired_or_undated(&self, now: Option<u64>) -> bool {
        let Some(created) = self.creation_time else {
            return true;
        };
        match (now, self.signature_expiration) {
            (Some(now), Some(validity)) if validity != 0 => {
                now >= u64::from(created) + u64::from(validity)
            }
            _ => false,
        }
    }

    /// Verifies the signature made by `issuer` over `data` (the key and
    /// user ID material of §5.2.4, without salt or trailer).
    pub(super) fn verify(
        &self,
        issuer: &Key,
        data: &[u8],
        algs: &[&dyn SignatureVerificationAlgorithm],
        hashes: &OpenPgpHashes,
    ) -> Result<(), OpenPgpError> {
        if self.critical_unknown {
            return Err(OpenPgpError::Malformed("critical subpacket"));
        }
        // §10.3.2.2: a key signs with its own signature version.
        if self.version != issuer.version || self.pk_algorithm != issuer.algorithm_id {
            return Err(OpenPgpError::Malformed("signature version or algorithm"));
        }
        let salt_len = match self.hash_algorithm {
            hash::SHA256 => 16,
            hash::SHA384 => 24,
            hash::SHA512 => 32,
            _ => return Err(OpenPgpError::WeakHash),
        };
        if self.version == 6 && self.salt.len() != salt_len {
            return Err(OpenPgpError::Malformed("signature salt size"));
        }
        // An issuer whose key cannot be used costs no hashing.
        let spki = issuer
            .spki
            .as_deref()
            .ok_or(OpenPgpError::UnsupportedAlgorithm)?;
        let mut message = Vec::with_capacity(self.salt.len() + data.len() + 64);
        message.extend_from_slice(self.salt);
        message.extend_from_slice(data);
        message.extend_from_slice(self.hashed_part);
        message.extend_from_slice(&[self.version, 0xff]);
        let hashed_len = u32::try_from(self.hashed_part.len()).unwrap_or(u32::MAX);
        message.extend_from_slice(&hashed_len.to_be_bytes());
        let digest = digest(self.hash_algorithm, &message, hashes);
        if digest.get(..2) != Some(&self.left16[..]) {
            return Err(OpenPgpError::Malformed("signature digest prefix"));
        }

        let (key_alg, key) =
            crate::x509::split_spki(spki).map_err(|_| OpenPgpError::UnsupportedAlgorithm)?;
        let mut r = Cursor::new(self.material);
        let (sig_alg, signed, signature): (AlgorithmIdentifier, &[u8], Vec<u8>) =
            match issuer.algorithm {
                PublicKeyAlgorithm::Rsa(bits) => {
                    let s = r.mpi()?;
                    let len = usize::from(bits).div_ceil(8);
                    if s.len() > len {
                        return Err(OpenPgpError::Malformed("RSA signature"));
                    }
                    let mut padded = alloc::vec![0u8; len - s.len()];
                    padded.extend_from_slice(s);
                    let id = match self.hash_algorithm {
                        hash::SHA256 => alg_id::RSA_PKCS1_SHA256,
                        hash::SHA384 => alg_id::RSA_PKCS1_SHA384,
                        _ => alg_id::RSA_PKCS1_SHA512,
                    };
                    (id, &message, padded)
                }
                PublicKeyAlgorithm::EcdsaP256
                | PublicKeyAlgorithm::EcdsaP384
                | PublicKeyAlgorithm::EcdsaP521 => {
                    // §5.2.3.2: a digest at least the curve's size, and
                    // SHA-512 for P-521.
                    let weak = match issuer.algorithm {
                        PublicKeyAlgorithm::EcdsaP384 => self.hash_algorithm == hash::SHA256,
                        PublicKeyAlgorithm::EcdsaP521 => self.hash_algorithm != hash::SHA512,
                        _ => false,
                    };
                    if weak {
                        return Err(OpenPgpError::WeakHash);
                    }
                    let rr = r.mpi()?;
                    let s = r.mpi()?;
                    let der = wrap_in_sequence(&[der_uint(rr), der_uint(s)].concat());
                    let id = match self.hash_algorithm {
                        hash::SHA256 => alg_id::ECDSA_SHA256,
                        hash::SHA384 => alg_id::ECDSA_SHA384,
                        _ => alg_id::ECDSA_SHA512,
                    };
                    (id, &message, der)
                }
                PublicKeyAlgorithm::Ed25519 => {
                    // §12.7: EdDSA signs the digest.
                    let sig = if issuer.algorithm_id == algorithm::ED25519 {
                        r.take(64)?.to_vec()
                    } else {
                        let rr = r.mpi()?;
                        let s = r.mpi()?;
                        if rr.len() > 32 || s.len() > 32 {
                            return Err(OpenPgpError::Malformed("EdDSA signature"));
                        }
                        let mut sig = alloc::vec![0u8; 64];
                        sig[32 - rr.len()..32].copy_from_slice(rr);
                        sig[64 - s.len()..].copy_from_slice(s);
                        sig
                    };
                    (alg_id::ED25519, &digest, sig)
                }
                PublicKeyAlgorithm::Other(_) => return Err(OpenPgpError::UnsupportedAlgorithm),
            };
        if !r.is_empty() {
            return Err(OpenPgpError::Malformed("trailing signature material"));
        }
        let alg = algs
            .iter()
            .find(|a| {
                a.signature_alg_id() == sig_alg && a.public_key_alg_id().matches_public_key(key_alg)
            })
            .ok_or(OpenPgpError::UnsupportedAlgorithm)?;
        alg.verify_signature(key, signed, &signature)
            .map_err(|_| OpenPgpError::Malformed("signature does not verify"))
    }
}

/// The digest of `data` with an accepted hash algorithm.
pub(super) fn digest(hash_algorithm: u8, data: &[u8], hashes: &OpenPgpHashes) -> Vec<u8> {
    match hash_algorithm {
        hash::SHA256 => (hashes.sha256)(data).to_vec(),
        hash::SHA384 => (hashes.sha384)(data).to_vec(),
        _ => (hashes.sha512)(data).to_vec(),
    }
}
