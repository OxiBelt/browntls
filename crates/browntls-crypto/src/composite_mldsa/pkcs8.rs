//! ASN.1 encodings of composite ML-DSA keys (RFC 10073 §5): the public key
//! as a `SubjectPublicKeyInfo` and the private key as a PKCS #8
//! `OneAsymmetricKey` (RFC 5958), each with the composite OID and absent
//! parameters around the raw encodings of §4.

use alloc::vec;
use alloc::vec::Vec;

use super::{Algorithm, SigningKey, VerifyingKey};
use crate::Error;
use crate::der::{self, Reader, Writer, header_len, tag};
use crate::mldsa::check_attributes;
use crate::zeroize::Zeroizing;

/// Length of a TLV with `n` bytes of content.
fn tlv_len(n: usize) -> usize {
    header_len(n) + n
}

/// Length of `AlgorithmIdentifier { id-MLDSA*-* }` with absent parameters.
fn alg_id_len(alg: Algorithm) -> usize {
    tlv_len(tlv_len(alg.oid().len()))
}

/// Reads `AlgorithmIdentifier` and returns the composite algorithm it
/// names; its parameters must be absent (RFC 10073 §5.3, `PARAMS ARE
/// absent`), so NULL parameters are rejected.
fn read_algorithm(r: &mut Reader<'_>) -> Result<Algorithm, Error> {
    let mut alg = r.read_sequence()?;
    let alg_id = Algorithm::from_oid(alg.read_oid()?).ok_or(Error::InvalidKey)?;
    alg.finish().map_err(|_| Error::InvalidKey)?;
    Ok(alg_id)
}

/// Writes `AlgorithmIdentifier` with absent parameters.
fn write_algorithm(w: &mut Writer<'_>, alg: Algorithm) -> Result<(), Error> {
    w.header(tag::SEQUENCE, tlv_len(alg.oid().len()))?;
    w.tlv(tag::OID, alg.oid())
}

impl VerifyingKey {
    /// Parses a `SubjectPublicKeyInfo` (RFC 5280) holding a composite
    /// ML-DSA key: a composite OID with absent parameters and the raw key
    /// (RFC 10073 §4.1) in a BIT STRING without unused bits, in strict DER.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidEncoding`] for malformed DER or trailing data;
    /// [`Error::InvalidKey`] for another algorithm, parameters present
    /// (NULL included) or a key [`Self::from_bytes`] rejects.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        let (alg, key) = der::parse_sequence(der, |r| {
            let alg = read_algorithm(r)?;
            let key = r.read_bit_string_octets()?;
            Ok((alg, key))
        })?;
        Self::from_bytes(alg, key)
    }

    /// The DER `SubjectPublicKeyInfo` of the key.
    ///
    /// # Errors
    ///
    /// None in practice: an internal encoding buffer error would be
    /// [`Error::InvalidLength`].
    pub fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        let content = alg_id_len(self.alg) + tlv_len(1 + self.encoded.len());
        let mut out = vec![0u8; tlv_len(content)];
        let mut w = Writer::new(&mut out);
        w.header(tag::SEQUENCE, content)?;
        write_algorithm(&mut w, self.alg)?;
        let mut bits = Vec::with_capacity(1 + self.encoded.len());
        bits.push(0);
        bits.extend_from_slice(&self.encoded);
        w.tlv(tag::BIT_STRING, &bits)?;
        if w.len() != out.len() {
            return Err(Error::InvalidLength);
        }
        Ok(out)
    }
}

impl SigningKey {
    /// Parses a PKCS #8 `OneAsymmetricKey` (RFC 5958 version 1 or 2,
    /// encoded as `version` 0 or 1) holding a composite ML-DSA private key
    /// (RFC 10073 §5.3), in strict DER.
    ///
    /// `privateKeyAlgorithm` must be a composite OID with absent parameters
    /// and `privateKey` the raw composite private key (RFC 10073 §4.2),
    /// loaded with [`Self::from_bytes`]. Attributes must have the DER
    /// `Attribute` structure (an OBJECT IDENTIFIER and a SET of at least one
    /// value) and are otherwise ignored. A `publicKey` (version 2 only) must
    /// be a BIT STRING without unused bits that equals the composite public
    /// key derived from the private key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidEncoding`] for input that is not one well-formed
    /// DER `OneAsymmetricKey` (including a version other than 0 or 1, a
    /// `publicKey` with version 0 or with unused bits, malformed
    /// attributes and trailing data); [`Error::InvalidKey`] for another
    /// algorithm, parameters present, a private key [`Self::from_bytes`]
    /// rejects or a `publicKey` that does not match.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        let (alg, private_key, public) = der::parse_sequence(der, |r| {
            let version = r.read_small_integer()?;
            if version > 1 {
                return Err(Error::InvalidEncoding);
            }
            let alg = read_algorithm(r)?;
            let private_key = r.read_octet_string()?;
            if let Some(attributes) = r.read_optional(tag::context_constructed(0))? {
                check_attributes(attributes)?;
            }
            let public = match (version, r.read_optional(tag::context_primitive(1))?) {
                (_, None) => None,
                (0, Some(_)) => return Err(Error::InvalidEncoding),
                (_, Some([0, rest @ ..])) => Some(rest),
                (_, Some(_)) => return Err(Error::InvalidEncoding),
            };
            Ok((alg, private_key, public))
        })?;
        let key = Self::from_bytes(alg, private_key)?;
        if public.is_some_and(|pk| pk != key.vk.as_bytes()) {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    /// The PKCS #8 `OneAsymmetricKey` version 1 (`PrivateKeyInfo`) of the
    /// key, without attributes or public key, in a buffer wiped on drop.
    ///
    /// # Errors
    ///
    /// As [`Self::to_bytes`].
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let sk = self.to_bytes()?;
        let content = tlv_len(1) + alg_id_len(self.vk.alg) + tlv_len(sk.0.len());
        let mut out = Zeroizing(vec![0u8; tlv_len(content)]);
        let mut w = Writer::new(&mut out.0);
        w.header(tag::SEQUENCE, content)?;
        w.tlv(tag::INTEGER, &[0])?;
        write_algorithm(&mut w, self.vk.alg)?;
        w.tlv(tag::OCTET_STRING, &sk.0)?;
        let len = w.len();
        if len != out.0.len() {
            return Err(Error::InvalidLength);
        }
        Ok(out)
    }
}
