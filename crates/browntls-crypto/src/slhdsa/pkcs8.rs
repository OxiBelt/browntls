//! RFC 9909 ASN.1 encodings of SLH-DSA keys: the public key as a
//! `SubjectPublicKeyInfo` (RFC 9909 §5) and the private key as a PKCS #8
//! `OneAsymmetricKey` (RFC 5958, RFC 9909 §7). Both hold the raw FIPS 205
//! encodings without further ASN.1 wrapping.

use super::{Algorithm, MAX_N, SigningKey, VerifyingKey};
use crate::Error;
use crate::der::{self, Reader, Writer, tag};
use crate::mldsa::check_attributes;
use crate::zeroize::zeroize_bytes;

/// Length of a DER TLV with `n` bytes of content (at most 65535).
const fn tlv_len(n: usize) -> usize {
    n + if n < 0x80 {
        2
    } else if n < 0x100 {
        3
    } else {
        4
    }
}

/// Every RFC 9909 OID is nine content bytes, so `AlgorithmIdentifier`
/// with absent parameters is always 13 bytes.
const ALG_ID_LEN: usize = tlv_len(tlv_len(9));

/// Content length of the `SubjectPublicKeyInfo` SEQUENCE for `n`.
const fn spki_content_len(n: usize) -> usize {
    ALG_ID_LEN + tlv_len(1 + 2 * n)
}

/// Content length of the version 1 `OneAsymmetricKey` SEQUENCE for `n`.
const fn pkcs8_content_len(n: usize) -> usize {
    tlv_len(1) + ALG_ID_LEN + tlv_len(4 * n)
}

// The lengths of the RFC 9909 Appendix C.1 and C.2 examples (n = 16: 50
// and 84 bytes) and of the larger sets, by hand.
const _: () = {
    assert!(tlv_len(spki_content_len(16)) == 50);
    assert!(tlv_len(spki_content_len(24)) == 66);
    assert!(tlv_len(spki_content_len(32)) == 82);
    assert!(tlv_len(pkcs8_content_len(16)) == 84);
    assert!(tlv_len(pkcs8_content_len(24)) == 116);
    assert!(tlv_len(pkcs8_content_len(32)) == 150);
    assert!(VerifyingKey::MAX_SPKI_LEN == 82 && SigningKey::MAX_PKCS8_LEN == 150);
    assert!(MAX_N == 32);
};

/// Reads an `AlgorithmIdentifier` with an RFC 9909 OID and absent
/// parameters.
fn read_algorithm(r: &mut Reader<'_>) -> Result<Algorithm, Error> {
    let mut alg = r.read_sequence()?;
    let oid = alg.read_oid()?;
    let alg_out = Algorithm::from_oid(oid).ok_or(Error::InvalidKey)?;
    alg.finish().map_err(|_| Error::InvalidKey)?;
    Ok(alg_out)
}

/// Writes `AlgorithmIdentifier { oid }` with absent parameters.
fn write_algorithm(w: &mut Writer<'_>, oid: &[u8]) -> Result<(), Error> {
    w.header(tag::SEQUENCE, tlv_len(oid.len()))?;
    w.tlv(tag::OID, oid)
}

impl VerifyingKey {
    /// Length of the longest `SubjectPublicKeyInfo` (`n = 32`).
    pub const MAX_SPKI_LEN: usize = tlv_len(spki_content_len(MAX_N));

    /// Length of the key's `SubjectPublicKeyInfo` encoding: 50, 66 or 82
    /// bytes for `n` = 16, 24 or 32.
    #[must_use]
    pub fn spki_len(&self) -> usize {
        tlv_len(spki_content_len(self.alg.parameter_set().n()))
    }

    /// Parses an RFC 9909 §5 `SubjectPublicKeyInfo` in strict DER. The
    /// algorithm OID (pure or HashSLH-DSA) gives the key's [`Algorithm`];
    /// parameters must be absent, and the BIT STRING (without unused bits)
    /// is the raw public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidEncoding`] for malformed DER, trailing data or
    /// unused bits; [`Error::InvalidKey`] for another algorithm,
    /// parameters present or a key of the wrong length.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        der::parse_sequence(der, |r| {
            let alg = read_algorithm(r)?;
            let key = r.read_bit_string_octets()?;
            Self::from_bytes(alg, key).map_err(|_| Error::InvalidKey)
        })
    }

    /// Writes the RFC 9909 §5 `SubjectPublicKeyInfo` and returns its length
    /// ([`Self::spki_len`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a HashSLH-DSA key whose pre-hash function
    /// has no RFC 9909 OID; [`Error::InvalidLength`] if `out` is too short
    /// ([`Self::MAX_SPKI_LEN`] bytes always suffice). `out` is unchanged on
    /// error.
    pub fn to_spki_der(&self, out: &mut [u8]) -> Result<usize, Error> {
        let oid = self.alg.oid().ok_or(Error::Unsupported)?;
        let n = self.alg.parameter_set().n();
        let len = self.spki_len();
        let out = out.get_mut(..len).ok_or(Error::InvalidLength)?;
        let mut w = Writer::new(out);
        w.header(tag::SEQUENCE, spki_content_len(n))?;
        write_algorithm(&mut w, oid)?;
        w.header(tag::BIT_STRING, 1 + 2 * n)?;
        let at = w.len();
        let (unused_bits, key) = out[at..].split_at_mut(1);
        unused_bits[0] = 0;
        key.copy_from_slice(self.as_bytes());
        Ok(len)
    }
}

impl SigningKey {
    /// Length of the longest `OneAsymmetricKey` [`Self::to_pkcs8_der`]
    /// writes (`n = 32`).
    pub const MAX_PKCS8_LEN: usize = tlv_len(pkcs8_content_len(MAX_N));

    /// Length of the key's PKCS #8 encoding: 84, 116 or 150 bytes for `n` =
    /// 16, 24 or 32.
    #[must_use]
    pub fn pkcs8_len(&self) -> usize {
        tlv_len(pkcs8_content_len(self.algorithm().parameter_set().n()))
    }

    /// Parses an RFC 9909 §7 PKCS #8 `OneAsymmetricKey` (RFC 5958 version
    /// 1 or 2, encoded as `version` 0 or 1) in strict DER.
    ///
    /// The algorithm OID gives the key's [`Algorithm`] (parameters must be
    /// absent); `privateKey` holds the raw `4 n`-byte private key, which is
    /// checked as by [`Self::from_bytes`] (`PK.root` must be the root its
    /// seeds derive). Attributes must have the DER `Attribute` structure
    /// and are otherwise ignored. A `publicKey` (version 2 only) must be a
    /// BIT STRING without unused bits equal to the key's public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidEncoding`]: input that is not one well-formed DER
    /// `OneAsymmetricKey` (bad lengths, trailing data, a version other than
    /// 0 or 1, malformed attributes, a `publicKey` with version 0 or with
    /// unused bits). [`Error::InvalidKey`]: another algorithm, parameters
    /// present, a private key of the wrong length or with a wrong
    /// `PK.root`, or a `publicKey` that does not match.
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
        let n = alg.parameter_set().n();
        if private_key.len() != 4 * n {
            return Err(Error::InvalidKey);
        }
        // The private key ends with the public key `PK.seed || PK.root`.
        // Compare it before the expensive `PK.root` recomputation of
        // `from_bytes`; it is public, so the comparison need not be
        // constant time.
        if public.is_some_and(|p| p != &private_key[2 * n..]) {
            return Err(Error::InvalidKey);
        }
        Self::from_bytes(alg, private_key)
    }

    /// Writes the key as an RFC 9909 §7 PKCS #8 `OneAsymmetricKey` (RFC
    /// 5958 version 1: `version` 0, no attributes, no public key) and
    /// returns its length ([`Self::pkcs8_len`]). The output holds the
    /// private key: the caller is responsible for wiping `out`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a HashSLH-DSA key whose pre-hash function
    /// has no RFC 9909 OID; [`Error::InvalidLength`] if `out` is too short
    /// ([`Self::MAX_PKCS8_LEN`] bytes always suffice). `out` is unchanged on
    /// error.
    pub fn to_pkcs8_der(&self, out: &mut [u8]) -> Result<usize, Error> {
        let oid = self.algorithm().oid().ok_or(Error::Unsupported)?;
        let n = self.algorithm().parameter_set().n();
        let len = self.pkcs8_len();
        let out = out.get_mut(..len).ok_or(Error::InvalidLength)?;
        let written = (|| {
            let mut w = Writer::new(out);
            w.header(tag::SEQUENCE, pkcs8_content_len(n))?;
            w.tlv(tag::INTEGER, &[0])?;
            write_algorithm(&mut w, oid)?;
            w.tlv(tag::OCTET_STRING, self.as_bytes())?;
            Ok::<_, Error>(w.len())
        })();
        if written != Ok(len) {
            // Unreachable by the length assertions above; never leave a
            // partial encoding of the key behind.
            zeroize_bytes(out);
            return Err(Error::InvalidLength);
        }
        Ok(len)
    }
}
