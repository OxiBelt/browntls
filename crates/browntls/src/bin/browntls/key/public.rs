//! Public keys: `SubjectPublicKeyInfo` reading and writing, descriptions
//! and signature verification.

use browntls::pki_types::pem::{self, SectionKind};
use browntls_crypto::composite_mldsa;
use browntls_crypto::curve448::ed448;
use browntls_crypto::curve25519::ed25519;
use browntls_crypto::der::Reader;
use browntls_crypto::hash::HashAlgorithm;
use browntls_crypto::mldsa::{self, MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use browntls_crypto::nist::{p256, p384, p521};
use browntls_crypto::rsa::{self, RsaKeyAlgorithm, RsaPublicKey};
use browntls_crypto::slhdsa;

use super::algorithm::{composite_label, slh_dsa_display};
use super::parse::{is_pem, parse_private_key};
use super::sign::{RsaPadding, SignOptions};
use super::{OID_EC_PUBLIC_KEY, eddsa_algorithm, rsa_spki};
use crate::der;
use crate::error::{Error, Result};

/// A public key of any supported type.
#[derive(Clone)]
pub(crate) enum PublicKey {
    /// ECDSA P-256.
    P256(p256::PublicKey),
    /// ECDSA P-384.
    P384(p384::PublicKey),
    /// ECDSA P-521.
    P521(p521::PublicKey),
    /// Ed25519.
    Ed25519(ed25519::VerifyingKey),
    /// Ed448.
    Ed448(ed448::VerifyingKey),
    /// RSA, with the algorithm its key is labelled with.
    Rsa(Box<RsaPublicKey>, RsaKeyAlgorithm),
    /// ML-DSA-44.
    MlDsa44(Box<mldsa::VerifyingKey<MlDsa44>>),
    /// ML-DSA-65.
    MlDsa65(Box<mldsa::VerifyingKey<MlDsa65>>),
    /// ML-DSA-87.
    MlDsa87(Box<mldsa::VerifyingKey<MlDsa87>>),
    /// SLH-DSA or HashSLH-DSA (FIPS 205, RFC 9909).
    SlhDsa(Box<slhdsa::VerifyingKey>),
    /// Composite ML-DSA (RFC 10073).
    Composite(Box<composite_mldsa::VerifyingKey>),
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", self.describe())
    }
}

impl PublicKey {
    /// Parses a DER `SubjectPublicKeyInfo`.
    pub(crate) fn from_spki_der(der: &[u8]) -> Result<Self> {
        Self::from_spki_inner(der).map_err(|e| Error::new(format!("invalid public key: {e}")))
    }

    fn from_spki_inner(der: &[u8]) -> std::result::Result<Self, browntls_crypto::Error> {
        let mut outer = Reader::new(der);
        let mut spki = outer.read_sequence()?;
        outer.finish()?;
        let alg = spki.read_sequence()?;
        let key = spki.read_bit_string_octets()?;
        spki.finish()?;
        let mut alg_reader = Reader::new(alg.remaining());
        let oid = alg_reader.read_oid()?;
        let no_params = |r: Reader<'_>| r.finish();
        Ok(if oid == OID_EC_PUBLIC_KEY {
            let curve = alg_reader.read_oid()?;
            alg_reader.finish()?;
            if curve == p256::OID {
                Self::P256(p256::PublicKey::from_sec1_bytes(key)?)
            } else if curve == p384::OID {
                Self::P384(p384::PublicKey::from_sec1_bytes(key)?)
            } else if curve == p521::OID {
                Self::P521(p521::PublicKey::from_sec1_bytes(key)?)
            } else {
                return Err(browntls_crypto::Error::Unsupported);
            }
        } else if oid == ed25519::OID_ED25519 {
            no_params(alg_reader)?;
            Self::Ed25519(ed25519::VerifyingKey::from_slice(key)?)
        } else if oid == ed448::OID_ED448 {
            no_params(alg_reader)?;
            Self::Ed448(ed448::VerifyingKey::from_slice(key)?)
        } else if oid == MlDsa44::OID {
            Self::MlDsa44(Box::new(mldsa::VerifyingKey::from_spki_der(der)?))
        } else if oid == MlDsa65::OID {
            Self::MlDsa65(Box::new(mldsa::VerifyingKey::from_spki_der(der)?))
        } else if oid == MlDsa87::OID {
            Self::MlDsa87(Box::new(mldsa::VerifyingKey::from_spki_der(der)?))
        } else if slhdsa::Algorithm::from_oid(oid).is_some() {
            Self::SlhDsa(Box::new(slhdsa::VerifyingKey::from_spki_der(der)?))
        } else if composite_mldsa::Algorithm::from_oid(oid).is_some() {
            Self::Composite(Box::new(composite_mldsa::VerifyingKey::from_spki_der(der)?))
        } else {
            let (key, alg) = RsaPublicKey::from_spki_der_with_algorithm(der)
                .map_err(|_| browntls_crypto::Error::Unsupported)?;
            Self::Rsa(Box::new(key), alg)
        })
    }

    /// The DER `SubjectPublicKeyInfo`.
    pub(crate) fn to_spki_der(&self) -> Result<Vec<u8>> {
        fn ec(
            write: impl FnOnce(&mut [u8]) -> std::result::Result<usize, browntls_crypto::Error>,
        ) -> Result<Vec<u8>> {
            let mut out = vec![0u8; p521::SPKI_MAX_LEN];
            let len = write(&mut out)?;
            out.truncate(len);
            Ok(out)
        }
        fn ml<P: ParameterSet>(key: &mldsa::VerifyingKey<P>) -> Result<Vec<u8>> {
            let mut out = vec![0u8; mldsa::VerifyingKey::<P>::SPKI_LEN];
            let len = key.to_spki_der(&mut out)?;
            out.truncate(len);
            Ok(out)
        }
        match self {
            Self::P256(k) => ec(|out| k.to_spki_der(out)),
            Self::P384(k) => ec(|out| k.to_spki_der(out)),
            Self::P521(k) => ec(|out| k.to_spki_der(out)),
            Self::Ed25519(k) => Ok(der::spki(eddsa_algorithm(false), k.as_bytes())),
            Self::Ed448(k) => Ok(der::spki(eddsa_algorithm(true), k.as_bytes())),
            Self::Rsa(k, alg) => rsa_spki(k, *alg),
            Self::MlDsa44(k) => ml(k),
            Self::MlDsa65(k) => ml(k),
            Self::MlDsa87(k) => ml(k),
            Self::SlhDsa(k) => {
                let mut out = vec![0u8; slhdsa::VerifyingKey::MAX_SPKI_LEN];
                let len = k.to_spki_der(&mut out)?;
                out.truncate(len);
                Ok(out)
            }
            Self::Composite(k) => Ok(k.to_spki_der()?),
        }
    }

    /// The PEM form of [`Self::to_spki_der`] (`PUBLIC KEY`).
    pub(crate) fn to_spki_pem(&self) -> Result<String> {
        Ok(crate::encoding::pem("PUBLIC KEY", &self.to_spki_der()?))
    }

    /// A short human-readable name of the key type and size.
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::P256(_) => "ECDSA P-256".into(),
            Self::P384(_) => "ECDSA P-384".into(),
            Self::P521(_) => "ECDSA P-521".into(),
            Self::Ed25519(_) => "Ed25519".into(),
            Self::Ed448(_) => "Ed448".into(),
            Self::Rsa(k, RsaKeyAlgorithm::RsaEncryption) => {
                format!("RSA {} bits", k.modulus_bits())
            }
            Self::Rsa(k, RsaKeyAlgorithm::RsassaPss(_)) => {
                format!("RSA-PSS {} bits", k.modulus_bits())
            }
            Self::MlDsa44(_) => "ML-DSA-44".into(),
            Self::MlDsa65(_) => "ML-DSA-65".into(),
            Self::MlDsa87(_) => "ML-DSA-87".into(),
            Self::SlhDsa(k) => slh_dsa_display(k.algorithm()),
            Self::Composite(k) => composite_label(k.algorithm()).into(),
        }
    }

    /// The security-relevant size: the RSA modulus or the curve's field, in
    /// bits; `None` for ML-DSA, SLH-DSA and composite ML-DSA, whose
    /// strength is named by their algorithm.
    pub(crate) fn bits(&self) -> Option<usize> {
        match self {
            Self::P256(_) | Self::Ed25519(_) => Some(256),
            Self::P384(_) => Some(384),
            Self::P521(_) => Some(521),
            Self::Ed448(_) => Some(448),
            Self::Rsa(k, _) => Some(k.modulus_bits()),
            Self::MlDsa44(_)
            | Self::MlDsa65(_)
            | Self::MlDsa87(_)
            | Self::SlhDsa(_)
            | Self::Composite(_) => None,
        }
    }

    /// Refuses a key that cannot authenticate a TLS handshake, as an end
    /// entity's key or as a pinned raw public key (RFC 7250): no
    /// standardised TLS signature scheme exists for SLH-DSA or composite
    /// ML-DSA and browntls implements none, so such keys sign
    /// certificates, CRLs and OCSP responses only. `path` names the key in
    /// the error.
    pub(crate) fn check_tls_usable(&self, path: &std::path::Path) -> Result<()> {
        if matches!(self, Self::SlhDsa(_) | Self::Composite(_)) {
            return Err(Error::new(format!(
                "{}: {} keys cannot authenticate a TLS handshake (no \
                 standardised TLS signature scheme exists for them and \
                 browntls implements none); use them to sign certificates, \
                 CRLs and OCSP responses, and an ECDSA, EdDSA, RSA or \
                 ML-DSA key for TLS",
                path.display(),
                self.describe()
            )));
        }
        Ok(())
    }

    /// Verifies `signature` over `msg` with the scheme `options` resolve to
    /// for this key.
    pub(crate) fn verify(&self, msg: &[u8], signature: &[u8], options: &SignOptions) -> Result<()> {
        let scheme = options.resolve(self)?;
        let result = match self {
            Self::P256(k) => p256::verify(k, scheme.hash, msg, signature),
            Self::P384(k) => p384::verify(k, scheme.hash, msg, signature),
            Self::P521(k) => p521::verify(k, scheme.hash, msg, signature),
            Self::Ed25519(k) => <&[u8; ed25519::SIGNATURE_LEN]>::try_from(signature)
                .map_err(|_| browntls_crypto::Error::InvalidSignature)
                .and_then(|sig| k.verify(msg, sig)),
            Self::Ed448(k) => <&[u8; ed448::SIGNATURE_LEN]>::try_from(signature)
                .map_err(|_| browntls_crypto::Error::InvalidSignature)
                .and_then(|sig| k.verify_with_context(&options.context, msg, sig)),
            Self::Rsa(k, _) => match scheme.padding {
                RsaPadding::Pkcs1 => rsa::verify_pkcs1v15(k, scheme.hash, msg, signature),
                RsaPadding::Pss => rsa::verify_pss(k, scheme.hash, msg, signature),
            },
            Self::MlDsa44(k) => k.verify_with_context(msg, &options.context, signature),
            Self::MlDsa65(k) => k.verify_with_context(msg, &options.context, signature),
            Self::MlDsa87(k) => k.verify_with_context(msg, &options.context, signature),
            Self::SlhDsa(k) => k.verify(msg, &options.context, signature),
            Self::Composite(k) => k.verify(msg, &options.context, signature),
        };
        result.map_err(|_| Error::negative("signature verification failed"))
    }

    /// The default hash of ECDSA on this key's curve.
    pub(crate) fn ecdsa_hash(&self) -> Option<HashAlgorithm> {
        match self {
            Self::P256(_) => Some(p256::TLS_HASH),
            Self::P384(_) => Some(p384::TLS_HASH),
            Self::P521(_) => Some(p521::TLS_HASH),
            _ => None,
        }
    }
}

/// Reads a public key from a `PUBLIC KEY` block or DER
/// `SubjectPublicKeyInfo`, or takes the public half of a private key.
pub(crate) fn parse_public_key(input: &[u8]) -> Result<PublicKey> {
    if !is_pem(input) {
        return PublicKey::from_spki_der(input)
            .or_else(|_| parse_private_key(input).map(|k| k.public_key()));
    }
    for section in pem::sections(input) {
        let (kind, der) = section.map_err(|e| Error::new(format!("PEM: {e}")))?;
        // A private key section is parsed again below; wipe this copy.
        let der = browntls_crypto::zeroize::Zeroizing(der);
        match kind {
            SectionKind::PublicKey => return PublicKey::from_spki_der(&der),
            SectionKind::PrivateKey | SectionKind::RsaPrivateKey | SectionKind::EcPrivateKey => {
                return parse_private_key(input).map(|k| k.public_key());
            }
            _ => {}
        }
    }
    Err(Error::new("no public or private key found"))
}
