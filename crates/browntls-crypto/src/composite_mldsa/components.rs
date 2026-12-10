//! The component keys of a composite key: dispatch from an [`Algorithm`] to
//! the crate's ML-DSA, RSA, ECDSA and EdDSA implementations, and the
//! component encodings of RFC 10073 §4.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::params::{EcdsaCurve, MlDsaLevel, Traditional};
use crate::Error;
use crate::ct;
use crate::curve448::ed448;
use crate::curve25519::ed25519;
use crate::hash::{DynHash, HashAlgorithm};
use crate::mldsa::{self, MlDsa44, MlDsa65, MlDsa87, SEED_LEN};
use crate::rand::SecureRandom;
use crate::rsa::{self, RsaPrivateKey, RsaPublicKey};
use crate::zeroize::Zeroizing;
use crate::{brainpool, nist};

/// Applies `$body` to the key held by any variant of an ML-DSA enum.
macro_rules! each_level {
    ($value:expr, $ty:ident, $key:ident => $body:expr) => {
        match $value {
            $ty::L44($key) => $body,
            $ty::L65($key) => $body,
            $ty::L87($key) => $body,
        }
    };
}

/// An ML-DSA public key of one of the three parameter sets.
#[derive(Clone)]
pub(super) enum MlDsaPublic {
    L44(Box<mldsa::VerifyingKey<MlDsa44>>),
    L65(Box<mldsa::VerifyingKey<MlDsa65>>),
    L87(Box<mldsa::VerifyingKey<MlDsa87>>),
}

impl MlDsaPublic {
    /// Parses the encoded public key (any byte string of the right length,
    /// FIPS 204 `pkDecode`).
    pub(super) fn from_bytes(level: MlDsaLevel, bytes: &[u8]) -> Result<Self, Error> {
        Ok(match level {
            MlDsaLevel::MlDsa44 => Self::L44(Box::new(mldsa::VerifyingKey::from_bytes(bytes)?)),
            MlDsaLevel::MlDsa65 => Self::L65(Box::new(mldsa::VerifyingKey::from_bytes(bytes)?)),
            MlDsaLevel::MlDsa87 => Self::L87(Box::new(mldsa::VerifyingKey::from_bytes(bytes)?)),
        })
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        each_level!(self, MlDsaPublic, k => k.as_bytes())
    }

    /// ML-DSA.Verify with context `label`.
    pub(super) fn verify(&self, msg: &[u8], label: &[u8], sig: &[u8]) -> Result<(), Error> {
        each_level!(self, MlDsaPublic, k => k.verify_with_context(msg, label, sig))
            .map_err(|_| Error::InvalidSignature)
    }
}

/// An ML-DSA private key of one of the three parameter sets, derived from
/// its seed. Each key is boxed on its own, so the heap holds exactly the
/// key (which wipes itself on drop) and no bytes of a larger variant.
pub(super) enum MlDsaSecret {
    L44(Box<mldsa::SigningKey<MlDsa44>>),
    L65(Box<mldsa::SigningKey<MlDsa65>>),
    L87(Box<mldsa::SigningKey<MlDsa87>>),
}

impl MlDsaSecret {
    /// ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6).
    pub(super) fn from_seed(level: MlDsaLevel, seed: &[u8; SEED_LEN]) -> Self {
        match level {
            MlDsaLevel::MlDsa44 => Self::L44(Box::new(mldsa::SigningKey::from_seed(seed))),
            MlDsaLevel::MlDsa65 => Self::L65(Box::new(mldsa::SigningKey::from_seed(seed))),
            MlDsaLevel::MlDsa87 => Self::L87(Box::new(mldsa::SigningKey::from_seed(seed))),
        }
    }

    pub(super) fn public(&self) -> MlDsaPublic {
        match self {
            Self::L44(k) => MlDsaPublic::L44(Box::new(k.verifying_key().clone())),
            Self::L65(k) => MlDsaPublic::L65(Box::new(k.verifying_key().clone())),
            Self::L87(k) => MlDsaPublic::L87(Box::new(k.verifying_key().clone())),
        }
    }

    /// ML-DSA.Sign with context `label`, hedged with `rng` or, without one,
    /// deterministic; appends the signature to `out`.
    pub(super) fn sign(
        &self,
        msg: &[u8],
        label: &[u8],
        rng: Option<&dyn SecureRandom>,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        each_level!(self, MlDsaSecret, k => {
            let sig = match rng {
                Some(rng) => k.sign(msg, label, rng)?,
                None => k.sign_deterministic(msg, label)?,
            };
            out.extend_from_slice(sig.as_ref());
        });
        Ok(())
    }
}

/// Operations on the ECDSA curve modules, which share one API but no trait.
trait EcdsaCurveOps {
    type Public: Copy + PartialEq;
    type Signing;
    /// Parses an uncompressed X9.62 point (and no other form).
    fn parse_public(raw: &[u8]) -> Result<Self::Public, Error>;
    fn encode_public(pk: &Self::Public, out: &mut Vec<u8>);
    fn generate(rng: &dyn SecureRandom) -> Result<Self::Signing, Error>;
    fn parse_private(der: &[u8]) -> Result<Self::Signing, Error>;
    /// Writes the RFC 5915 `ECPrivateKey` without its public key.
    fn encode_private(sk: &Self::Signing, out: &mut Vec<u8>) -> Result<(), Error>;
    fn public_of(sk: &Self::Signing) -> Self::Public;
    fn sign(
        sk: &Self::Signing,
        hash: HashAlgorithm,
        msg: &[u8],
        rng: Option<&dyn SecureRandom>,
        out: &mut Vec<u8>,
    ) -> Result<(), Error>;
    fn verify(pk: &Self::Public, hash: HashAlgorithm, msg: &[u8], sig: &[u8]) -> Result<(), Error>;
}

/// Implements [`EcdsaCurveOps`] for the curve module `$($m)::+`.
macro_rules! ecdsa_curve {
    ($marker:ident, $($m:ident)::+) => {
        struct $marker;

        impl EcdsaCurveOps for $marker {
            type Public = $($m)::+::PublicKey;
            type Signing = $($m)::+::SigningKey;

            fn parse_public(raw: &[u8]) -> Result<Self::Public, Error> {
                if raw.len() != $($m)::+::UNCOMPRESSED_LEN || raw[0] != 0x04 {
                    return Err(Error::InvalidKey);
                }
                $($m)::+::PublicKey::from_sec1_bytes(raw).map_err(|_| Error::InvalidKey)
            }

            fn encode_public(pk: &Self::Public, out: &mut Vec<u8>) {
                out.extend_from_slice(&pk.to_uncompressed());
            }

            fn generate(rng: &dyn SecureRandom) -> Result<Self::Signing, Error> {
                $($m)::+::SigningKey::generate(rng)
            }

            fn parse_private(der: &[u8]) -> Result<Self::Signing, Error> {
                // The parser checks the version, the curve OID if present
                // and an embedded public key against `d G`. RFC 10073 §4
                // requires `namedCurve`, which the parser does not insist
                // on: the input must equal the canonical encoding without,
                // or (tolerated) with, the public key. The comparisons run
                // in constant time over the encodings and reveal only
                // whether one matched.
                let sk = $($m)::+::SecretKey::from_sec1_der(der).map_err(|_| Error::InvalidKey)?;
                let mut buf = Zeroizing([0u8; $($m)::+::SEC1_PRIVATE_MAX_LEN]);
                let n = sk.to_sec1_der_without_public_key(&mut buf.0)?;
                let without = ct::eq_bytes(&buf.0[..n], der);
                let n = sk.to_sec1_der(&mut buf.0)?;
                let with = ct::eq_bytes(&buf.0[..n], der);
                if !without.or(with).declassify() {
                    return Err(Error::InvalidKey);
                }
                Ok($($m)::+::SigningKey::new(sk))
            }

            fn encode_private(sk: &Self::Signing, out: &mut Vec<u8>) -> Result<(), Error> {
                let mut buf = Zeroizing([0u8; $($m)::+::SEC1_PRIVATE_MAX_LEN]);
                let n = sk.secret_key().to_sec1_der_without_public_key(&mut buf.0)?;
                out.extend_from_slice(&buf.0[..n]);
                Ok(())
            }

            fn public_of(sk: &Self::Signing) -> Self::Public {
                sk.verifying_key()
            }

            fn sign(
                sk: &Self::Signing,
                hash: HashAlgorithm,
                msg: &[u8],
                rng: Option<&dyn SecureRandom>,
                out: &mut Vec<u8>,
            ) -> Result<(), Error> {
                let digest = DynHash::digest(hash, msg);
                let sig = sk.sign_prehashed(hash, digest.as_ref(), rng)?;
                out.extend_from_slice(sig.as_der());
                Ok(())
            }

            fn verify(
                pk: &Self::Public,
                hash: HashAlgorithm,
                msg: &[u8],
                sig: &[u8],
            ) -> Result<(), Error> {
                $($m)::+::verify(pk, hash, msg, sig).map_err(|_| Error::InvalidSignature)
            }
        }
    };
}

ecdsa_curve!(P256, nist::p256);
ecdsa_curve!(P384, nist::p384);
ecdsa_curve!(P521, nist::p521);
ecdsa_curve!(Bp256, brainpool::bp256);
ecdsa_curve!(Bp384, brainpool::bp384);

/// A traditional public key, validated for its algorithm.
#[derive(Clone)]
pub(super) enum TradPublic {
    Rsa(Box<RsaPublicKey>),
    P256(nist::p256::PublicKey),
    P384(nist::p384::PublicKey),
    P521(nist::p521::PublicKey),
    Bp256(brainpool::bp256::PublicKey),
    Bp384(brainpool::bp384::PublicKey),
    Ed25519(ed25519::VerifyingKey),
    Ed448(ed448::VerifyingKey),
}

/// Applies `$body` to the ECDSA key held by `$value`, with `$ops` naming its
/// [`EcdsaCurveOps`] type; `$other` handles the RSA and EdDSA variants.
macro_rules! each_ecdsa {
    ($value:expr, $ty:ident, $key:ident, $ops:ident => $body:expr, _ => $other:expr) => {
        match $value {
            $ty::P256($key) => {
                type $ops = P256;
                $body
            }
            $ty::P384($key) => {
                type $ops = P384;
                $body
            }
            $ty::P521($key) => {
                type $ops = P521;
                $body
            }
            $ty::Bp256($key) => {
                type $ops = Bp256;
                $body
            }
            $ty::Bp384($key) => {
                type $ops = Bp384;
                $body
            }
            _ => $other,
        }
    };
}

/// Builds the variant of `$ty` for `$curve` from a value of the curve's
/// [`EcdsaCurveOps`] type `$ops`, computed by `$make`.
macro_rules! ecdsa_variant {
    ($curve:expr, $ty:ident, $ops:ident => $make:expr) => {
        match $curve {
            EcdsaCurve::P256 => {
                type $ops = P256;
                $ty::P256($make)
            }
            EcdsaCurve::P384 => {
                type $ops = P384;
                $ty::P384($make)
            }
            EcdsaCurve::P521 => {
                type $ops = P521;
                $ty::P521($make)
            }
            EcdsaCurve::BrainpoolP256r1 => {
                type $ops = Bp256;
                $ty::Bp256($make)
            }
            EcdsaCurve::BrainpoolP384r1 => {
                type $ops = Bp384;
                $ty::Bp384($make)
            }
        }
    };
}

/// Upper bound on a PKCS #1 `RSAPublicKey` encoding (modulus of up to
/// [`rsa::MAX_MODULUS_BYTES`], exponent below `2^33`).
const RSA_PUBLIC_DER_MAX_LEN: usize = rsa::MAX_MODULUS_BYTES + 16;

impl TradPublic {
    /// Parses and validates the traditional public key of `trad`: an RSA
    /// `RSAPublicKey` in DER with a modulus of exactly the algorithm's size
    /// (and an exponent the crate's RSA verifier accepts), an uncompressed
    /// X9.62 point on the algorithm's curve, or a raw EdDSA key.
    pub(super) fn parse(trad: Traditional, raw: &[u8]) -> Result<Self, Error> {
        Ok(match trad {
            Traditional::RsaPss { modulus_bits, .. }
            | Traditional::RsaPkcs1v15 { modulus_bits, .. } => {
                let key =
                    Box::new(RsaPublicKey::from_pkcs1_der(raw).map_err(|_| Error::InvalidKey)?);
                // The parser reads strict DER, so the canonical encoding
                // equals the input; checking it keeps one encoding per key
                // whatever the parser tolerates.
                let mut buf = [0u8; RSA_PUBLIC_DER_MAX_LEN];
                let n = key.to_pkcs1_der(&mut buf)?;
                if key.modulus_bits() != modulus_bits || buf[..n] != *raw {
                    return Err(Error::InvalidKey);
                }
                Self::Rsa(key)
            }
            Traditional::Ecdsa { curve, .. } => {
                ecdsa_variant!(curve, Self, Ops => Ops::parse_public(raw)?)
            }
            Traditional::Ed25519 => Self::Ed25519(ed25519::VerifyingKey::from_slice(raw)?),
            Traditional::Ed448 => Self::Ed448(ed448::VerifyingKey::from_slice(raw)?),
        })
    }

    /// Appends the RFC 10073 §4 encoding.
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        each_ecdsa!(self, TradPublic, k, Ops => Ops::encode_public(k, out), _ => match self {
            Self::Rsa(k) => {
                let mut buf = [0u8; RSA_PUBLIC_DER_MAX_LEN];
                let n = k.to_pkcs1_der(&mut buf)?;
                out.extend_from_slice(&buf[..n]);
            }
            Self::Ed25519(k) => out.extend_from_slice(k.as_bytes()),
            Self::Ed448(k) => out.extend_from_slice(k.as_bytes()),
            _ => return Err(Error::InvalidKey),
        });
        Ok(())
    }

    /// `Trad.Verify(tradPK, M', tradSig)`. Every rejection, including a
    /// signature of the wrong length or encoding, is
    /// [`Error::InvalidSignature`].
    pub(super) fn verify(&self, trad: Traditional, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let result = match (self, trad) {
            (Self::Rsa(k), Traditional::RsaPss { hash, .. }) => rsa::verify_pss(k, hash, msg, sig),
            (Self::Rsa(k), Traditional::RsaPkcs1v15 { hash, .. }) => {
                rsa::verify_pkcs1v15(k, hash, msg, sig)
            }
            (Self::Ed25519(k), Traditional::Ed25519) => match sig.try_into() {
                Ok(sig) => k.verify(msg, sig),
                Err(_) => Err(Error::InvalidSignature),
            },
            (Self::Ed448(k), Traditional::Ed448) => match sig.try_into() {
                Ok(sig) => k.verify(msg, sig),
                Err(_) => Err(Error::InvalidSignature),
            },
            (key, Traditional::Ecdsa { hash, .. }) => {
                each_ecdsa!(key, TradPublic, k, Ops => Ops::verify(k, hash, msg, sig),
                    _ => Err(Error::InvalidSignature))
            }
            // A key never meets another algorithm's parameters: both come
            // from the same `Algorithm`.
            _ => Err(Error::InvalidSignature),
        };
        result.map_err(|_| Error::InvalidSignature)
    }
}

/// A traditional private key. Each key is boxed on its own, so the heap
/// holds exactly the key (which wipes itself on drop) and no bytes of a
/// larger variant.
pub(super) enum TradSecret {
    Rsa(Box<RsaPrivateKey>),
    P256(Box<nist::p256::SigningKey>),
    P384(Box<nist::p384::SigningKey>),
    P521(Box<nist::p521::SigningKey>),
    Bp256(Box<brainpool::bp256::SigningKey>),
    Bp384(Box<brainpool::bp384::SigningKey>),
    Ed25519(Box<ed25519::SigningKey>),
    Ed448(Box<ed448::SigningKey>),
}

impl TradSecret {
    /// `Trad.KeyGen()`: a fresh key (RSA with `e = 65537`).
    pub(super) fn generate(trad: Traditional, rng: &dyn SecureRandom) -> Result<Self, Error> {
        Ok(match trad {
            Traditional::RsaPss { modulus_bits, .. }
            | Traditional::RsaPkcs1v15 { modulus_bits, .. } => {
                Self::Rsa(Box::new(RsaPrivateKey::generate(modulus_bits, rng)?))
            }
            Traditional::Ecdsa { curve, .. } => {
                ecdsa_variant!(curve, Self, Ops => Box::new(Ops::generate(rng)?))
            }
            Traditional::Ed25519 => Self::Ed25519(Box::new(ed25519::SigningKey::generate(rng)?)),
            Traditional::Ed448 => Self::Ed448(Box::new(ed448::SigningKey::generate(rng)?)),
        })
    }

    /// Parses the RFC 10073 §4 encoding of the traditional private key of
    /// `trad`. Every rejection is [`Error::InvalidKey`].
    pub(super) fn parse(trad: Traditional, der: &[u8]) -> Result<Self, Error> {
        let key = match trad {
            Traditional::RsaPss { modulus_bits, .. }
            | Traditional::RsaPkcs1v15 { modulus_bits, .. } => {
                // Version 0 without `otherPrimeInfos` (the parser rejects
                // version 1 and trailing data), validated and self-tested.
                let key =
                    Box::new(RsaPrivateKey::from_pkcs1_der(der).map_err(|_| Error::InvalidKey)?);
                if key.modulus_bits() != modulus_bits {
                    return Err(Error::InvalidKey);
                }
                Self::Rsa(key)
            }
            Traditional::Ecdsa { curve, .. } => {
                ecdsa_variant!(curve, Self, Ops => Box::new(Ops::parse_private(der)?))
            }
            Traditional::Ed25519 => {
                let mut seed = Zeroizing([0u8; ed25519::SEED_LEN]);
                if der.len() != seed.0.len() {
                    return Err(Error::InvalidKey);
                }
                seed.0.copy_from_slice(der);
                Self::Ed25519(Box::new(ed25519::SigningKey::from_seed(&seed.0)))
            }
            Traditional::Ed448 => {
                let mut seed = Zeroizing([0u8; ed448::SEED_LEN]);
                if der.len() != seed.0.len() {
                    return Err(Error::InvalidKey);
                }
                seed.0.copy_from_slice(der);
                Self::Ed448(Box::new(ed448::SigningKey::from_seed(&seed.0)))
            }
        };
        Ok(key)
    }

    /// Upper bound on the length of [`Self::encode`]'s output.
    pub(super) fn encoded_max_len(trad: Traditional) -> usize {
        match trad {
            Traditional::RsaPss { .. } | Traditional::RsaPkcs1v15 { .. } => {
                rsa::MAX_PKCS1_PRIVATE_KEY_DER_LEN
            }
            Traditional::Ecdsa { curve, .. } => match curve {
                EcdsaCurve::P256 => nist::p256::SEC1_PRIVATE_MAX_LEN,
                EcdsaCurve::P384 => nist::p384::SEC1_PRIVATE_MAX_LEN,
                EcdsaCurve::P521 => nist::p521::SEC1_PRIVATE_MAX_LEN,
                EcdsaCurve::BrainpoolP256r1 => brainpool::bp256::SEC1_PRIVATE_MAX_LEN,
                EcdsaCurve::BrainpoolP384r1 => brainpool::bp384::SEC1_PRIVATE_MAX_LEN,
            },
            Traditional::Ed25519 => ed25519::SEED_LEN,
            Traditional::Ed448 => ed448::SEED_LEN,
        }
    }

    /// Appends the RFC 10073 §4 encoding: `RSAPrivateKey` (version 0),
    /// `ECPrivateKey` with `namedCurve` and without `publicKey`, or the raw
    /// EdDSA private key. `out` must have room for
    /// [`Self::encoded_max_len`] more bytes, so that it does not reallocate
    /// and leave a copy of the key behind.
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        each_ecdsa!(self, TradSecret, k, Ops => Ops::encode_private(k, out)?, _ => match self {
            Self::Rsa(k) => {
                let mut buf = Zeroizing([0u8; rsa::MAX_PKCS1_PRIVATE_KEY_DER_LEN]);
                let n = k.to_pkcs1_der(&mut buf.0)?;
                out.extend_from_slice(&buf.0[..n]);
            }
            Self::Ed25519(k) => out.extend_from_slice(k.seed()),
            Self::Ed448(k) => out.extend_from_slice(k.seed()),
            _ => return Err(Error::InvalidKey),
        });
        Ok(())
    }

    /// The public key.
    pub(super) fn public(&self) -> TradPublic {
        match self {
            Self::Rsa(k) => TradPublic::Rsa(Box::new(k.public_key().clone())),
            Self::P256(k) => TradPublic::P256(P256::public_of(k)),
            Self::P384(k) => TradPublic::P384(P384::public_of(k)),
            Self::P521(k) => TradPublic::P521(P521::public_of(k)),
            Self::Bp256(k) => TradPublic::Bp256(Bp256::public_of(k)),
            Self::Bp384(k) => TradPublic::Bp384(Bp384::public_of(k)),
            Self::Ed25519(k) => TradPublic::Ed25519(k.verifying_key()),
            Self::Ed448(k) => TradPublic::Ed448(k.verifying_key()),
        }
    }

    /// `Trad.Sign(tradSK, M')`, appended to `out`. With `rng`, RSASSA-PSS
    /// draws its salt and ECDSA hedges its RFC 6979 nonce from it, and RSA
    /// blinds with it; without, ECDSA uses the plain RFC 6979 nonce, RSA
    /// PKCS #1 v1.5 blinds with operating-system entropy where available
    /// (its signatures are deterministic either way), and RSASSA-PSS,
    /// which needs a random salt, returns [`Error::Unsupported`]. EdDSA is
    /// deterministic and ignores `rng`.
    pub(super) fn sign(
        &self,
        trad: Traditional,
        msg: &[u8],
        rng: Option<&dyn SecureRandom>,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        match (self, trad) {
            (Self::Rsa(k), Traditional::RsaPss { hash, .. }) => {
                let rng = rng.ok_or(Error::Unsupported)?;
                let mut sig = [0u8; rsa::MAX_MODULUS_BYTES];
                let n = k.sign_pss(hash, msg, rng, &mut sig)?;
                out.extend_from_slice(&sig[..n]);
            }
            (Self::Rsa(k), Traditional::RsaPkcs1v15 { hash, .. }) => {
                let mut sig = [0u8; rsa::MAX_MODULUS_BYTES];
                let n = match rng {
                    Some(rng) => k.sign_pkcs1v15_with_rng(hash, msg, rng, &mut sig)?,
                    None => k.sign_pkcs1v15(hash, msg, &mut sig)?,
                };
                out.extend_from_slice(&sig[..n]);
            }
            (Self::Ed25519(k), Traditional::Ed25519) => out.extend_from_slice(&k.sign(msg)),
            (Self::Ed448(k), Traditional::Ed448) => out.extend_from_slice(&k.sign(msg)),
            (key, Traditional::Ecdsa { hash, .. }) => {
                each_ecdsa!(key, TradSecret, k, Ops => Ops::sign(k, hash, msg, rng, out)?,
                    _ => return Err(Error::InvalidKey))
            }
            _ => return Err(Error::InvalidKey),
        }
        Ok(())
    }
}
