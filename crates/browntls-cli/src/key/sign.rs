//! Signing with a private key, and the scheme a key and the command-line
//! options select.

use browntls_crypto::hash::HashAlgorithm;
use browntls_crypto::rand::OsRng;
use browntls_crypto::rsa::{MAX_MODULUS_BYTES, RsaKeyAlgorithm};
use clap::ValueEnum;

use super::{PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::hash::HashArg;

/// The RSA signature padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum RsaPadding {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2).
    Pkcs1,
    /// RSASSA-PSS (RFC 8017 §8.1) with MGF1 over the same hash and a salt
    /// as long as the digest.
    Pss,
}

/// What the caller chose about a signature; unset choices take the key's
/// defaults.
#[derive(Clone, Debug, Default)]
pub(crate) struct SignOptions {
    /// The message hash (ECDSA and RSA only).
    pub(crate) hash: Option<HashArg>,
    /// The RSA padding.
    pub(crate) padding: Option<RsaPadding>,
    /// The context string (Ed448, ML-DSA, SLH-DSA and composite ML-DSA
    /// only, at most 255 bytes).
    pub(crate) context: Vec<u8>,
}

/// A resolved signature scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Scheme {
    /// The message hash; meaningful for ECDSA and RSA only.
    pub(crate) hash: HashAlgorithm,
    /// The RSA padding; meaningful for RSA only.
    pub(crate) padding: RsaPadding,
}

/// The hashes RSA signatures accept here.
const RSA_HASHES: [HashAlgorithm; 3] = [
    HashAlgorithm::Sha256,
    HashAlgorithm::Sha384,
    HashAlgorithm::Sha512,
];

impl SignOptions {
    /// The scheme for `key`, or why the options do not fit it.
    pub(crate) fn resolve(&self, key: &PublicKey) -> Result<Scheme> {
        let hash = self.hash.map(HashArg::algorithm);
        let reject = |what: &str| {
            Err(Error::new(format!(
                "{what} does not apply to {} keys",
                key.describe()
            )))
        };
        let pure = |key_hash| -> Result<Scheme> {
            if hash.is_some() {
                return reject("--hash");
            }
            if self.padding.is_some() {
                return reject("--rsa-padding");
            }
            Ok(Scheme {
                hash: key_hash,
                padding: RsaPadding::Pkcs1,
            })
        };
        let context_ok = matches!(
            key,
            PublicKey::Ed448(_)
                | PublicKey::MlDsa44(_)
                | PublicKey::MlDsa65(_)
                | PublicKey::MlDsa87(_)
                | PublicKey::SlhDsa(_)
                | PublicKey::Composite(_)
        );
        if !self.context.is_empty() && !context_ok {
            return reject("--context");
        }
        if self.context.len() > 255 {
            return Err(Error::new("--context is longer than 255 bytes"));
        }
        match key {
            PublicKey::P256(_) | PublicKey::P384(_) | PublicKey::P521(_) => {
                if self.padding.is_some() {
                    return reject("--rsa-padding");
                }
                let default = key.ecdsa_hash().unwrap_or(HashAlgorithm::Sha256);
                Ok(Scheme {
                    hash: hash.unwrap_or(default),
                    padding: RsaPadding::Pkcs1,
                })
            }
            PublicKey::Rsa(_, alg) => {
                let (padding, hash) = match (*alg, self.padding) {
                    (RsaKeyAlgorithm::RsaEncryption, padding) => (
                        padding.unwrap_or(RsaPadding::Pkcs1),
                        hash.unwrap_or(HashAlgorithm::Sha256),
                    ),
                    (RsaKeyAlgorithm::RsassaPss(_), Some(RsaPadding::Pkcs1)) => {
                        return Err(Error::new(
                            "an RSA-PSS key signs with --rsa-padding pss only",
                        ));
                    }
                    (RsaKeyAlgorithm::RsassaPss(bound), _) => {
                        let hash = hash.or(bound).unwrap_or(HashAlgorithm::Sha256);
                        if bound.is_some_and(|b| b != hash) {
                            return Err(Error::new(format!(
                                "this RSA-PSS key is restricted to {}",
                                crate::hash::name(bound.unwrap_or(hash))
                            )));
                        }
                        (RsaPadding::Pss, hash)
                    }
                };
                if !RSA_HASHES.contains(&hash) {
                    return Err(Error::new("RSA signatures use sha256, sha384 or sha512"));
                }
                Ok(Scheme { hash, padding })
            }
            _ => pure(HashAlgorithm::Sha256),
        }
    }
}

impl PrivateKey {
    /// Signs `msg` with the scheme `options` resolve to for this key.
    pub(crate) fn sign(&self, msg: &[u8], options: &SignOptions) -> Result<Vec<u8>> {
        let scheme = options.resolve(&self.public_key())?;
        let rng = OsRng;
        let ctx = &options.context[..];
        Ok(match self {
            Self::P256(k) => k.sign(scheme.hash, msg, &rng)?.as_der().to_vec(),
            Self::P384(k) => k.sign(scheme.hash, msg, &rng)?.as_der().to_vec(),
            Self::P521(k) => k.sign(scheme.hash, msg, &rng)?.as_der().to_vec(),
            Self::Ed25519(k) => k.sign(msg).to_vec(),
            Self::Ed448(k) => k.sign_with_context(ctx, msg)?.to_vec(),
            Self::Rsa(k, _) => {
                let mut out = vec![0u8; MAX_MODULUS_BYTES];
                let len = match scheme.padding {
                    RsaPadding::Pkcs1 => {
                        k.sign_pkcs1v15_with_rng(scheme.hash, msg, &rng, &mut out)?
                    }
                    RsaPadding::Pss => k.sign_pss(scheme.hash, msg, &rng, &mut out)?,
                };
                out.truncate(len);
                out
            }
            Self::MlDsa44(k) => k.sign(msg, ctx, &rng)?.as_ref().to_vec(),
            Self::MlDsa65(k) => k.sign(msg, ctx, &rng)?.as_ref().to_vec(),
            Self::MlDsa87(k) => k.sign(msg, ctx, &rng)?.as_ref().to_vec(),
            Self::SlhDsa(k) => k.sign(msg, ctx, &rng)?,
            Self::Composite(k) => k.sign(msg, ctx, &rng)?,
        })
    }
}
