//! Private keys: generation, the PEM and DER forms this tool reads and
//! writes, and their public halves.

mod parse;
mod public;
mod sign;

use browntls::pki_types::alg_id;
use browntls_crypto::curve448::ed448;
use browntls_crypto::curve25519::ed25519;
use browntls_crypto::mldsa::{self, MlDsa44, MlDsa65, MlDsa87, PrivateKeyFormat};
use browntls_crypto::nist::{p256, p384, p521};
use browntls_crypto::rand::OsRng;
use browntls_crypto::rsa::{
    MAX_MODULUS_BYTES, MAX_PKCS8_PRIVATE_KEY_DER_LEN, RsaKeyAlgorithm, RsaPrivateKey,
};
use browntls_crypto::zeroize::Zeroizing;
use clap::ValueEnum;

use crate::der;
use crate::error::{Error, Result};

pub(crate) use parse::{is_pem, parse_private_key};
pub(crate) use public::{PublicKey, parse_public_key};
pub(crate) use sign::{RsaPadding, SignOptions};

/// `id-ecPublicKey` (RFC 5480 §2.1.1).
pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// A key type `key generate` can create.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyAlgorithm {
    /// ECDSA on NIST P-256.
    P256,
    /// ECDSA on NIST P-384.
    P384,
    /// ECDSA on NIST P-521.
    P521,
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// Ed448 (RFC 8032).
    Ed448,
    /// RSA (`rsaEncryption`), for PKCS #1 v1.5 and PSS signatures.
    Rsa,
    /// RSA restricted to PSS signatures (`id-RSASSA-PSS`, RFC 4055).
    RsaPss,
    /// ML-DSA-44 (FIPS 204, RFC 9881).
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, RFC 9881).
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, RFC 9881).
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

/// A private key of any supported type.
pub(crate) enum PrivateKey {
    /// ECDSA P-256.
    P256(p256::SigningKey),
    /// ECDSA P-384.
    P384(p384::SigningKey),
    /// ECDSA P-521.
    P521(p521::SigningKey),
    /// Ed25519.
    Ed25519(ed25519::SigningKey),
    /// Ed448.
    Ed448(ed448::SigningKey),
    /// RSA, with the algorithm its key is labelled with.
    Rsa(Box<RsaPrivateKey>, RsaKeyAlgorithm),
    /// ML-DSA-44.
    MlDsa44(Box<mldsa::SigningKey<MlDsa44>>),
    /// ML-DSA-65.
    MlDsa65(Box<mldsa::SigningKey<MlDsa65>>),
    /// ML-DSA-87.
    MlDsa87(Box<mldsa::SigningKey<MlDsa87>>),
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey({})", self.public_key().describe())
    }
}

/// The RSA modulus sizes `key generate` accepts.
pub(crate) const RSA_BITS: [usize; 3] = [2048, 3072, 4096];

impl PrivateKey {
    /// Generates a key of `algorithm`; `rsa_bits` is the RSA modulus size.
    pub(crate) fn generate(algorithm: KeyAlgorithm, rsa_bits: usize) -> Result<Self> {
        let rng = OsRng;
        let rsa = |alg| -> Result<Self> {
            if !RSA_BITS.contains(&rsa_bits) {
                return Err(Error::new(format!(
                    "unsupported RSA key size {rsa_bits} (choose 2048, 3072 or 4096)"
                )));
            }
            Ok(Self::Rsa(
                Box::new(RsaPrivateKey::generate(rsa_bits, &rng)?),
                alg,
            ))
        };
        Ok(match algorithm {
            KeyAlgorithm::P256 => Self::P256(p256::SigningKey::generate(&rng)?),
            KeyAlgorithm::P384 => Self::P384(p384::SigningKey::generate(&rng)?),
            KeyAlgorithm::P521 => Self::P521(p521::SigningKey::generate(&rng)?),
            KeyAlgorithm::Ed25519 => Self::Ed25519(ed25519::SigningKey::generate(&rng)?),
            KeyAlgorithm::Ed448 => Self::Ed448(ed448::SigningKey::generate(&rng)?),
            KeyAlgorithm::Rsa => rsa(RsaKeyAlgorithm::RsaEncryption)?,
            KeyAlgorithm::RsaPss => rsa(RsaKeyAlgorithm::RsassaPss(None))?,
            KeyAlgorithm::MlDsa44 => Self::MlDsa44(Box::new(mldsa::SigningKey::generate(&rng)?)),
            KeyAlgorithm::MlDsa65 => Self::MlDsa65(Box::new(mldsa::SigningKey::generate(&rng)?)),
            KeyAlgorithm::MlDsa87 => Self::MlDsa87(Box::new(mldsa::SigningKey::generate(&rng)?)),
        })
    }

    /// The PKCS #8 encoding (RFC 5958), wiped when dropped. ML-DSA keys are
    /// written in the seed form RFC 9881 §6 recommends where the seed is
    /// known, and in the expanded form otherwise.
    pub(crate) fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        fn fixed(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
            Zeroizing(bytes.to_vec())
        }
        fn mldsa_pkcs8<P: mldsa::ParameterSet>(
            key: &mldsa::SigningKey<P>,
        ) -> Result<Zeroizing<Vec<u8>>> {
            let format = if key.seed().is_some() {
                PrivateKeyFormat::Seed
            } else {
                PrivateKeyFormat::Expanded
            };
            let mut out = Zeroizing(vec![0u8; mldsa::SigningKey::<P>::PKCS8_MAX_LEN]);
            let len = key.to_pkcs8_der(format, &mut out)?;
            out.truncate(len);
            Ok(out)
        }
        macro_rules! ec_pkcs8 {
            ($curve:ident, $key:expr) => {{
                let mut sec1 = Zeroizing([0u8; $curve::SEC1_PRIVATE_MAX_LEN]);
                let len = $key.secret_key().to_sec1_der(&mut sec1[..])?;
                let algorithm =
                    der::sequence(&[&der::oid(OID_EC_PUBLIC_KEY), &der::oid($curve::OID)]);
                let mut inner = Zeroizing(der::octet_string(&sec1[..len]));
                let out = der::sequence(&[&der::unsigned_integer(&[]), &algorithm, &inner]);
                inner.0.fill(0);
                Zeroizing(out)
            }};
        }
        Ok(match self {
            Self::P256(k) => ec_pkcs8!(p256, k),
            Self::P384(k) => ec_pkcs8!(p384, k),
            Self::P521(k) => ec_pkcs8!(p521, k),
            Self::Ed25519(k) => fixed(&k.to_pkcs8_der()[..]),
            Self::Ed448(k) => fixed(&k.to_pkcs8_der()[..]),
            Self::Rsa(k, alg) => {
                let mut out = Zeroizing(vec![0u8; MAX_PKCS8_PRIVATE_KEY_DER_LEN]);
                let len = k.to_pkcs8_der_with_algorithm(*alg, &mut out)?;
                out.truncate(len);
                out
            }
            Self::MlDsa44(k) => mldsa_pkcs8(k)?,
            Self::MlDsa65(k) => mldsa_pkcs8(k)?,
            Self::MlDsa87(k) => mldsa_pkcs8(k)?,
        })
    }

    /// The PEM form of [`Self::to_pkcs8_der`] (`PRIVATE KEY`).
    pub(crate) fn to_pkcs8_pem(&self) -> Result<Zeroizing<Vec<u8>>> {
        let der = self.to_pkcs8_der()?;
        Ok(Zeroizing(
            crate::encoding::pem("PRIVATE KEY", &der).into_bytes(),
        ))
    }

    /// The public key.
    pub(crate) fn public_key(&self) -> PublicKey {
        match self {
            Self::P256(k) => PublicKey::P256(k.verifying_key()),
            Self::P384(k) => PublicKey::P384(k.verifying_key()),
            Self::P521(k) => PublicKey::P521(k.verifying_key()),
            Self::Ed25519(k) => PublicKey::Ed25519(k.verifying_key()),
            Self::Ed448(k) => PublicKey::Ed448(k.verifying_key()),
            Self::Rsa(k, alg) => PublicKey::Rsa(Box::new(k.public_key().clone()), *alg),
            Self::MlDsa44(k) => PublicKey::MlDsa44(Box::new(k.verifying_key().clone())),
            Self::MlDsa65(k) => PublicKey::MlDsa65(Box::new(k.verifying_key().clone())),
            Self::MlDsa87(k) => PublicKey::MlDsa87(Box::new(k.verifying_key().clone())),
        }
    }
}

/// Encodes an RSA public key as a `SubjectPublicKeyInfo` labelled `alg`.
pub(crate) fn rsa_spki(
    key: &browntls_crypto::rsa::RsaPublicKey,
    alg: RsaKeyAlgorithm,
) -> Result<Vec<u8>> {
    let mut pkcs1 = vec![0u8; MAX_MODULUS_BYTES + 16];
    let len = key.to_pkcs1_der(&mut pkcs1)?;
    let mut alg_buf = [0u8; browntls_crypto::rsa::MAX_ALGORITHM_IDENTIFIER_LEN];
    let alg_len = alg.encode_algorithm_identifier(&mut alg_buf)?;
    Ok(der::spki(&alg_buf[..alg_len], &pkcs1[..len]))
}

/// The `AlgorithmIdentifier` contents of an Ed25519 or Ed448 key.
pub(crate) fn eddsa_algorithm(ed448: bool) -> &'static [u8] {
    if ed448 {
        alg_id::ED448.as_bytes()
    } else {
        alg_id::ED25519.as_bytes()
    }
}
