//! SLH-DSA and composite ML-DSA signing keys for the certificate builder,
//! the RFC 9909 and RFC 10073 identifiers of each algorithm (written out
//! here, independently of the provider's tables), and chains of such
//! issuers.

#![allow(dead_code, unreachable_pub)]

use browntls_core::crypto::native;
use browntls_crypto::composite_mldsa;
use browntls_crypto::rand::OsRng;
use browntls_crypto::slhdsa::{self, Algorithm, ParameterSet};
use browntls_pki::{AlgorithmIdentifier, SignatureVerificationAlgorithm, alg_id};
use sha2::Digest as _;

use crate::Purpose;
use crate::support::Chain;
use crate::x509::{
    CLIENT_AUTH, CertSpec, SignKey, basic_constraints, ext_key_usage, key_usage, ku,
};

/// Every SLH-DSA parameter set with its pure and HashSLH-DSA identifiers
/// (RFC 9909 §3).
pub const SLH_DSA_IDS: [(ParameterSet, AlgorithmIdentifier, AlgorithmIdentifier); 12] = [
    (
        ParameterSet::Sha2_128s,
        alg_id::SLH_DSA_SHA2_128S,
        alg_id::HASH_SLH_DSA_SHA2_128S_SHA256,
    ),
    (
        ParameterSet::Sha2_128f,
        alg_id::SLH_DSA_SHA2_128F,
        alg_id::HASH_SLH_DSA_SHA2_128F_SHA256,
    ),
    (
        ParameterSet::Sha2_192s,
        alg_id::SLH_DSA_SHA2_192S,
        alg_id::HASH_SLH_DSA_SHA2_192S_SHA512,
    ),
    (
        ParameterSet::Sha2_192f,
        alg_id::SLH_DSA_SHA2_192F,
        alg_id::HASH_SLH_DSA_SHA2_192F_SHA512,
    ),
    (
        ParameterSet::Sha2_256s,
        alg_id::SLH_DSA_SHA2_256S,
        alg_id::HASH_SLH_DSA_SHA2_256S_SHA512,
    ),
    (
        ParameterSet::Sha2_256f,
        alg_id::SLH_DSA_SHA2_256F,
        alg_id::HASH_SLH_DSA_SHA2_256F_SHA512,
    ),
    (
        ParameterSet::Shake128s,
        alg_id::SLH_DSA_SHAKE_128S,
        alg_id::HASH_SLH_DSA_SHAKE_128S_SHAKE128,
    ),
    (
        ParameterSet::Shake128f,
        alg_id::SLH_DSA_SHAKE_128F,
        alg_id::HASH_SLH_DSA_SHAKE_128F_SHAKE128,
    ),
    (
        ParameterSet::Shake192s,
        alg_id::SLH_DSA_SHAKE_192S,
        alg_id::HASH_SLH_DSA_SHAKE_192S_SHAKE256,
    ),
    (
        ParameterSet::Shake192f,
        alg_id::SLH_DSA_SHAKE_192F,
        alg_id::HASH_SLH_DSA_SHAKE_192F_SHAKE256,
    ),
    (
        ParameterSet::Shake256s,
        alg_id::SLH_DSA_SHAKE_256S,
        alg_id::HASH_SLH_DSA_SHAKE_256S_SHAKE256,
    ),
    (
        ParameterSet::Shake256f,
        alg_id::SLH_DSA_SHAKE_256F,
        alg_id::HASH_SLH_DSA_SHAKE_256F_SHAKE256,
    ),
];

/// Every composite ML-DSA algorithm with its identifier (RFC 10073 §6).
pub const COMPOSITE_IDS: [(composite_mldsa::Algorithm, AlgorithmIdentifier); 18] = {
    use composite_mldsa::Algorithm as A;
    [
        (
            A::MlDsa44Rsa2048PssSha256,
            alg_id::MLDSA44_RSA2048_PSS_SHA256,
        ),
        (
            A::MlDsa44Rsa2048Pkcs15Sha256,
            alg_id::MLDSA44_RSA2048_PKCS15_SHA256,
        ),
        (A::MlDsa44Ed25519Sha512, alg_id::MLDSA44_ED25519_SHA512),
        (A::MlDsa44EcdsaP256Sha256, alg_id::MLDSA44_ECDSA_P256_SHA256),
        (
            A::MlDsa65Rsa3072PssSha512,
            alg_id::MLDSA65_RSA3072_PSS_SHA512,
        ),
        (
            A::MlDsa65Rsa3072Pkcs15Sha512,
            alg_id::MLDSA65_RSA3072_PKCS15_SHA512,
        ),
        (
            A::MlDsa65Rsa4096PssSha512,
            alg_id::MLDSA65_RSA4096_PSS_SHA512,
        ),
        (
            A::MlDsa65Rsa4096Pkcs15Sha512,
            alg_id::MLDSA65_RSA4096_PKCS15_SHA512,
        ),
        (A::MlDsa65EcdsaP256Sha512, alg_id::MLDSA65_ECDSA_P256_SHA512),
        (A::MlDsa65EcdsaP384Sha512, alg_id::MLDSA65_ECDSA_P384_SHA512),
        (
            A::MlDsa65EcdsaBrainpoolP256r1Sha512,
            alg_id::MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
        ),
        (A::MlDsa65Ed25519Sha512, alg_id::MLDSA65_ED25519_SHA512),
        (A::MlDsa87EcdsaP384Sha512, alg_id::MLDSA87_ECDSA_P384_SHA512),
        (
            A::MlDsa87EcdsaBrainpoolP384r1Sha512,
            alg_id::MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
        ),
        (A::MlDsa87Ed448Shake256, alg_id::MLDSA87_ED448_SHAKE256),
        (
            A::MlDsa87Rsa3072PssSha512,
            alg_id::MLDSA87_RSA3072_PSS_SHA512,
        ),
        (
            A::MlDsa87Rsa4096PssSha512,
            alg_id::MLDSA87_RSA4096_PSS_SHA512,
        ),
        (A::MlDsa87EcdsaP521Sha512, alg_id::MLDSA87_ECDSA_P521_SHA512),
    ]
};

/// The RFC 9909 identifier of `alg`.
pub fn slh_dsa_id(alg: Algorithm) -> AlgorithmIdentifier {
    let (_, pure, hash) = SLH_DSA_IDS
        .iter()
        .find(|(set, _, _)| *set == alg.parameter_set())
        .unwrap();
    if alg.pre_hash().is_some() {
        *hash
    } else {
        *pure
    }
}

/// The RFC 10073 identifier of `alg`.
pub fn composite_id(alg: composite_mldsa::Algorithm) -> AlgorithmIdentifier {
    COMPOSITE_IDS.iter().find(|(a, _)| *a == alg).unwrap().1
}

/// The one algorithm of the default provider's certificate path list with
/// `id` as both identifiers.
pub fn default_alg(id: AlgorithmIdentifier) -> &'static dyn SignatureVerificationAlgorithm {
    let all = native::default_provider()
        .signature_verification_algorithms
        .all;
    let found: Vec<_> = all
        .iter()
        .filter(|a| a.public_key_alg_id() == id && a.signature_alg_id() == id)
        .collect();
    assert_eq!(found.len(), 1, "{id:?}");
    *found[0]
}

/// An SLH-DSA key, derived from a label (the same label gives the same key
/// material, `PK.seed || PK.root`, whether pure or HashSLH-DSA).
pub struct SlhKey {
    pub key: Box<slhdsa::SigningKey>,
}

impl core::fmt::Debug for SlhKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SlhKey({:?})", self.key.algorithm())
    }
}

impl SlhKey {
    pub fn new(alg: Algorithm, label: &str) -> Self {
        let n = alg.parameter_set().n();
        let part = |name: &str| -> Vec<u8> {
            sha2::Sha256::digest(format!(
                "browntls native SLH-DSA test {:?} {label} {name}",
                alg.parameter_set()
            ))[..n]
                .to_vec()
        };
        let key = slhdsa::SigningKey::from_seeds(
            alg,
            &part("SK.seed"),
            &part("SK.prf"),
            &part("PK.seed"),
        )
        .unwrap();
        Self { key: Box::new(key) }
    }

    pub fn pure(set: ParameterSet, label: &str) -> Self {
        Self::new(Algorithm::pure(set), label)
    }

    pub fn hash(set: ParameterSet, label: &str) -> Self {
        Self::new(Algorithm::hash(set), label)
    }

    /// The RFC 9909 PKCS #8 encoding of the private key (test data).
    pub fn pkcs8_der(&self) -> Vec<u8> {
        let mut der = vec![0; slhdsa::SigningKey::MAX_PKCS8_LEN];
        let len = self.key.to_pkcs8_der(&mut der).unwrap();
        der.truncate(len);
        der
    }
}

impl SignKey for SlhKey {
    fn key_alg(&self) -> AlgorithmIdentifier {
        slh_dsa_id(self.key.algorithm())
    }

    fn sig_alg(&self) -> AlgorithmIdentifier {
        slh_dsa_id(self.key.algorithm())
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().as_bytes().to_vec()
    }

    /// Deterministic, empty context (RFC 9909 §1).
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign_deterministic(msg, b"").unwrap()
    }
}

/// A composite ML-DSA key, freshly generated (RFC 10073 §3.1).
pub struct CompositeKey {
    pub key: Box<composite_mldsa::SigningKey>,
}

impl core::fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompositeKey({})", self.key.algorithm().name())
    }
}

impl CompositeKey {
    pub fn new(alg: composite_mldsa::Algorithm) -> Self {
        Self {
            key: Box::new(composite_mldsa::SigningKey::generate(alg, &OsRng).unwrap()),
        }
    }

    pub fn pkcs8_der(&self) -> Vec<u8> {
        self.key.to_pkcs8_der().unwrap().to_vec()
    }
}

impl SignKey for CompositeKey {
    fn key_alg(&self) -> AlgorithmIdentifier {
        composite_id(self.key.algorithm())
    }

    fn sig_alg(&self) -> AlgorithmIdentifier {
        composite_id(self.key.algorithm())
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().as_bytes().to_vec()
    }

    /// Hedged, empty context (RFC 10073 §5.3).
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(msg, b"", &OsRng).unwrap()
    }
}

/// `key` presented under another identifier: its public key and
/// signatures, with `id` as the `SubjectPublicKeyInfo` and signature
/// algorithm.
#[allow(missing_debug_implementations)]
pub struct Relabelled<'a> {
    pub key: &'a dyn SignKey,
    pub id: AlgorithmIdentifier,
}

impl SignKey for Relabelled<'_> {
    fn key_alg(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn sig_alg(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(msg)
    }
}

/// `root -> intermediates -> end entity` with any signing keys:
/// `intermediates` nearest the root first; the root is self-signed.
pub fn chain(
    root: &dyn SignKey,
    intermediates: &[&dyn SignKey],
    ee: &dyn SignKey,
    purpose: Purpose,
) -> Chain {
    let root_cert = CertSpec::ca("root", "root", root).sign(root);
    let mut issuer: (String, &dyn SignKey) = ("root".to_owned(), root);
    let mut ints = Vec::new();
    for (i, key) in intermediates.iter().enumerate() {
        let subject = format!("intermediate {i}");
        ints.push(CertSpec::ca(&subject, &issuer.0, *key).sign(issuer.1));
        issuer = (subject, *key);
    }
    let spec = match purpose {
        Purpose::Server => CertSpec::ee("end entity", &issuer.0, ee),
        Purpose::Client => CertSpec::bare("end entity", &issuer.0, ee).with(vec![
            basic_constraints(false, None),
            key_usage(&[ku::DIGITAL_SIGNATURE]),
            ext_key_usage(&[CLIENT_AUTH]),
        ]),
    };
    let ee = spec.sign(issuer.1);
    ints.reverse();
    Chain {
        root: root_cert,
        intermediates: ints,
        ee,
    }
}
