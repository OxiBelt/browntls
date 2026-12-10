//! SLH-DSA (FIPS 205) test support for RFC 9909: signing keys derived at
//! run time from fixed labels, and test-only
//! `SignatureVerificationAlgorithm`s backed by the RustCrypto `slh-dsa`
//! crate as an independent oracle.
//!
//! Three identifiers are covered: pure SLH-DSA-SHA2-128s (the RFC 9909
//! Appendix C example), pure SLH-DSA-SHA2-128f and HashSLH-DSA-SHA2-128f
//! with SHA-256 (the fast parameter set keeps signing cheap). Pure SLH-DSA
//! signs and verifies with the empty context string (RFC 9909 §1);
//! HashSLH-DSA builds the FIPS 205 Algorithm 23 message
//! `0x01 || len(ctx) || ctx || OID(SHA-256) || SHA-256(M)` and runs the
//! internal functions over it, as `hash_slh_sign` and `hash_slh_verify` do
//! ([`hash_slh_sign_sha256`], [`hash_slh_verify_sha256`]; the certificate
//! tests use the empty context, the NIST ACVP known-answer tests of
//! `tests/slh_dsa_acvp.rs` a non-empty one).
//!
//! No private key is stored: `SK.seed`, `SK.prf` and `PK.seed` are SHA-256
//! of fixed strings, and signing is deterministic (`opt_rand = PK.seed`).
//!
//! Include it together with `common/x509_builder.rs` (as `crate::x509`).

#![allow(dead_code, unreachable_pub, clippy::unwrap_used, clippy::expect_used)]

use browntls_pki::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use sha2::Digest as _;
use slh_dsa::{ParameterSet, Sha2_128f, Sha2_128s, Signature, SigningKey, VerifyingKey};

use crate::x509::SignKey;

/// The DER encoding of `id-sha256` (2.16.840.1.101.3.4.2.1), the `OID`
/// of FIPS 205 Algorithm 23 for a SHA-256 pre-hash.
const OID_SHA256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];

/// An RFC 9909 identifier this module can verify (and, except for the
/// "s" parameter set, sign with).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slh {
    /// `id-slh-dsa-sha2-128s` (verification only).
    Sha2_128s,
    /// `id-slh-dsa-sha2-128f`.
    Sha2_128f,
    /// `id-hash-slh-dsa-sha2-128f-with-sha256`.
    HashSha2_128f,
}

impl Slh {
    pub fn alg_id(self) -> AlgorithmIdentifier {
        match self {
            Self::Sha2_128s => alg_id::SLH_DSA_SHA2_128S,
            Self::Sha2_128f => alg_id::SLH_DSA_SHA2_128F,
            Self::HashSha2_128f => alg_id::HASH_SLH_DSA_SHA2_128F_SHA256,
        }
    }

    /// FIPS 205 Table 2 signature length.
    pub fn signature_len(self) -> usize {
        match self {
            Self::Sha2_128s => 7856,
            Self::Sha2_128f | Self::HashSha2_128f => 17088,
        }
    }

    pub fn alg(self) -> &'static SlhDsaAlg {
        match self {
            Self::Sha2_128s => &SLH_DSA_SHA2_128S,
            Self::Sha2_128f => &SLH_DSA_SHA2_128F,
            Self::HashSha2_128f => &HASH_SLH_DSA_SHA2_128F_SHA256,
        }
    }
}

// ---------------------------------------------------------------------------
// Verification (the oracle)
// ---------------------------------------------------------------------------

fn decode<P: ParameterSet>(key: &[u8], sig: &[u8]) -> Option<(VerifyingKey<P>, Signature<P>)> {
    Some((
        VerifyingKey::<P>::try_from(key).ok()?,
        Signature::<P>::try_from(sig).ok()?,
    ))
}

/// Pure SLH-DSA with the empty context.
fn verify_pure<P: ParameterSet>(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    decode::<P>(key, sig)
        .is_some_and(|(vk, sig)| vk.try_verify_with_context(msg, &[], &sig).is_ok())
}

/// The first two octets of the FIPS 205 Algorithm 23 and 25 message
/// `M'` for a pre-hash: `0x01` (HashSLH-DSA, where pure SLH-DSA has `0x00`)
/// and the context length. Panics if `ctx` is longer than 255 octets.
fn hash_prefix(ctx: &[u8]) -> [u8; 2] {
    [
        0x01,
        u8::try_from(ctx.len()).expect("context of at most 255 octets"),
    ]
}

/// HashSLH-DSA with SHA-256 and the context `ctx` (FIPS 205 Algorithm 25):
/// verifies `sig` over
/// `0x01 || len(ctx) || ctx || OID(SHA-256) || SHA-256(msg)`.
pub fn hash_slh_verify_sha256<P: ParameterSet>(
    key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    let digest = sha2::Sha256::digest(msg);
    decode::<P>(key, sig).is_some_and(|(vk, sig)| {
        vk.slh_verify_internal(&[&hash_prefix(ctx), ctx, &OID_SHA256, &digest], &sig)
            .is_ok()
    })
}

/// HashSLH-DSA with SHA-256 and the context `ctx` (FIPS 205 Algorithm 23),
/// deterministic when `opt_rand` is `None` (`opt_rand = PK.seed`).
pub fn hash_slh_sign_sha256<P: ParameterSet>(
    key: &SigningKey<P>,
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Signature<P> {
    let digest = sha2::Sha256::digest(msg);
    key.slh_sign_internal(&[&hash_prefix(ctx), ctx, &OID_SHA256, &digest], opt_rand)
}

/// A test-only SLH-DSA verification algorithm (RFC 9909 identifiers, one
/// for both the key and the signature).
#[derive(Debug)]
pub struct SlhDsaAlg {
    slh: Slh,
}

impl SignatureVerificationAlgorithm for SlhDsaAlg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let ok = match self.slh {
            Slh::Sha2_128s => verify_pure::<Sha2_128s>(public_key, message, signature),
            Slh::Sha2_128f => verify_pure::<Sha2_128f>(public_key, message, signature),
            Slh::HashSha2_128f => {
                hash_slh_verify_sha256::<Sha2_128f>(public_key, message, &[], signature)
            }
        };
        if ok { Ok(()) } else { Err(InvalidSignature) }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.slh.alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.slh.alg_id()
    }
}

pub static SLH_DSA_SHA2_128S: SlhDsaAlg = SlhDsaAlg {
    slh: Slh::Sha2_128s,
};
pub static SLH_DSA_SHA2_128F: SlhDsaAlg = SlhDsaAlg {
    slh: Slh::Sha2_128f,
};
pub static HASH_SLH_DSA_SHA2_128F_SHA256: SlhDsaAlg = SlhDsaAlg {
    slh: Slh::HashSha2_128f,
};

/// The three SLH-DSA test algorithms.
pub static SLH_DSA_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    &SLH_DSA_SHA2_128S,
    &SLH_DSA_SHA2_128F,
    &HASH_SLH_DSA_SHA2_128F_SHA256,
];

// ---------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------

/// An SLH-DSA-SHA2-128f signing key, labelled pure or HashSLH-DSA.
pub struct SlhKey {
    slh: Slh,
    key: Box<SigningKey<Sha2_128f>>,
}

impl core::fmt::Debug for SlhKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SlhKey::{:?}", self.slh)
    }
}

impl SlhKey {
    /// The SHA2-128f key for `label` (`slh` is `Sha2_128f` or
    /// `HashSha2_128f`; the same label gives the same key material).
    pub fn new(slh: Slh, label: &str) -> Self {
        assert_ne!(slh, Slh::Sha2_128s, "only the fast parameter set signs");
        let part = |name: &str| -> [u8; 16] {
            let digest = sha2::Sha256::digest(format!("browntls RFC 9909 test key {label} {name}"));
            digest[..16].try_into().unwrap()
        };
        let key =
            SigningKey::slh_keygen_internal(&part("SK.seed"), &part("SK.prf"), &part("PK.seed"));
        Self {
            slh,
            key: Box::new(key),
        }
    }

    pub fn slh(&self) -> Slh {
        self.slh
    }
}

impl SignKey for SlhKey {
    fn key_alg(&self) -> AlgorithmIdentifier {
        self.slh.alg_id()
    }

    fn sig_alg(&self) -> AlgorithmIdentifier {
        self.slh.alg_id()
    }

    /// `PK.seed || PK.root`.
    fn public_key(&self) -> Vec<u8> {
        let vk: &VerifyingKey<Sha2_128f> = self.key.as_ref().as_ref();
        vk.to_bytes().to_vec()
    }

    /// Deterministic pure SLH-DSA with the empty context, or HashSLH-DSA
    /// with SHA-256 and the empty context.
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sig = match self.slh {
            Slh::Sha2_128f => self.key.try_sign_with_context(msg, &[], None).unwrap(),
            Slh::HashSha2_128f => hash_slh_sign_sha256(&*self.key, msg, &[], None),
            Slh::Sha2_128s => unreachable!(),
        };
        sig.to_bytes().to_vec()
    }
}
