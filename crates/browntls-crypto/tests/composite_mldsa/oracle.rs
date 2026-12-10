//! Differential tests: composite signatures checked component by component
//! with independent implementations (RustCrypto `ml-dsa`, `p256`, `p384`,
//! `ecdsa` for brainpoolP256r1, `ed25519-dalek`, `ed448-goldilocks`, and
//! `sha2` / `sha3` for the message representative), in both directions.
//!
//! Our hedged signatures verify under the oracles; signatures composed by
//! the oracles verify under our keys; and our deterministic signatures equal
//! the oracles' byte for byte (deterministic ML-DSA, RFC 6979 ECDSA and
//! EdDSA are all deterministic).

use browntls_crypto::composite_mldsa::{Algorithm, MlDsaLevel, PreHash, VerifyingKey};
use browntls_crypto::rand::OsRng;
use ecdsa::signature::{Signer as _, Verifier as _};
use sha2::Digest as _;
use shake::{ExtendableOutput as _, Update as _, XofReader as _};

use crate::{vector_key, vectors};

/// `M'` computed with the RustCrypto hashes, from the RFC 10073 §2.2
/// definition.
fn oracle_m_prime(alg: Algorithm, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut m = b"CompositeAlgorithmSignatures2025".to_vec();
    m.extend_from_slice(alg.label().as_bytes());
    m.push(u8::try_from(ctx.len()).unwrap());
    m.extend_from_slice(ctx);
    match alg.pre_hash() {
        PreHash::Sha256 => m.extend_from_slice(&sha2::Sha256::digest(msg)),
        PreHash::Sha512 => m.extend_from_slice(&sha2::Sha512::digest(msg)),
        PreHash::Shake256 => {
            let mut h = shake::Shake256::default();
            h.update(msg);
            let mut out = [0u8; 64];
            h.finalize_xof().read(&mut out);
            m.extend_from_slice(&out);
        }
    }
    m
}

macro_rules! by_level {
    ($level:expr, $p:ident => $body:expr) => {
        match $level {
            MlDsaLevel::MlDsa44 => {
                type $p = ml_dsa::MlDsa44;
                $body
            }
            MlDsaLevel::MlDsa65 => {
                type $p = ml_dsa::MlDsa65;
                $body
            }
            MlDsaLevel::MlDsa87 => {
                type $p = ml_dsa::MlDsa87;
                $body
            }
        }
    };
}

fn oracle_mldsa_verify(level: MlDsaLevel, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    by_level!(level, P => {
        let enc = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk).unwrap();
        let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
        ml_dsa::Signature::<P>::try_from(sig).is_ok_and(|s| vk.verify_with_context(msg, ctx, &s))
    })
}

fn oracle_mldsa_sign(level: MlDsaLevel, seed: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let seed: [u8; 32] = seed.try_into().unwrap();
    by_level!(level, P => {
        let sk = ml_dsa::SigningKey::<P>::from_seed(&seed.into());
        sk.expanded_key()
            .sign_deterministic(msg, ctx)
            .unwrap()
            .encode()
            .to_vec()
    })
}

/// The traditional oracles: verify `sig` over `msg` with the raw public key,
/// and sign `msg` deterministically with the raw private key (the EC scalar
/// is taken from the `ECPrivateKey` at its fixed offset).
fn oracle_trad_verify(alg: Algorithm, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        Algorithm::MlDsa44EcdsaP256Sha256 | Algorithm::MlDsa65EcdsaP256Sha512 => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(pk).unwrap();
            p256::ecdsa::Signature::from_der(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
        }
        Algorithm::MlDsa65EcdsaP384Sha512 | Algorithm::MlDsa87EcdsaP384Sha512 => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(pk).unwrap();
            p384::ecdsa::Signature::from_der(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
        }
        Algorithm::MlDsa65EcdsaBrainpoolP256r1Sha512 => {
            type C = bp256::r1::BrainpoolP256r1;
            let vk = ecdsa::VerifyingKey::<C>::from_sec1_bytes(pk).unwrap();
            ecdsa::Signature::<C>::from_der(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
        }
        Algorithm::MlDsa44Ed25519Sha512 | Algorithm::MlDsa65Ed25519Sha512 => {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(pk.try_into().unwrap()).unwrap();
            ed25519_dalek::Signature::from_slice(sig)
                .is_ok_and(|s| vk.verify_strict(msg, &s).is_ok())
        }
        Algorithm::MlDsa87Ed448Shake256 => {
            let vk = ed448_goldilocks::VerifyingKey::from_bytes(pk.try_into().unwrap()).unwrap();
            ed448_goldilocks::Signature::from_slice(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok())
        }
        _ => unreachable!("no oracle for {}", alg.name()),
    }
}

fn oracle_trad_sign(alg: Algorithm, sk: &[u8], msg: &[u8]) -> Vec<u8> {
    // ECPrivateKey: 30 len 02 01 01 04 len d ...
    let scalar = |fl: usize| &sk[7..7 + fl];
    match alg {
        Algorithm::MlDsa44EcdsaP256Sha256 | Algorithm::MlDsa65EcdsaP256Sha512 => {
            let k = p256::ecdsa::SigningKey::from_slice(scalar(32)).unwrap();
            let s: p256::ecdsa::Signature = k.sign(msg);
            s.to_der().as_bytes().to_vec()
        }
        Algorithm::MlDsa65EcdsaP384Sha512 | Algorithm::MlDsa87EcdsaP384Sha512 => {
            let k = p384::ecdsa::SigningKey::from_slice(scalar(48)).unwrap();
            let s: p384::ecdsa::Signature = k.sign(msg);
            s.to_der().as_bytes().to_vec()
        }
        Algorithm::MlDsa65EcdsaBrainpoolP256r1Sha512 => {
            type C = bp256::r1::BrainpoolP256r1;
            let k = ecdsa::SigningKey::<C>::from_slice(scalar(32)).unwrap();
            let s: ecdsa::Signature<C> = k.sign(msg);
            s.to_der().as_bytes().to_vec()
        }
        Algorithm::MlDsa44Ed25519Sha512 | Algorithm::MlDsa65Ed25519Sha512 => {
            let k = ed25519_dalek::SigningKey::from_bytes(sk.try_into().unwrap());
            k.sign(msg).to_bytes().to_vec()
        }
        Algorithm::MlDsa87Ed448Shake256 => {
            let k = ed448_goldilocks::SigningKey::try_from(sk).unwrap();
            k.sign(msg).to_bytes().to_vec()
        }
        _ => unreachable!("no oracle for {}", alg.name()),
    }
}

const ORACLE_ALGORITHMS: [Algorithm; 8] = [
    Algorithm::MlDsa44EcdsaP256Sha256,
    Algorithm::MlDsa65EcdsaP256Sha512,
    Algorithm::MlDsa65EcdsaP384Sha512,
    Algorithm::MlDsa87EcdsaP384Sha512,
    Algorithm::MlDsa65EcdsaBrainpoolP256r1Sha512,
    Algorithm::MlDsa44Ed25519Sha512,
    Algorithm::MlDsa65Ed25519Sha512,
    Algorithm::MlDsa87Ed448Shake256,
];

#[test]
fn signatures_agree_with_independent_components() {
    let v = vectors();
    let messages: [&[u8]; 3] = [b"", b"abc", &v.m];
    let contexts: [&[u8]; 3] = [b"", &v.ctx, &[0x5a; 255]];
    for alg in ORACLE_ALGORITHMS {
        let key = vector_key(alg);
        let vk = key.verifying_key();
        let split_pk = alg.ml_dsa().public_key_len();
        let (mldsa_pk, trad_pk) = v.case(alg).pk.split_at(split_pk);
        let (seed, trad_sk) = v.case(alg).sk.split_at(32);
        let split = alg.ml_dsa().signature_len();
        let label = alg.label().as_bytes();
        for (msg, ctx) in messages.iter().zip(contexts) {
            let m_prime = oracle_m_prime(alg, msg, ctx);
            assert_eq!(alg.message_representative(msg, ctx).unwrap(), m_prime);

            // Ours (hedged) under the oracles.
            let ours = key.sign(msg, ctx, &OsRng).unwrap();
            let (ours_mldsa, ours_trad) = ours.split_at(split);
            assert!(oracle_mldsa_verify(
                alg.ml_dsa(),
                mldsa_pk,
                &m_prime,
                label,
                ours_mldsa
            ));
            assert!(oracle_trad_verify(alg, trad_pk, &m_prime, ours_trad));
            // The ML-DSA component is bound to the label as context.
            assert!(!oracle_mldsa_verify(
                alg.ml_dsa(),
                mldsa_pk,
                &m_prime,
                b"",
                ours_mldsa
            ));

            // Theirs under ours, and byte-identical deterministic signatures.
            let theirs = [
                oracle_mldsa_sign(alg.ml_dsa(), seed, &m_prime, label),
                oracle_trad_sign(alg, trad_sk, &m_prime),
            ]
            .concat();
            vk.verify(msg, ctx, &theirs)
                .unwrap_or_else(|e| panic!("{}: {e}", alg.name()));
            assert_eq!(
                key.sign_deterministic(msg, ctx).unwrap(),
                theirs,
                "{}",
                alg.name()
            );
            let other = VerifyingKey::from_bytes(alg, &v.case(alg).pk).unwrap();
            assert!(other.verify(msg, b"x", &theirs).is_err());
        }
    }
}
