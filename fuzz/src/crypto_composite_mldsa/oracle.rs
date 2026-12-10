//! The independent implementations: RustCrypto `ml-dsa`, `p256`, `p384`,
//! `p521`, `bp256`, `bp384` (through `ecdsa`), `ed25519-dalek` and
//! `ed448-goldilocks`, and `sha2` / `shake` for the message representative.

use browntls_crypto::composite_mldsa::{Algorithm, EcdsaCurve, MlDsaLevel, PreHash, Traditional};
use ecdsa::signature::{Signer as _, Verifier as _};
use sha2::Digest as _;
use shake::{ExtendableOutput as _, Update as _, XofReader as _};

/// `M' = Prefix || Label || len(ctx) || ctx || PH(M)` (RFC 10073 §2.2;
/// `ctx` at most 255 bytes).
pub(super) fn m_prime(alg: Algorithm, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut m = b"CompositeAlgorithmSignatures2025".to_vec();
    m.extend_from_slice(alg.label().as_bytes());
    m.push(u8::try_from(ctx.len()).expect("a context of at most 255 bytes"));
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

/// The ML-DSA public key of `seed`.
pub(super) fn mldsa_public(level: MlDsaLevel, seed: &[u8; 32]) -> Vec<u8> {
    by_level!(level, P => ml_dsa::SigningKey::<P>::from_seed(&(*seed).into())
        .expanded_key()
        .verifying_key()
        .encode()
        .to_vec())
}

/// Deterministic ML-DSA.Sign of the key of `seed` with context `ctx`.
pub(super) fn mldsa_sign(level: MlDsaLevel, seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    by_level!(level, P => ml_dsa::SigningKey::<P>::from_seed(&(*seed).into())
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .expect("a context of at most 255 bytes")
        .encode()
        .to_vec())
}

/// ML-DSA.Verify with context `ctx`; false for a key or signature of the
/// wrong length.
pub(super) fn mldsa_verify(
    level: MlDsaLevel,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    by_level!(level, P => {
        let Ok(pk) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk) else {
            return false;
        };
        let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
        ml_dsa::Signature::<P>::try_from(sig).is_ok_and(|s| vk.verify_with_context(msg, ctx, &s))
    })
}

/// The ECDSA curve and hash of `alg`, if it is an ECDSA algorithm.
pub(super) fn ecdsa_curve(alg: Algorithm) -> Option<EcdsaCurve> {
    match alg.traditional() {
        Traditional::Ecdsa { curve, .. } => Some(curve),
        _ => None,
    }
}

/// Field length in bytes.
pub(super) fn field_len(curve: EcdsaCurve) -> usize {
    match curve {
        EcdsaCurve::P256 | EcdsaCurve::BrainpoolP256r1 => 32,
        EcdsaCurve::P384 | EcdsaCurve::BrainpoolP384r1 => 48,
        EcdsaCurve::P521 => 66,
    }
}

macro_rules! by_curve {
    ($curve:expr, $c:ident => $body:expr) => {
        match $curve {
            EcdsaCurve::P256 => {
                type $c = p256::NistP256;
                $body
            }
            EcdsaCurve::P384 => {
                type $c = p384::NistP384;
                $body
            }
            EcdsaCurve::P521 => {
                type $c = p521::NistP521;
                $body
            }
            EcdsaCurve::BrainpoolP256r1 => {
                type $c = bp256::r1::BrainpoolP256r1;
                $body
            }
            EcdsaCurve::BrainpoolP384r1 => {
                type $c = bp384::r1::BrainpoolP384r1;
                $body
            }
        }
    };
}

/// The uncompressed public point of the scalar `d`, or `None` if `d` is not
/// in `[1, n - 1]`.
pub(super) fn ec_public(curve: EcdsaCurve, d: &[u8]) -> Option<Vec<u8>> {
    by_curve!(curve, C => {
        let k = ecdsa::SigningKey::<C>::from_slice(d).ok()?;
        Some(k.verifying_key().to_sec1_point(false).as_bytes().to_vec())
    })
}

/// The traditional verdict on `sig` over `msg`, `None` if the oracle
/// refuses the key (or has no implementation: RSA).
pub(super) fn trad_verify(alg: Algorithm, pk: &[u8], msg: &[u8], sig: &[u8]) -> Option<bool> {
    match alg.traditional() {
        Traditional::Ecdsa { curve, .. } => by_curve!(curve, C => {
            if pk.first() != Some(&4) {
                return None;
            }
            let vk = ecdsa::VerifyingKey::<C>::from_sec1_bytes(pk).ok()?;
            Some(ecdsa::Signature::<C>::from_der(sig).is_ok_and(|s| vk.verify(msg, &s).is_ok()))
        }),
        Traditional::Ed25519 => {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(pk.try_into().ok()?).ok()?;
            if vk.is_weak() {
                return None;
            }
            Some(
                ed25519_dalek::Signature::from_slice(sig)
                    .is_ok_and(|s| vk.verify_strict(msg, &s).is_ok()),
            )
        }
        Traditional::Ed448 => {
            let vk = ed448_goldilocks::VerifyingKey::from_bytes(pk.try_into().ok()?).ok()?;
            Some(
                ed448_goldilocks::Signature::from_slice(sig)
                    .is_ok_and(|s| vk.verify(msg, &s).is_ok()),
            )
        }
        Traditional::RsaPss { .. } | Traditional::RsaPkcs1v15 { .. } => None,
    }
}

/// The deterministic traditional signature (RFC 6979 ECDSA with the
/// algorithm's hash, or EdDSA) of the EC scalar or EdDSA seed `sk`; `None`
/// for RSA.
pub(super) fn trad_sign(alg: Algorithm, sk: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    match alg.traditional() {
        Traditional::Ecdsa { curve, .. } => by_curve!(curve, C => {
            let k = ecdsa::SigningKey::<C>::from_slice(sk).ok()?;
            let s: ecdsa::Signature<C> = k.sign(msg);
            Some(s.to_der().as_bytes().to_vec())
        }),
        Traditional::Ed25519 => {
            let k = ed25519_dalek::SigningKey::from_bytes(sk.try_into().ok()?);
            Some(k.sign(msg).to_bytes().to_vec())
        }
        Traditional::Ed448 => {
            let k = ed448_goldilocks::SigningKey::try_from(sk).ok()?;
            Some(k.sign(msg).to_bytes().to_vec())
        }
        Traditional::RsaPss { .. } | Traditional::RsaPkcs1v15 { .. } => None,
    }
}

/// The EdDSA public key of `seed`.
pub(super) fn eddsa_public(alg: Algorithm, seed: &[u8]) -> Option<Vec<u8>> {
    match alg.traditional() {
        Traditional::Ed25519 => Some(
            ed25519_dalek::SigningKey::from_bytes(seed.try_into().ok()?)
                .verifying_key()
                .to_bytes()
                .to_vec(),
        ),
        Traditional::Ed448 => Some(
            ed448_goldilocks::SigningKey::try_from(seed)
                .ok()?
                .verifying_key()
                .as_bytes()
                .to_vec(),
        ),
        _ => None,
    }
}
