//! Composite signatures whose ML-DSA component is genuine and whose
//! traditional component verifies with its crate alone, but under a key
//! that RFC 10073 rules out: only the composite verifiers' own checks of
//! the traditional key stand between them and acceptance, and both
//! providers must refuse them.
//!
//! * Ed25519 with the identity as key (a point of small order): the
//!   signature `R = B, S = 1` verifies for every message under
//!   `ed25519-dalek`'s cofactorless `verify`, since `[S]B - [k]A = B` for
//!   any `k` when `A` is the identity.
//! * RSA with a modulus of 2040 or 2056 bits under the 2048-bit
//!   algorithms, with correct RSASSA-PKCS1-v1_5 and RSASSA-PSS
//!   signatures.
//!
//! Each case has a positive control: the same construction with a key of
//! the right kind verifies with both providers, so a refusal comes from
//! the key check and not from the construction.
//!
//! The ML-DSA keys come from random seeds (`ml-dsa`), the traditional keys
//! are generated per test, and nothing secret is committed.

use browntls_crypto::composite_mldsa::{Algorithm as Composite, MlDsaLevel};
use browntls_pki::{AlgorithmIdentifier, alg_id};
use signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _, Verifier as _};

use crate::differential::{agree, m_prime, message, random};

/// The RFC 8032 encoding of the Ed25519 base point `B`.
const BASE_POINT: [u8; 32] = {
    let mut b = [0x66; 32];
    b[0] = 0x58;
    b
};

/// The RFC 8032 encoding of the identity, `y = 1`.
const IDENTITY: [u8; 32] = {
    let mut b = [0; 32];
    b[0] = 1;
    b
};

/// A fresh ML-DSA public key of `alg`'s level and its genuine signature
/// of `m` with the context `label`, by the `ml-dsa` crate; the signature
/// verifies with the crate.
fn ml_dsa_part(alg: Composite, m: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn sign<P: ml_dsa::MlDsaParams>(m: &[u8], label: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let seed = ml_dsa::B32::try_from(&random(32)[..]).unwrap();
        let key = ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed);
        let sig = key.sign_deterministic(m, label).unwrap();
        let vk = key.verifying_key();
        assert!(vk.verify_with_context(m, label, &sig));
        (vk.encode().to_vec(), sig.encode().to_vec())
    }
    let label = alg.label().as_bytes();
    match alg.ml_dsa() {
        MlDsaLevel::MlDsa44 => sign::<ml_dsa::MlDsa44>(m, label),
        MlDsaLevel::MlDsa65 => sign::<ml_dsa::MlDsa65>(m, label),
        MlDsaLevel::MlDsa87 => sign::<ml_dsa::MlDsa87>(m, label),
    }
}

/// The composite of identifier `id` from a traditional key and a function
/// signing `M'` with it: the public key and the signature of a random
/// message, which both providers verify (`expected`) or refuse.
fn composite(
    id: AlgorithmIdentifier,
    trad_key: &[u8],
    trad_sign: impl Fn(&[u8]) -> Vec<u8>,
    expected: bool,
    what: &str,
) {
    let alg = Composite::from_oid(&id.as_bytes()[2..]).unwrap();
    let msg = message();
    let m = m_prime(alg, &msg);
    let (ml_key, ml_sig) = ml_dsa_part(alg, &m);
    let pk = [&ml_key[..], trad_key].concat();
    let sig = [ml_sig, trad_sign(&m)].concat();
    agree(id, &pk, &msg, &sig, expected, what);
}

/// The identity as Ed25519 key with the signature `B || 1`, which
/// `ed25519-dalek` alone accepts, is refused with a valid ML-DSA part.
#[test]
fn ed25519_identity_key_is_refused() {
    let mut forged = [0; 64];
    forged[..32].copy_from_slice(&BASE_POINT);
    forged[32] = 1;
    let forged_sig = ed25519_dalek::Signature::from_bytes(&forged);
    let identity = ed25519_dalek::VerifyingKey::from_bytes(&IDENTITY).unwrap();
    assert!(identity.is_weak());
    for id in [
        alg_id::MLDSA44_ED25519_SHA512,
        alg_id::MLDSA65_ED25519_SHA512,
    ] {
        // The traditional component on its own is a universal forgery.
        for m in [&b""[..], b"tbs", &message()[..]] {
            assert!(identity.verify(m, &forged_sig).is_ok());
        }
        composite(id, &IDENTITY, |_| forged.to_vec(), false, "identity key");
        // Control: a genuine Ed25519 key in the same construction.
        let sk = ed25519_dalek::SigningKey::from_bytes(&random(32).try_into().unwrap());
        let vk = sk.verifying_key().to_bytes();
        composite(id, &vk, |m| sk.sign(m).to_vec(), true, "Ed25519 key");
    }
}

/// RSA keys of 2040 and 2056 bits with correct RSASSA-PKCS1-v1_5 and
/// RSASSA-PSS signatures are refused under the RSA-2048 composites; a
/// 2048-bit key in the same construction verifies.
#[test]
fn rsa_modulus_size_is_exact() {
    use rsa::pkcs1::EncodeRsaPublicKey as _;
    use rsa::traits::PublicKeyParts as _;
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    for bits in [2040, 2048, 2056] {
        let key = rsa::PrivateKey::new(&mut rng, bits).unwrap();
        let public = key.to_public_key();
        assert_eq!(public.n().as_ref().bit_width(), bits as u32);
        let der = public.to_pkcs1_der().unwrap();
        let expected = bits == 2048;
        let what = format!("{bits}-bit modulus");
        let pkcs1 = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key.clone());
        let pkcs1_vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public.clone());
        let pkcs1_sign = |m: &[u8]| {
            let sig = pkcs1.sign(m);
            // The traditional signature is correct on its own.
            assert!(pkcs1_vk.verify(m, &sig).is_ok());
            sig.to_vec()
        };
        composite(
            alg_id::MLDSA44_RSA2048_PKCS15_SHA256,
            der.as_bytes(),
            pkcs1_sign,
            expected,
            &what,
        );
        let pss = rsa::pss::SigningKey::<sha2::Sha256>::new(key);
        let pss_vk = rsa::pss::VerifyingKey::<sha2::Sha256>::new(public);
        let pss_sign = |m: &[u8]| {
            let sig = pss.sign_with_rng(&mut rand_core::UnwrapErr(getrandom::SysRng), m);
            assert!(pss_vk.verify(m, &sig).is_ok());
            sig.to_vec()
        };
        composite(
            alg_id::MLDSA44_RSA2048_PSS_SHA256,
            der.as_bytes(),
            pss_sign,
            expected,
            &what,
        );
    }
}
