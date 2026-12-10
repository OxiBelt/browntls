//! Keys, signing, verification and generation.

use browntls_crypto::Error;
use browntls_crypto::composite_mldsa::{
    Algorithm, EcdsaCurve, SigningKey, Traditional, VerifyingKey,
};

use super::oracle::{self, ecdsa_curve, field_len};
use super::{Failing, Stream, algorithm, exact, flip_one, has_oracle, index, mutate, vectors};
use crate::input::Input;

/// A DER TLV (definite length, single-byte tag).
pub(super) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// Another curve's `namedCurve`, for the "other curve" fault.
fn other_curve(curve: EcdsaCurve) -> EcdsaCurve {
    match curve {
        EcdsaCurve::P256 => EcdsaCurve::BrainpoolP256r1,
        EcdsaCurve::BrainpoolP256r1 => EcdsaCurve::P256,
        EcdsaCurve::P384 => EcdsaCurve::BrainpoolP384r1,
        EcdsaCurve::BrainpoolP384r1 => EcdsaCurve::P521,
        EcdsaCurve::P521 => EcdsaCurve::P384,
    }
}

/// An RFC 5915 `ECPrivateKey` with the given fault: 0 none, 1 no
/// `namedCurve`, 2 another curve, 3 version 0, 4 the scalar without its
/// first byte, 5 trailing data.
fn ec_private_key(curve: EcdsaCurve, d: &[u8], public: Option<&[u8]>, fault: usize) -> Vec<u8> {
    let version = [0x02, 0x01, u8::from(fault != 3)];
    let d = if fault == 4 { &d[1..] } else { d };
    let named = match fault {
        1 => Vec::new(),
        2 => tlv(0xa0, &tlv(0x06, other_curve(curve).oid())),
        _ => tlv(0xa0, &tlv(0x06, curve.oid())),
    };
    let public = public.map_or_else(Vec::new, |p| {
        tlv(0xa1, &tlv(0x03, &[&[0u8][..], p].concat()))
    });
    let mut der = tlv(
        0x30,
        &[&version[..], &tlv(0x04, d), &named, &public].concat(),
    );
    if fault == 5 {
        der.push(0);
    }
    der
}

/// A composite private key built from fuzzed parts, with what the harness
/// expects of it.
pub(super) struct Built {
    pub(super) alg: Algorithm,
    pub(super) seed: [u8; 32],
    /// `seed || tradSK` as presented.
    pub(super) raw: Vec<u8>,
    /// Whether it must load (`None`: unknown, for flipped RSA keys).
    pub(super) valid: Option<bool>,
    /// The encoding `to_bytes` must give back.
    pub(super) canonical: Vec<u8>,
    /// The EC scalar or EdDSA seed (empty for RSA).
    pub(super) secret: Vec<u8>,
    /// The traditional public key (oracle-derived or from the vectors).
    pub(super) trad_public: Option<Vec<u8>>,
}

/// Builds a key: the algorithm, an ML-DSA seed, a fault (see
/// [`ec_private_key`]; 6 makes the key one byte too long or short), whether
/// to embed the EC public key, then the EC scalar or EdDSA seed (or, for
/// RSA, flips of the vector key's `RSAPrivateKey`).
pub(super) fn build(input: &mut Input<'_>) -> Built {
    let alg = algorithm(input);
    let seed: [u8; 32] = input.array();
    let fault = input.choose(7);
    let with_public = input.bool();
    let (trad, canonical_trad, valid, secret, trad_public) = match alg.traditional() {
        Traditional::Ecdsa { curve, .. } => {
            let d = exact(input, field_len(curve));
            let public = oracle::ec_public(curve, &d);
            let embedded = if with_public { public.as_deref() } else { None };
            let mut der = ec_private_key(curve, &d, embedded, fault % 6);
            if fault == 6 {
                der.pop();
            }
            let canonical = ec_private_key(curve, &d, None, 0);
            (
                der,
                canonical,
                Some(public.is_some() && fault == 0),
                d,
                public,
            )
        }
        Traditional::Ed25519 | Traditional::Ed448 => {
            let len = if alg.traditional() == Traditional::Ed25519 {
                32
            } else {
                57
            };
            let s = exact(input, len);
            let mut raw = s.clone();
            if fault == 6 {
                raw.push(0);
            }
            let public = oracle::eddsa_public(alg, &s);
            (raw, s.clone(), Some(fault != 6), s, public)
        }
        Traditional::RsaPss { .. } | Traditional::RsaPkcs1v15 { .. } => {
            let case = &vectors()[index(alg)];
            let rsa = case.sk[32..].to_vec();
            let mut der = rsa.clone();
            let flips = input.choose(3);
            for _ in 0..flips {
                flip_one(input, &mut der);
            }
            if fault == 6 {
                der.pop();
            }
            let valid = match (fault, der == rsa) {
                (6, _) => Some(false),
                (_, true) => Some(true),
                _ => None,
            };
            let public = case.pk[alg.ml_dsa().public_key_len()..].to_vec();
            (der, rsa, valid, Vec::new(), Some(public))
        }
    };
    Built {
        alg,
        seed,
        raw: [&seed[..], &trad].concat(),
        valid,
        canonical: [&seed[..], &canonical_trad].concat(),
        secret,
        trad_public,
    }
}

/// Loads a built key and checks it against the model; returns it if it
/// loaded.
pub(super) fn load(built: &Built) -> Option<SigningKey> {
    let alg = built.alg;
    match SigningKey::from_bytes(alg, &built.raw) {
        Ok(key) => {
            assert_ne!(built.valid, Some(false), "{}: accepted", alg.name());
            assert_eq!(key.algorithm(), alg);
            assert_eq!(key.to_bytes().unwrap().as_slice(), built.canonical);
            let vk = key.verifying_key();
            let split = alg.ml_dsa().public_key_len();
            assert_eq!(
                vk.ml_dsa_public_key(),
                oracle::mldsa_public(alg.ml_dsa(), &built.seed)
            );
            if let Some(trad) = &built.trad_public {
                assert_eq!(vk.traditional_public_key(), trad.as_slice());
            }
            assert_eq!(
                vk.as_bytes().len(),
                split + vk.traditional_public_key().len()
            );
            Some(key)
        }
        Err(e) => {
            assert_eq!(e, Error::InvalidKey);
            assert_ne!(built.valid, Some(true), "{}: refused", alg.name());
            None
        }
    }
}

/// The `OP_KEY` operation: load a built key and round-trip its encodings.
pub(super) fn key_op(input: &mut Input<'_>) {
    let built = build(input);
    let Some(key) = load(&built) else {
        return;
    };
    let alg = built.alg;
    let vk = key.verifying_key();
    assert_eq!(&VerifyingKey::from_bytes(alg, vk.as_bytes()).unwrap(), vk);
    let spki = vk.to_spki_der().unwrap();
    assert_eq!(&VerifyingKey::from_spki_der(&spki).unwrap(), vk);
    let p8 = key.to_pkcs8_der().unwrap();
    let back = SigningKey::from_pkcs8_der(&p8).unwrap();
    assert_eq!(back.verifying_key(), vk);
    assert_eq!(back.to_bytes().unwrap().as_slice(), built.canonical);
}

/// The `OP_SIGN` operation: sign a fuzzed message and context with a built
/// key (hedged from a fuzzed stream, deterministic, or with a failing
/// source) and check the signature with ours and the oracles.
pub(super) fn sign_op(input: &mut Input<'_>) {
    let built = build(input);
    let msg = input.field().to_vec();
    let ctx = input.short_field().to_vec();
    let mode = input.choose(3);
    let Some(key) = load(&built) else {
        return;
    };
    let alg = built.alg;
    let pss = matches!(alg.traditional(), Traditional::RsaPss { .. });
    let sig = match mode {
        0 => key.sign(&msg, &ctx, &Stream::new(input.array())).unwrap(),
        1 if pss => {
            assert_eq!(
                key.sign_deterministic(&msg, &ctx).unwrap_err(),
                Error::Unsupported
            );
            return;
        }
        1 => key.sign_deterministic(&msg, &ctx).unwrap(),
        _ => {
            assert_eq!(
                key.sign(&msg, &ctx, &Failing).unwrap_err(),
                Error::RandomFailure
            );
            return;
        }
    };
    let vk = key.verifying_key();
    vk.verify(&msg, &ctx, &sig).unwrap();
    let split = alg.ml_dsa().signature_len();
    assert!(sig.len() > split && sig.len() <= alg.max_signature_len());

    // Component by component, with the oracles.
    let m_prime = oracle::m_prime(alg, &msg, &ctx);
    let label = alg.label().as_bytes();
    let (mldsa_sig, trad_sig) = sig.split_at(split);
    assert!(oracle::mldsa_verify(
        alg.ml_dsa(),
        vk.ml_dsa_public_key(),
        &m_prime,
        label,
        mldsa_sig
    ));
    assert!(!oracle::mldsa_verify(
        alg.ml_dsa(),
        vk.ml_dsa_public_key(),
        &m_prime,
        b"",
        mldsa_sig
    ));
    if has_oracle(alg) {
        assert_eq!(
            oracle::trad_verify(alg, vk.traditional_public_key(), &m_prime, trad_sig),
            Some(true)
        );
    }
    if mode == 1 {
        if let Some(trad) = oracle::trad_sign(alg, &built.secret, &m_prime) {
            let theirs = [
                oracle::mldsa_sign(alg.ml_dsa(), &built.seed, &m_prime, label),
                trad,
            ]
            .concat();
            assert_eq!(sig, theirs, "{}", alg.name());
        } else {
            assert_eq!(sig, key.sign_deterministic(&msg, &ctx).unwrap());
        }
    }

    // A flipped byte, a truncation and another context are refused.
    let mut bad = sig.clone();
    if flip_one(input, &mut bad) {
        assert_eq!(vk.verify(&msg, &ctx, &bad), Err(Error::InvalidSignature));
    }
    assert!(vk.verify(&msg, &ctx, &sig[..sig.len() - 1]).is_err());
    let mut other = ctx.clone();
    if other.len() < 255 {
        other.push(input.byte());
        assert_eq!(vk.verify(&msg, &other, &sig), Err(Error::InvalidSignature));
    }
}

/// The `OP_VERIFY` operation: a fuzzed key and signature, or an Appendix E
/// key and signature with fuzzed flips; our verdict agrees with the
/// oracles' (non-RSA algorithms).
pub(super) fn verify_op(input: &mut Input<'_>) {
    let alg = algorithm(input);
    let (mut pk, mut sig, genuine) = if input.bool() {
        let case = &vectors()[index(alg)];
        let (mut pk, mut sig) = (case.pk.clone(), case.s.clone());
        if input.bool() {
            mutate(input, &mut pk);
        }
        if input.bool() {
            mutate(input, &mut sig);
        }
        let genuine = pk == case.pk && sig == case.s;
        (pk, sig, genuine)
    } else {
        (input.field().to_vec(), input.field().to_vec(), false)
    };
    let ctx = if input.bool() {
        input.short_field().to_vec()
    } else {
        Vec::new()
    };
    let msg = if genuine || input.bool() {
        super::MESSAGE.to_vec()
    } else {
        input.field().to_vec()
    };
    if pk.is_empty() {
        pk.push(0);
    }
    if sig.is_empty() {
        sig.push(0);
    }
    let vk = match VerifyingKey::from_bytes(alg, &pk) {
        Ok(vk) => vk,
        Err(e) => {
            assert_eq!(e, Error::InvalidKey);
            assert!(!genuine);
            return;
        }
    };
    assert_eq!(vk.as_bytes(), pk.as_slice());
    let ours = vk.verify(&msg, &ctx, &sig).is_ok();
    if genuine && ctx.is_empty() {
        assert!(ours, "{}", alg.name());
    }
    if has_oracle(alg) {
        let split = alg.ml_dsa().signature_len();
        let m_prime = oracle::m_prime(alg, &msg, &ctx);
        let theirs = sig.len() > split && {
            let (m, t) = sig.split_at(split);
            oracle::mldsa_verify(
                alg.ml_dsa(),
                vk.ml_dsa_public_key(),
                &m_prime,
                alg.label().as_bytes(),
                m,
            ) && oracle::trad_verify(alg, vk.traditional_public_key(), &m_prime, t) == Some(true)
        };
        assert_eq!(ours, theirs, "{}", alg.name());
    }
}

/// The `OP_GENERATE` operation: generation from a fuzzed stream (not RSA:
/// too slow) is reproducible, round-trips and signs; a failing source
/// fails for every algorithm.
pub(super) fn generate_op(input: &mut Input<'_>) {
    let alg = algorithm(input);
    if input.bool() {
        assert_eq!(
            SigningKey::generate(alg, &Failing).unwrap_err(),
            Error::RandomFailure
        );
        return;
    }
    if !has_oracle(alg) {
        return;
    }
    let stream_seed: [u8; 32] = input.array();
    let key = SigningKey::generate(alg, &Stream::new(stream_seed)).unwrap();
    let again = SigningKey::generate(alg, &Stream::new(stream_seed)).unwrap();
    assert_eq!(key.verifying_key(), again.verifying_key());
    let raw = key.to_bytes().unwrap();
    let loaded = SigningKey::from_bytes(alg, &raw).unwrap();
    assert_eq!(loaded.verifying_key(), key.verifying_key());
    let seed: [u8; 32] = raw[..32].try_into().unwrap();
    let vk = key.verifying_key();
    assert_eq!(
        vk.ml_dsa_public_key(),
        oracle::mldsa_public(alg.ml_dsa(), &seed)
    );
    let trad_public = match ecdsa_curve(alg) {
        Some(curve) => oracle::ec_public(curve, &raw[32 + 7..32 + 7 + field_len(curve)]),
        None => oracle::eddsa_public(alg, &raw[32..]),
    };
    assert_eq!(trad_public.as_deref(), Some(vk.traditional_public_key()));
    let msg = input.field();
    let sig = key.sign(msg, b"", &Stream::new(stream_seed)).unwrap();
    vk.verify(msg, b"", &sig).unwrap();
}
