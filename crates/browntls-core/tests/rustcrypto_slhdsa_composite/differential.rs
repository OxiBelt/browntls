//! The native and RustCrypto verifiers agree, for every SLH-DSA identifier
//! and every composite ML-DSA identifier, on signatures over random
//! messages made by either side, and on damaged copies of them.
//!
//! * Native-made: `browntls_crypto::slhdsa` for all 24 SLH-DSA
//!   algorithms, `browntls_crypto::composite_mldsa` (hedged) for the 18
//!   composites with the RFC 10073 Appendix E private keys.
//! * RustCrypto-made: the `slh-dsa` crate for the twelve fast SLH-DSA
//!   algorithms (its `slh_sign_internal` over the FIPS 205 Algorithm 23
//!   message for HashSLH-DSA), and, for the seventeen composites the
//!   provider supports, `M'` built here from RFC 10073 §2.2 and signed with
//!   the `ml-dsa`, `rsa`, ECDSA and `ed25519-dalek` crates under the same
//!   Appendix E keys.
//!
//! Each signature must verify with both providers' algorithm of its
//! identifier, and every damaged copy must fail with both; an ECDSA
//! component with `s` replaced by `n - s` verifies with both. The Ed448
//! composite verifies with the native provider only; the RustCrypto
//! provider has no algorithm for it.

use browntls_core::crypto::rustcrypto;
use browntls_crypto::composite_mldsa::{self, Algorithm as Composite, EcdsaCurve, Traditional};
use browntls_crypto::hash::HashAlgorithm;
use browntls_crypto::rand::OsRng;
use browntls_crypto::slhdsa::{Algorithm, PreHash};
use browntls_pki::AlgorithmIdentifier;
use sha2::Digest as _;
use shake::{ExtendableOutput as _, Update as _, XofReader as _};
use signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};

use crate::vectors::{identifier, vectors};
use crate::x509::flip;
use crate::{SLH_DSA_IDS, SlhKey, is_ed448, native_alg, rc_alg};

/// `len` random octets.
pub(crate) fn random(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    getrandom::fill(&mut out).unwrap();
    out
}

/// A random message of up to 300 octets.
pub(crate) fn message() -> Vec<u8> {
    let len = usize::from(random(2)[0]) + usize::from(random(1)[0] % 45);
    random(len)
}

/// Both providers give `expected` for the signature.
pub(crate) fn agree(
    id: AlgorithmIdentifier,
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
    expected: bool,
    what: &str,
) {
    let native = native_alg(id).verify_signature(pk, msg, sig).is_ok();
    let rc = rc_alg(id).unwrap().verify_signature(pk, msg, sig).is_ok();
    assert_eq!(native, expected, "native: {id:?} {what}");
    assert_eq!(rc, expected, "rustcrypto: {id:?} {what}");
}

/// The signature verifies with both, and none of the damaged copies does.
/// `split` is where the traditional part of a composite signature starts.
fn check(id: AlgorithmIdentifier, pk: &[u8], msg: &[u8], sig: &[u8], split: Option<usize>) {
    agree(id, pk, msg, sig, true, "genuine");
    let mut other = msg.to_vec();
    other.push(0);
    agree(id, pk, &other, sig, false, "message extended");
    let mut positions = vec![0, sig.len() / 2, sig.len() - 1];
    if let Some(split) = split {
        positions.extend([split - 1, split, split + 1]);
    }
    for index in positions {
        let damaged = flip(sig.to_vec(), index);
        agree(id, pk, msg, &damaged, false, &format!("bit at {index}"));
    }
    agree(id, pk, msg, &sig[..sig.len() - 1], false, "truncated");
    let long = [sig, &[0]].concat();
    agree(id, pk, msg, &long, false, "extended");
    agree(id, &flip(pk.to_vec(), 3), msg, sig, false, "key damaged");
}

// ---------------------------------------------------------------------------
// SLH-DSA
// ---------------------------------------------------------------------------

/// Signatures of `browntls_crypto::slhdsa`, one random message for each of
/// the 24 algorithms and a second one for the fast sets.
#[test]
fn slh_dsa_signatures_of_the_native_implementation() {
    for (set, pure, hash) in SLH_DSA_IDS {
        for (alg, id) in [(Algorithm::pure(set), pure), (Algorithm::hash(set), hash)] {
            let key = SlhKey::new(alg, "differential");
            let pk = key.key.verifying_key().as_bytes().to_vec();
            let count = if set.name().ends_with('f') { 2 } else { 1 };
            for _ in 0..count {
                let msg = message();
                let sig = key.key.sign_deterministic(&msg, b"").unwrap();
                check(id, &pk, &msg, &sig, None);
            }
            // The same key material under the other form's identifier.
            let msg = message();
            let sig = key.key.sign_deterministic(&msg, b"").unwrap();
            let other = if id == pure { hash } else { pure };
            agree(other, &pk, &msg, &sig, false, "other form");
        }
    }
}

/// `PH(msg)` of FIPS 205 §10.2.2 for the RFC 9909 pre-hash functions, with
/// the DER of its OBJECT IDENTIFIER, computed with the RustCrypto hashes.
fn rc_pre_hash(ph: PreHash, msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let oid = |last: u8| {
        vec![
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    };
    let xof = |out: usize, shake128: bool| {
        let mut buf = vec![0; out];
        if shake128 {
            let mut h = shake::Shake128::default();
            h.update(msg);
            h.finalize_xof().read(&mut buf);
        } else {
            let mut h = shake::Shake256::default();
            h.update(msg);
            h.finalize_xof().read(&mut buf);
        }
        buf
    };
    match ph {
        PreHash::Sha256 => (oid(1), sha2::Sha256::digest(msg).to_vec()),
        PreHash::Sha512 => (oid(3), sha2::Sha512::digest(msg).to_vec()),
        PreHash::Shake128 => (oid(11), xof(32, true)),
        PreHash::Shake256 => (oid(12), xof(64, false)),
        other => panic!("not an RFC 9909 pre-hash: {other:?}"),
    }
}

/// An `slh-dsa` key of parameter set `P` from fixed seeds and its
/// signature over `msg`: pure SLH-DSA with the empty context, or
/// HashSLH-DSA with `pre_hash` (`0x01 || 0x00 || OID || PH(msg)` through
/// `slh_sign_internal`, deterministic).
fn rc_slh_sign<P: slh_dsa::ParameterSet>(
    n: usize,
    pre_hash: Option<PreHash>,
    msg: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let seed = |name: &str| sha2::Sha256::digest(format!("browntls rc {name}"))[..n].to_vec();
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(
        &seed("SK.seed"),
        &seed("SK.prf"),
        &seed("PK.seed"),
    );
    let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
    let sig = match pre_hash {
        None => sk.try_sign_with_context(msg, &[], None).unwrap(),
        Some(ph) => {
            let (oid, digest) = rc_pre_hash(ph, msg);
            sk.slh_sign_internal(&[&[0x01, 0x00], &oid, &digest], None)
        }
    };
    (vk.to_bytes().to_vec(), sig.to_bytes().to_vec())
}

/// Signatures of the `slh-dsa` crate for the twelve fast algorithms.
#[test]
fn slh_dsa_signatures_of_the_rustcrypto_crate() {
    for (set, pure, hash) in SLH_DSA_IDS {
        if !set.name().ends_with('f') {
            continue;
        }
        let ph = set.rfc9909_pre_hash();
        for (pre_hash, id) in [(None, pure), (Some(ph), hash)] {
            let msg = message();
            let n = set.n();
            let (pk, sig) = match set.name() {
                "SLH-DSA-SHA2-128f" => rc_slh_sign::<slh_dsa::Sha2_128f>(n, pre_hash, &msg),
                "SLH-DSA-SHA2-192f" => rc_slh_sign::<slh_dsa::Sha2_192f>(n, pre_hash, &msg),
                "SLH-DSA-SHA2-256f" => rc_slh_sign::<slh_dsa::Sha2_256f>(n, pre_hash, &msg),
                "SLH-DSA-SHAKE-128f" => rc_slh_sign::<slh_dsa::Shake128f>(n, pre_hash, &msg),
                "SLH-DSA-SHAKE-192f" => rc_slh_sign::<slh_dsa::Shake192f>(n, pre_hash, &msg),
                "SLH-DSA-SHAKE-256f" => rc_slh_sign::<slh_dsa::Shake256f>(n, pre_hash, &msg),
                other => panic!("{other}"),
            };
            check(id, &pk, &msg, &sig, None);
        }
    }
}

// ---------------------------------------------------------------------------
// Composite ML-DSA
// ---------------------------------------------------------------------------

/// `M' = Prefix || Label || 0x00 || PH(msg)` (RFC 10073 §2.2, empty
/// context), computed here with the RustCrypto hashes.
pub(crate) fn m_prime(alg: Composite, msg: &[u8]) -> Vec<u8> {
    let ph = match alg.pre_hash() {
        composite_mldsa::PreHash::Sha256 => sha2::Sha256::digest(msg).to_vec(),
        composite_mldsa::PreHash::Sha512 => sha2::Sha512::digest(msg).to_vec(),
        composite_mldsa::PreHash::Shake256 => unreachable!("Ed448"),
    };
    let m = [
        &b"CompositeAlgorithmSignatures2025"[..],
        alg.label().as_bytes(),
        &[0],
        &ph,
    ]
    .concat();
    // The native implementation builds the same representative.
    assert_eq!(m, alg.message_representative(msg, b"").unwrap());
    m
}

/// The private scalar of a DER `ECPrivateKey` (RFC 5915): the contents of
/// its `privateKey` OCTET STRING.
fn ec_private_scalar(der: &[u8]) -> &[u8] {
    // SEQUENCE (short or one-octet long form), INTEGER 1, OCTET STRING.
    let body = match der[1] {
        0x81 => &der[3..],
        _ => &der[2..],
    };
    assert_eq!(body[..3], [0x02, 0x01, 0x01]);
    assert_eq!(body[3], 0x04);
    &body[5..5 + usize::from(body[4])]
}

/// ECDSA on curve `$curve` of the digest `$digest` under the scalar `$d`,
/// DER, with RFC 6979 nonces (HMAC with `$hmac`) and 32 random octets of
/// additional data, through `ecdsa::hazmat` (the brainpool crates as the
/// provider enables them have no message digest of their own).
macro_rules! ecdsa_sign {
    ($curve:ty, $hmac:ty, $d:expr, $digest:expr) => {{
        let key = ecdsa::SigningKey::<$curve>::from_slice($d).unwrap();
        let (sig, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<$curve, $hmac>(
            key.as_nonzero_scalar(),
            $digest,
            &random(32),
        );
        sig.to_der().as_bytes().to_vec()
    }};
}

/// The traditional signature of `m` under the RFC 10073 §4 private key
/// `trad`, by the RustCrypto crates.
fn rc_traditional(trad: Traditional, sk: &[u8], m: &[u8]) -> Vec<u8> {
    use rsa::pkcs1::DecodeRsaPrivateKey as _;
    let digest = |hash: HashAlgorithm| match hash {
        HashAlgorithm::Sha256 => sha2::Sha256::digest(m).to_vec(),
        HashAlgorithm::Sha384 => sha2::Sha384::digest(m).to_vec(),
        HashAlgorithm::Sha512 => sha2::Sha512::digest(m).to_vec(),
        other => panic!("{other:?}"),
    };
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    match trad {
        Traditional::RsaPss { hash, .. } => {
            let key = rsa::PrivateKey::from_pkcs1_der(sk).unwrap();
            match hash {
                HashAlgorithm::Sha256 => rsa::pss::SigningKey::<sha2::Sha256>::new(key)
                    .sign_with_rng(&mut rng, m)
                    .to_vec(),
                HashAlgorithm::Sha384 => rsa::pss::SigningKey::<sha2::Sha384>::new(key)
                    .sign_with_rng(&mut rng, m)
                    .to_vec(),
                other => panic!("{other:?}"),
            }
        }
        Traditional::RsaPkcs1v15 { hash, .. } => {
            let key = rsa::PrivateKey::from_pkcs1_der(sk).unwrap();
            match hash {
                HashAlgorithm::Sha256 => rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key)
                    .sign(m)
                    .to_vec(),
                HashAlgorithm::Sha384 => rsa::pkcs1v15::SigningKey::<sha2::Sha384>::new(key)
                    .sign(m)
                    .to_vec(),
                other => panic!("{other:?}"),
            }
        }
        Traditional::Ecdsa { curve, hash } => {
            let d = ec_private_scalar(sk);
            let digest = digest(hash);
            match curve {
                EcdsaCurve::P256 => ecdsa_sign!(p256::NistP256, sha2::Sha256, d, &digest),
                EcdsaCurve::P384 => ecdsa_sign!(p384::NistP384, sha2::Sha384, d, &digest),
                EcdsaCurve::P521 => ecdsa_sign!(p521::NistP521, sha2::Sha512, d, &digest),
                EcdsaCurve::BrainpoolP256r1 => {
                    ecdsa_sign!(bp256::BrainpoolP256r1, sha2::Sha256, d, &digest)
                }
                EcdsaCurve::BrainpoolP384r1 => {
                    ecdsa_sign!(bp384::BrainpoolP384r1, sha2::Sha384, d, &digest)
                }
            }
        }
        Traditional::Ed25519 => {
            let key = ed25519_dalek::SigningKey::from_bytes(sk.try_into().unwrap());
            key.sign(m).to_bytes().to_vec()
        }
        Traditional::Ed448 => unreachable!("Ed448"),
    }
}

/// ML-DSA with context `label`, deterministic, by the `ml-dsa` crate.
fn rc_ml_dsa<P: ml_dsa::MlDsaParams>(seed: &[u8], m: &[u8], label: &[u8]) -> Vec<u8> {
    let seed = ml_dsa::B32::try_from(seed).unwrap();
    let key = ml_dsa::ExpandedSigningKey::<P>::from_seed(&seed);
    key.sign_deterministic(m, label).unwrap().encode().to_vec()
}

/// A composite signature of `msg` by the RustCrypto crates under the raw
/// RFC 10073 §4.2 private key `seed || tradSK`.
fn rc_composite_sign(alg: Composite, sk: &[u8], msg: &[u8]) -> Vec<u8> {
    let m = m_prime(alg, msg);
    let (seed, trad) = sk.split_at(32);
    let label = alg.label().as_bytes();
    let ml_dsa = match alg.ml_dsa() {
        composite_mldsa::MlDsaLevel::MlDsa44 => rc_ml_dsa::<ml_dsa::MlDsa44>(seed, &m, label),
        composite_mldsa::MlDsaLevel::MlDsa65 => rc_ml_dsa::<ml_dsa::MlDsa65>(seed, &m, label),
        composite_mldsa::MlDsaLevel::MlDsa87 => rc_ml_dsa::<ml_dsa::MlDsa87>(seed, &m, label),
    };
    [ml_dsa, rc_traditional(alg.traditional(), trad, &m)].concat()
}

/// Every composite with its Appendix E key: hedged signatures of the
/// native implementation over random messages, and, but for Ed448,
/// signatures made with the RustCrypto crates; each verifies with both
/// providers, damaged copies with neither, and the traditional part of one
/// signature never completes the ML-DSA part of another.
#[test]
fn composite_signatures_of_both_implementations() {
    let mut covered = 0;
    for t in vectors().tests {
        if t.tc_id.starts_with("id-ML-DSA-") {
            continue;
        }
        let id = identifier(&t.tc_id);
        let alg = Composite::from_oid(&id.as_bytes()[2..]).unwrap();
        let key = composite_mldsa::SigningKey::from_bytes(alg, &t.sk).unwrap();
        assert_eq!(key.verifying_key().as_bytes(), t.pk);
        let split = alg.ml_dsa().signature_len();
        let native_sig = |msg: &[u8]| key.sign(msg, b"", &OsRng).unwrap();
        if is_ed448(id) {
            // Native only: no RustCrypto algorithm takes it.
            let msg = message();
            let sig = native_sig(&msg);
            assert!(native_alg(id).verify_signature(&t.pk, &msg, &sig).is_ok());
            assert!(rc_alg(id).is_none());
            for alg in rustcrypto::DEFAULT_VERIFICATION_ALGS {
                assert!(alg.verify_signature(&t.pk, &msg, &sig).is_err());
            }
            continue;
        }
        let (msg_a, msg_b) = (message(), message());
        let sigs = [
            (msg_a.clone(), native_sig(&msg_a)),
            (msg_b.clone(), native_sig(&msg_b)),
            (msg_a.clone(), rc_composite_sign(alg, &t.sk, &msg_a)),
            (msg_b.clone(), rc_composite_sign(alg, &t.sk, &msg_b)),
        ];
        for (msg, sig) in &sigs {
            check(id, &t.pk, msg, sig, Some(split));
        }
        // The components are interchangeable between implementations for
        // the same message, and never across messages.
        let mix = |a: &[u8], b: &[u8]| [&a[..split], &b[split..]].concat();
        agree(
            id,
            &t.pk,
            &msg_a,
            &mix(&sigs[0].1, &sigs[2].1),
            true,
            "native ML-DSA, rc trad",
        );
        agree(
            id,
            &t.pk,
            &msg_a,
            &mix(&sigs[2].1, &sigs[0].1),
            true,
            "rc ML-DSA, native trad",
        );
        agree(
            id,
            &t.pk,
            &msg_a,
            &mix(&sigs[0].1, &sigs[1].1),
            false,
            "trad of another message",
        );
        agree(
            id,
            &t.pk,
            &msg_b,
            &mix(&sigs[3].1, &sigs[2].1),
            false,
            "trad of another message",
        );
        covered += 1;
    }
    assert_eq!(covered, 17);
}

/// The DER ECDSA signature `der` on curve `C` with `s` replaced by
/// `n - s`.
fn negate_s<C>(der: &[u8]) -> Vec<u8>
where
    C: ecdsa::EcdsaCurve + ecdsa::elliptic_curve::CurveArithmetic,
    ecdsa::der::MaxSize<C>: ecdsa::elliptic_curve::array::ArraySize,
    <ecdsa::elliptic_curve::FieldBytesSize<C> as core::ops::Add>::Output:
        core::ops::Add<ecdsa::der::MaxOverhead> + ecdsa::elliptic_curve::array::ArraySize,
{
    let sig = ecdsa::Signature::<C>::from_der(der).unwrap();
    let (r, s) = sig.split_scalars();
    let other = ecdsa::Signature::<C>::from_scalars(r, -s).unwrap();
    assert_ne!(other, sig);
    other.to_der().as_bytes().to_vec()
}

/// ECDSA signatures are malleable: `(r, n - s)` verifies whenever `(r, s)`
/// does, and RFC 10073 §9.2.2 leaves it so. Both providers accept the
/// composite with either form of the traditional signature.
#[test]
fn composite_ecdsa_high_and_low_s_agree() {
    for alg in [
        Composite::MlDsa44EcdsaP256Sha256,
        Composite::MlDsa65EcdsaBrainpoolP256r1Sha512,
        Composite::MlDsa87EcdsaP521Sha512,
    ] {
        let key = composite_mldsa::SigningKey::generate(alg, &OsRng).unwrap();
        let pk = key.verifying_key().as_bytes();
        let id = identifier(alg.name());
        let msg = message();
        let sig = key.sign(&msg, b"", &OsRng).unwrap();
        let (ml_dsa, trad) = sig.split_at(alg.ml_dsa().signature_len());
        let negated = match alg {
            Composite::MlDsa44EcdsaP256Sha256 => negate_s::<p256::NistP256>(trad),
            Composite::MlDsa65EcdsaBrainpoolP256r1Sha512 => {
                negate_s::<bp256::BrainpoolP256r1>(trad)
            }
            _ => negate_s::<p521::NistP521>(trad),
        };
        agree(id, pk, &msg, &sig, true, "as signed");
        let other = [ml_dsa, &negated].concat();
        agree(id, pk, &msg, &other, true, "s replaced by n - s");
    }
}
