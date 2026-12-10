//! SLH-DSA integration tests: differential against the RustCrypto
//! `slh-dsa` crate for all twelve parameter sets, negative tests (bit flips
//! in every signature component, wrong lengths, contexts, messages and
//! keys, pure and HashSLH-DSA confusion, corrupted private keys), hedged
//! signing behaviour and an ignored timing test. The ACVP known-answer
//! tests are unit tests (`src/slhdsa/kat_tests.rs`).
#![allow(clippy::unwrap_used, clippy::panic, clippy::cast_possible_truncation)]

use browntls_crypto::Error;
use browntls_crypto::hash::HashFunction;
use browntls_crypto::rand::{FixedRng, OsRng, SecureRandom};
use browntls_crypto::slhdsa::{
    Algorithm, MAX_CONTEXT_LEN, MAX_SIGNATURE_LEN, ParameterSet, PreHash, SigningKey, VerifyingKey,
    slh_keygen_internal, slh_sign_internal, slh_verify_internal,
};

/// splitmix64 (test data only).
struct TestRng(u64);

impl TestRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    fn vec(&mut self, max: usize) -> Vec<u8> {
        let len = (self.next() as usize) % (max + 1);
        self.bytes(len)
    }
}

/// A random source that always fails.
struct FailingRng;

impl SecureRandom for FailingRng {
    fn fill(&self, _dest: &mut [u8]) -> Result<(), Error> {
        Err(Error::RandomFailure)
    }
}

// ---------------------------------------------------------------------------
// Differential against RustCrypto `slh-dsa`.
// ---------------------------------------------------------------------------

/// Same keys from the same seeds, byte-identical deterministic and hedged
/// signatures (pure, with context, and internal), and cross-verification
/// both ways, with tampered inputs rejected by both.
fn differential<P: slh_dsa::ParameterSet>(set: ParameterSet, iterations: usize) {
    let n = set.n();
    let alg = Algorithm::pure(set);
    let mut rng = TestRng(0x736c_6864_7361 + set as u64);
    for iter in 0..iterations {
        let (sk_seed, sk_prf, pk_seed) = match iter {
            0 => (vec![0; n], vec![0; n], vec![0; n]),
            _ => (rng.bytes(n), rng.bytes(n), rng.bytes(n)),
        };
        let msg = rng.vec(300);
        let ctx = if iter == 1 {
            vec![0xa5; MAX_CONTEXT_LEN]
        } else {
            rng.vec(40)
        };

        let rc_sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        let rc_vk: &slh_dsa::VerifyingKey<P> = rc_sk.as_ref();
        let sk = SigningKey::from_seeds(alg, &sk_seed, &sk_prf, &pk_seed).unwrap();
        let vk = sk.verifying_key();
        assert_eq!(
            sk.as_bytes(),
            rc_sk.to_bytes().as_slice(),
            "{} sk",
            set.name()
        );
        assert_eq!(
            vk.as_bytes(),
            rc_vk.to_bytes().as_slice(),
            "{} pk",
            set.name()
        );

        // Deterministic signatures are byte-identical.
        let sig = sk.sign_deterministic(&msg, &ctx).unwrap();
        let rc_sig = rc_sk.try_sign_with_context(&msg, &ctx, None).unwrap();
        assert_eq!(sig, rc_sig.to_bytes().as_slice(), "{} sig", set.name());

        // Hedged signatures with the same randomness are byte-identical.
        let addrnd = rng.bytes(n);
        let hedged = sk.sign(&msg, &ctx, &FixedRng::new(&addrnd)).unwrap();
        let rc_hedged = rc_sk
            .try_sign_with_context(&msg, &ctx, Some(&addrnd))
            .unwrap();
        assert_eq!(
            hedged,
            rc_hedged.to_bytes().as_slice(),
            "{} hedged",
            set.name()
        );

        // The internal interface on a raw M'.
        let mut internal = vec![0u8; set.signature_len()];
        slh_sign_internal(set, &msg, sk.as_bytes(), Some(&addrnd), &mut internal).unwrap();
        let rc_internal = rc_sk.slh_sign_internal(&[&msg], Some(&addrnd));
        assert_eq!(
            internal,
            rc_internal.to_bytes().as_slice(),
            "{} internal",
            set.name()
        );
        slh_verify_internal(set, &msg, &internal, vk.as_bytes()).unwrap();

        // Ours verify there, theirs (with fresh randomness) here.
        for s in [&sig, &hedged] {
            vk.verify(&msg, &ctx, s).unwrap();
            let rs = slh_dsa::Signature::<P>::try_from(s.as_slice()).unwrap();
            rc_vk.try_verify_with_context(&msg, &ctx, &rs).unwrap();
        }
        let rc_fresh = rc_sk
            .try_sign_with_context(&msg, &ctx, Some(&rng.bytes(n)))
            .unwrap();
        vk.verify(&msg, &ctx, rc_fresh.to_bytes().as_slice())
            .unwrap();

        // Tampered signature, message, context and key: rejected by both.
        let rejected_by_both = |pk: &[u8], m: &[u8], c: &[u8], s: &[u8]| {
            let ours = VerifyingKey::from_bytes(alg, pk).unwrap().verify(m, c, s);
            assert_eq!(ours, Err(Error::InvalidSignature), "{}", set.name());
            let theirs = slh_dsa::VerifyingKey::<P>::try_from(pk).unwrap();
            let rs = slh_dsa::Signature::<P>::try_from(s).unwrap();
            assert!(theirs.try_verify_with_context(m, c, &rs).is_err());
        };
        let pk = vk.as_bytes();
        let mut bad = sig.clone();
        let at = (rng.next() as usize) % bad.len();
        bad[at] ^= 1 << (rng.next() % 8);
        rejected_by_both(pk, &msg, &ctx, &bad);
        rejected_by_both(pk, &[&msg[..], b"x"].concat(), &ctx, &sig);
        let other_ctx = if ctx.is_empty() {
            vec![0]
        } else {
            ctx[1..].to_vec()
        };
        rejected_by_both(pk, &msg, &other_ctx, &sig);
        let mut bad_pk = pk.to_vec();
        bad_pk[2 * n - 1] ^= 0x80;
        rejected_by_both(&bad_pk, &msg, &ctx, &sig);
        bad_pk = pk.to_vec();
        bad_pk[0] ^= 1;
        rejected_by_both(&bad_pk, &msg, &ctx, &sig);
    }
}

#[test]
fn differential_sha2_128() {
    differential::<slh_dsa::Sha2_128f>(ParameterSet::Sha2_128f, 4);
    differential::<slh_dsa::Sha2_128s>(ParameterSet::Sha2_128s, 2);
}

#[test]
fn differential_sha2_192() {
    differential::<slh_dsa::Sha2_192f>(ParameterSet::Sha2_192f, 3);
    differential::<slh_dsa::Sha2_192s>(ParameterSet::Sha2_192s, 2);
}

#[test]
fn differential_sha2_256() {
    differential::<slh_dsa::Sha2_256f>(ParameterSet::Sha2_256f, 3);
    differential::<slh_dsa::Sha2_256s>(ParameterSet::Sha2_256s, 2);
}

#[test]
fn differential_shake_128() {
    differential::<slh_dsa::Shake128f>(ParameterSet::Shake128f, 4);
    differential::<slh_dsa::Shake128s>(ParameterSet::Shake128s, 2);
}

#[test]
fn differential_shake_192() {
    differential::<slh_dsa::Shake192f>(ParameterSet::Shake192f, 3);
    differential::<slh_dsa::Shake192s>(ParameterSet::Shake192s, 2);
}

#[test]
fn differential_shake_256() {
    differential::<slh_dsa::Shake256f>(ParameterSet::Shake256f, 3);
    differential::<slh_dsa::Shake256s>(ParameterSet::Shake256s, 2);
}

// ---------------------------------------------------------------------------
// Negative tests.
// ---------------------------------------------------------------------------

/// The signature components as (name, start, length) for `set`: `R`, each
/// FORS tree's private value and authentication path, and each hypertree
/// layer's WOTS+ signature and authentication path.
fn components(set: ParameterSet) -> Vec<(&'static str, usize, usize)> {
    let n = set.n();
    // (a, k, d, h') per FIPS 205 Table 2.
    let (a, k, d, hp) = match set {
        ParameterSet::Sha2_128s | ParameterSet::Shake128s => (12, 14, 7, 9),
        ParameterSet::Sha2_128f | ParameterSet::Shake128f => (6, 33, 22, 3),
        ParameterSet::Sha2_192s | ParameterSet::Shake192s => (14, 17, 7, 9),
        ParameterSet::Sha2_192f | ParameterSet::Shake192f => (8, 33, 22, 3),
        ParameterSet::Sha2_256s | ParameterSet::Shake256s => (14, 22, 8, 8),
        ParameterSet::Sha2_256f | ParameterSet::Shake256f => (9, 35, 17, 4),
    };
    let len = 2 * n + 3;
    let mut out = vec![("R", 0, n)];
    let mut at = n;
    for _ in 0..k {
        out.push(("FORS sk", at, n));
        out.push(("FORS auth", at + n, a * n));
        at += (a + 1) * n;
    }
    for _ in 0..d {
        out.push(("WOTS+ sig", at, len * n));
        out.push(("XMSS auth", at + len * n, hp * n));
        at += (len + hp) * n;
    }
    assert_eq!(at, set.signature_len());
    out
}

/// A bit flip in every `n`-byte element of the signature (every chain
/// value, private value and authentication node of every component) is
/// rejected, for the two fast 128-bit sets; one flip per component for the
/// others.
#[test]
fn bit_flips_in_every_component_are_rejected() {
    for set in ParameterSet::ALL {
        let n = set.n();
        let sk =
            SigningKey::from_seeds(Algorithm::pure(set), &vec![1; n], &vec![2; n], &vec![3; n])
                .unwrap();
        let vk = sk.verifying_key();
        let sig = sk.sign_deterministic(b"flip", b"ctx").unwrap();
        vk.verify(b"flip", b"ctx", &sig).unwrap();
        let every_element = matches!(set, ParameterSet::Sha2_128f | ParameterSet::Shake128f);
        let mut tried = 0;
        for (name, start, len) in components(set) {
            let step = if every_element { n } else { len };
            for elem in (start..start + len).step_by(step) {
                let mut bad = sig.clone();
                // A different bit and byte in each element.
                let byte = elem + (tried * 5) % n;
                bad[byte] ^= 1 << (tried % 8);
                assert_eq!(
                    vk.verify(b"flip", b"ctx", &bad),
                    Err(Error::InvalidSignature),
                    "{} {name} at byte {byte}",
                    set.name()
                );
                tried += 1;
            }
        }
        if every_element {
            assert_eq!(tried, set.signature_len() / n);
        }
    }
}

#[test]
fn wrong_lengths_are_rejected() {
    let set = ParameterSet::Shake128f;
    let alg = Algorithm::pure(set);
    let sk = SigningKey::from_seeds(alg, &[1; 16], &[2; 16], &[3; 16]).unwrap();
    let vk = sk.verifying_key();
    let sig = sk.sign_deterministic(b"m", b"").unwrap();
    let mut long = sig.clone();
    long.push(0);
    for s in [&sig[..sig.len() - 1], &long[..], &[][..], &sig[..16]] {
        assert_eq!(vk.verify(b"m", b"", s), Err(Error::InvalidSignature));
    }
    // A signature of another set with a longer signature.
    let big = vec![0u8; ParameterSet::Shake256f.signature_len()];
    assert_eq!(vk.verify(b"m", b"", &big), Err(Error::InvalidSignature));
    for bad in [&[0u8; 31][..], &[0u8; 33], &[], &[0u8; 64]] {
        assert_eq!(
            VerifyingKey::from_bytes(alg, bad),
            Err(Error::InvalidLength)
        );
    }
    for bad in [&[0u8; 63][..], &[0u8; 65], &[], &[0u8; 128]] {
        assert_eq!(
            SigningKey::from_bytes(alg, bad).unwrap_err(),
            Error::InvalidLength
        );
    }
    assert_eq!(
        SigningKey::from_seeds(alg, &[1; 15], &[2; 16], &[3; 16]).unwrap_err(),
        Error::InvalidLength
    );
    // Output buffers: too short fails, longer is fine.
    let mut out = vec![0u8; set.signature_len() - 1];
    assert_eq!(
        sk.sign_deterministic_into(b"m", b"", &mut out),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        sk.sign_into(b"m", b"", &OsRng, &mut out),
        Err(Error::InvalidLength)
    );
    // The length is checked before any randomness is drawn.
    assert_eq!(
        sk.sign_into(b"m", b"", &FailingRng, &mut out),
        Err(Error::InvalidLength)
    );
    let mut out = vec![0xffu8; MAX_SIGNATURE_LEN];
    assert_eq!(
        sk.sign_deterministic_into(b"m", b"", &mut out),
        Ok(set.signature_len())
    );
    assert_eq!(&out[..set.signature_len()], sig.as_slice());
    assert!(out[set.signature_len()..].iter().all(|&b| b == 0xff));
}

#[test]
fn contexts_and_messages() {
    let alg = Algorithm::pure(ParameterSet::Sha2_128f);
    let sk = SigningKey::from_seeds(alg, &[4; 16], &[5; 16], &[6; 16]).unwrap();
    let vk = sk.verifying_key();
    let long_ctx = [0u8; MAX_CONTEXT_LEN + 1];
    assert_eq!(
        sk.sign_deterministic(b"m", &long_ctx),
        Err(Error::InvalidLength)
    );
    assert_eq!(sk.sign(b"m", &long_ctx, &OsRng), Err(Error::InvalidLength));
    let max_ctx = [7u8; MAX_CONTEXT_LEN];
    let sig = sk.sign_deterministic(b"m", &max_ctx).unwrap();
    vk.verify(b"m", &max_ctx, &sig).unwrap();
    assert_eq!(vk.verify(b"m", &long_ctx, &sig), Err(Error::InvalidLength));
    assert_eq!(
        vk.verify(b"m", &max_ctx[1..], &sig),
        Err(Error::InvalidSignature)
    );
    assert_eq!(vk.verify(b"m", b"", &sig), Err(Error::InvalidSignature));
    assert_eq!(
        vk.verify(b"M", &max_ctx, &sig),
        Err(Error::InvalidSignature)
    );
    // An empty message and a long one.
    for msg in [&b""[..], &[0x5a; 100_000][..]] {
        let sig = sk.sign_deterministic(msg, b"").unwrap();
        vk.verify(msg, b"", &sig).unwrap();
    }
    // The empty context of the pure interface is M' = 0 || 0 || M.
    let sig = sk.sign_deterministic(b"msg", b"").unwrap();
    slh_verify_internal(ParameterSet::Sha2_128f, b"\x00\x00msg", &sig, vk.as_bytes()).unwrap();
}

/// A pure key does not verify HashSLH-DSA signatures and the reverse, nor
/// signatures under another pre-hash function (RFC 9909 §8).
#[test]
fn pure_and_prehash_are_not_interchangeable() {
    for set in [ParameterSet::Sha2_128f, ParameterSet::Shake192f] {
        let n = set.n();
        let seeds = (vec![8; n], vec![9; n], vec![10; n]);
        let key = |alg| SigningKey::from_seeds(alg, &seeds.0, &seeds.1, &seeds.2).unwrap();
        let pure = key(Algorithm::pure(set));
        let hash = key(Algorithm::hash(set));
        assert_eq!(hash.algorithm().pre_hash(), Some(set.rfc9909_pre_hash()));
        assert_eq!(pure.as_bytes(), hash.as_bytes());
        let other = key(Algorithm::hash_with(set, PreHash::Sha3_256));
        let (s_pure, s_hash, s_other) = (
            pure.sign_deterministic(b"m", b"c").unwrap(),
            hash.sign_deterministic(b"m", b"c").unwrap(),
            other.sign_deterministic(b"m", b"c").unwrap(),
        );
        assert_ne!(s_pure, s_hash);
        pure.verifying_key().verify(b"m", b"c", &s_pure).unwrap();
        hash.verifying_key().verify(b"m", b"c", &s_hash).unwrap();
        other.verifying_key().verify(b"m", b"c", &s_other).unwrap();
        for (vk, s) in [
            (pure.verifying_key(), &s_hash),
            (pure.verifying_key(), &s_other),
            (hash.verifying_key(), &s_pure),
            (hash.verifying_key(), &s_other),
            (other.verifying_key(), &s_hash),
        ] {
            assert_eq!(vk.verify(b"m", b"c", s), Err(Error::InvalidSignature));
        }
        // HashSLH-DSA signs M' = 1 || |ctx| || ctx || OID || PH(M).
        let ph = <browntls_crypto::hash::Sha3_256 as HashFunction>::digest(b"m");
        let m_prime = [&[1, 1, b'c'][..], PreHash::Sha3_256.oid_der(), &ph].concat();
        slh_verify_internal(set, &m_prime, &s_other, other.verifying_key().as_bytes()).unwrap();
    }
}

#[test]
fn every_prehash_function_signs_and_verifies() {
    let set = ParameterSet::Shake128f;
    for ph in PreHash::ALL {
        let alg = Algorithm::hash_with(set, ph);
        let sk = SigningKey::generate(alg, &OsRng).unwrap();
        let sig = sk.sign(b"message", b"ctx", &OsRng).unwrap();
        sk.verifying_key().verify(b"message", b"ctx", &sig).unwrap();
        assert_eq!(
            sk.verifying_key().verify(b"messagE", b"ctx", &sig),
            Err(Error::InvalidSignature)
        );
        // Only the RFC 9909 function has an OID.
        assert_eq!(alg.oid().is_some(), ph == PreHash::Shake128, "{ph:?}");
    }
}

/// `PreHash::is_adequate_for` follows FIPS 205 §10.2.2: at least `8 n`
/// bits of collision resistance. Inadequate combinations still sign.
#[test]
fn prehash_adequacy() {
    use PreHash as H;
    for set in ParameterSet::ALL {
        let adequate: &[PreHash] = match set.n() {
            16 => &[
                H::Sha256,
                H::Sha384,
                H::Sha512,
                H::Sha3_256,
                H::Sha3_384,
                H::Sha3_512,
                H::Shake128,
                H::Shake256,
            ],
            24 => &[H::Sha384, H::Sha512, H::Sha3_384, H::Sha3_512, H::Shake256],
            _ => &[H::Sha512, H::Sha3_512, H::Shake256],
        };
        for ph in PreHash::ALL {
            assert_eq!(
                ph.is_adequate_for(set),
                adequate.contains(&ph),
                "{} {ph:?}",
                set.name()
            );
        }
        // The RFC 9909 assignment is always adequate.
        assert!(
            set.rfc9909_pre_hash().is_adequate_for(set),
            "{}",
            set.name()
        );
    }
    // An inadequate combination is accepted (the ACVP vectors use them).
    let alg = Algorithm::hash_with(ParameterSet::Shake256f, PreHash::Sha224);
    assert!(!PreHash::Sha224.is_adequate_for(alg.parameter_set()));
    let sk = SigningKey::generate(alg, &OsRng).unwrap();
    let sig = sk.sign(b"m", b"", &OsRng).unwrap();
    sk.verifying_key().verify(b"m", b"", &sig).unwrap();
}

/// Loading a private key recomputes `PK.root`: a change in `SK.seed`,
/// `PK.seed` or `PK.root` is rejected, a change in `SK.prf` (not bound to
/// the public key) is not.
#[test]
fn corrupted_private_keys_are_rejected() {
    for set in [ParameterSet::Sha2_192f, ParameterSet::Shake128s] {
        let n = set.n();
        let alg = Algorithm::pure(set);
        let sk = SigningKey::generate(alg, &OsRng).unwrap();
        let bytes = sk.as_bytes().to_vec();
        assert_eq!(
            SigningKey::from_bytes(alg, &bytes).unwrap().as_bytes(),
            bytes.as_slice()
        );
        for at in [0, n - 1, 2 * n, 3 * n - 1, 3 * n, 4 * n - 1] {
            let mut bad = bytes.clone();
            bad[at] ^= 0x10;
            assert_eq!(
                SigningKey::from_bytes(alg, &bad).unwrap_err(),
                Error::InvalidKey,
                "{} byte {at}",
                set.name()
            );
        }
        let mut prf = bytes.clone();
        prf[n] ^= 1;
        let other = SigningKey::from_bytes(alg, &prf).unwrap();
        // Different SK.prf: different randomizer, same public key.
        let (a, b) = (
            sk.sign_deterministic(b"m", b"").unwrap(),
            other.sign_deterministic(b"m", b"").unwrap(),
        );
        assert_ne!(a[..n], b[..n]);
        sk.verifying_key().verify(b"m", b"", &b).unwrap();
    }
}

#[test]
fn hedged_signing() {
    let alg = Algorithm::pure(ParameterSet::Shake128f);
    let sk = SigningKey::generate(alg, &OsRng).unwrap();
    let vk = sk.verifying_key();
    let (a, b) = (
        sk.sign(b"m", b"", &OsRng).unwrap(),
        sk.sign(b"m", b"", &OsRng).unwrap(),
    );
    assert_ne!(a, b);
    vk.verify(b"m", b"", &a).unwrap();
    vk.verify(b"m", b"", &b).unwrap();
    // Deterministic signing repeats itself and equals hedged signing with
    // opt_rand = PK.seed.
    let det = sk.sign_deterministic(b"m", b"").unwrap();
    assert_eq!(det, sk.sign_deterministic(b"m", b"").unwrap());
    let pk_seed = &vk.as_bytes()[..16];
    assert_eq!(det, sk.sign(b"m", b"", &FixedRng::new(pk_seed)).unwrap());
    // A failing source fails signing and key generation; no fallback.
    let mut out = vec![0u8; ParameterSet::Shake128f.signature_len()];
    assert_eq!(
        sk.sign_into(b"m", b"", &FailingRng, &mut out),
        Err(Error::RandomFailure)
    );
    assert_eq!(
        SigningKey::generate(alg, &FailingRng).unwrap_err(),
        Error::RandomFailure
    );
    // Generation takes SK.seed, SK.prf and PK.seed in that order.
    let seeds: Vec<u8> = (0..48).collect();
    let generated = SigningKey::generate(alg, &FixedRng::new(&seeds)).unwrap();
    let mut raw = [0u8; 64];
    slh_keygen_internal(
        alg.parameter_set(),
        &seeds[..16],
        &seeds[16..32],
        &seeds[32..],
        &mut raw,
    )
    .unwrap();
    assert_eq!(generated.as_bytes(), raw);
}

#[test]
fn names_and_lengths() {
    let expected = [
        ("SLH-DSA-SHA2-128s", 32, 7856),
        ("SLH-DSA-SHA2-128f", 32, 17088),
        ("SLH-DSA-SHA2-192s", 48, 16224),
        ("SLH-DSA-SHA2-192f", 48, 35664),
        ("SLH-DSA-SHA2-256s", 64, 29792),
        ("SLH-DSA-SHA2-256f", 64, 49856),
        ("SLH-DSA-SHAKE-128s", 32, 7856),
        ("SLH-DSA-SHAKE-128f", 32, 17088),
        ("SLH-DSA-SHAKE-192s", 48, 16224),
        ("SLH-DSA-SHAKE-192f", 48, 35664),
        ("SLH-DSA-SHAKE-256s", 64, 29792),
        ("SLH-DSA-SHAKE-256f", 64, 49856),
    ];
    for (set, (name, pk, sig)) in ParameterSet::ALL.into_iter().zip(expected) {
        assert_eq!(set.name(), name);
        assert_eq!(set.verifying_key_len(), pk);
        assert_eq!(set.signing_key_len(), 2 * pk);
        assert_eq!(set.n(), pk / 2);
        assert_eq!(set.signature_len(), sig);
    }
    for ph in PreHash::ALL {
        assert_eq!(
            ph.oid_der()[..10],
            [6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2]
        );
    }
    assert_eq!(PreHash::Shake256.output_len(), 64);
    assert_eq!(PreHash::Sha224.output_len(), 28);
}

// ---------------------------------------------------------------------------
// Timing (`cargo test --release -p browntls-crypto --test slhdsa --
// --ignored --nocapture`).
// ---------------------------------------------------------------------------

#[test]
#[ignore = "timing measurement"]
fn slhdsa_timing() {
    use std::time::{Duration, Instant};
    fn per_op(mut f: impl FnMut()) -> f64 {
        let budget = Duration::from_millis(1500);
        let start = Instant::now();
        let mut n = 0u32;
        while n < 3 || start.elapsed() < budget {
            f();
            n += 1;
        }
        start.elapsed().as_secs_f64() * 1000.0 / f64::from(n)
    }
    for set in [
        ParameterSet::Sha2_128s,
        ParameterSet::Sha2_128f,
        ParameterSet::Sha2_192s,
        ParameterSet::Sha2_192f,
        ParameterSet::Sha2_256s,
        ParameterSet::Sha2_256f,
        ParameterSet::Shake128s,
        ParameterSet::Shake128f,
        ParameterSet::Shake192s,
        ParameterSet::Shake192f,
        ParameterSet::Shake256s,
        ParameterSet::Shake256f,
    ] {
        let n = set.n();
        let alg = Algorithm::pure(set);
        let seed = vec![7u8; n];
        let keygen = per_op(|| {
            std::hint::black_box(SigningKey::from_seeds(alg, &seed, &seed, &seed).unwrap());
        });
        let sk = SigningKey::from_seeds(alg, &seed, &seed, &seed).unwrap();
        let mut sig = vec![0u8; set.signature_len()];
        let mut counter = 0u8;
        let sign = per_op(|| {
            counter = counter.wrapping_add(1);
            sk.sign_deterministic_into(&[counter], b"", &mut sig)
                .unwrap();
        });
        let vk = sk.verifying_key();
        let verify = per_op(|| {
            vk.verify(&[counter], b"", std::hint::black_box(&sig))
                .unwrap();
        });
        println!(
            "{:<20} keygen {keygen:>8.2} ms  sign {sign:>8.2} ms  verify {verify:>6.3} ms",
            set.name()
        );
    }
}
