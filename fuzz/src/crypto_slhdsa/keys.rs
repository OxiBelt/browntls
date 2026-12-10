//! Keys, signing and verification against the oracle.

use browntls_crypto::Error;
use browntls_crypto::slhdsa::{
    Algorithm, MAX_CONTEXT_LEN, MAX_SIGNING_KEY_LEN, ParameterSet, PreHash, SigningKey,
    VerifyingKey, slh_keygen_internal, slh_sign_internal, slh_verify_internal,
};

use super::{
    FAST, Failing, Fixed, TABLE, algorithm, exact, flip, flip_one, hash_arc, hash_oid, index,
    m_prime, oracle,
};
use crate::input::Input;

/// A fast set, an algorithm for it and `3 n` seed bytes from the input.
fn fast_key(input: &mut Input<'_>) -> (Algorithm, Vec<u8>) {
    let set = FAST[input.choose(FAST.len())];
    let alg = algorithm(input, set);
    let seeds = exact(input, 3 * set.n());
    (alg, seeds)
}

/// The key `from_seeds` derives from `SK.seed || SK.prf || PK.seed`.
fn from_seeds(alg: Algorithm, seeds: &[u8]) -> SigningKey {
    let n = alg.parameter_set().n();
    SigningKey::from_seeds(alg, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..])
        .expect("seeds of the right length")
}

/// Lengths, names and pre-hash functions against the harness's table.
fn check_names(alg: Algorithm) {
    let set = alg.parameter_set();
    let (name, n, sig_len, ph) = TABLE[index(set)];
    assert_eq!(set.name(), name);
    assert_eq!(set.n(), n);
    assert_eq!(set.verifying_key_len(), 2 * n);
    assert_eq!(set.signing_key_len(), 4 * n);
    assert_eq!(set.signature_len(), sig_len);
    assert_eq!(set.rfc9909_pre_hash(), ph);
    if let Some(ph) = alg.pre_hash() {
        assert_eq!(ph.output_len(), hash_arc(ph).1);
        assert_eq!(ph.oid_der(), &hash_oid(ph));
    }
    check_adequacy(set);
}

/// `PreHash::is_adequate_for` against the FIPS 205 §10.2.2 rule as the
/// harness writes it down: the function's classical collision resistance
/// (half its output length; SHAKE128 and SHAKE256 capped at 128 and 256
/// bits) reaches `8 n` bits. The RFC 9909 function of every set passes,
/// and SHA-224 never does.
fn check_adequacy(set: ParameterSet) {
    let bits = 8 * set.n();
    for ph in PreHash::ALL {
        let strength = match ph {
            PreHash::Shake128 => 128,
            PreHash::Shake256 => 256,
            _ => hash_arc(ph).1 * 4,
        };
        assert_eq!(ph.is_adequate_for(set), strength >= bits, "{ph:?} {set:?}");
    }
    assert!(set.rfc9909_pre_hash().is_adequate_for(set));
    assert!(!PreHash::Sha224.is_adequate_for(set));
    // SHA-256 and SHAKE128 stop at the 128 sets, SHA-384 at the 192 sets.
    assert_eq!(PreHash::Sha256.is_adequate_for(set), set.n() == 16);
    assert_eq!(PreHash::Shake128.is_adequate_for(set), set.n() == 16);
    assert_eq!(PreHash::Sha384.is_adequate_for(set), set.n() <= 24);
}

/// Key generation from fuzzed seeds.
pub(super) fn keygen_op(input: &mut Input<'_>) {
    let (alg, seeds) = fast_key(input);
    let set = alg.parameter_set();
    let n = set.n();
    let (sk_seed, sk_prf, pk_seed) = (&seeds[..n], &seeds[n..2 * n], &seeds[2 * n..]);
    let expected = oracle::keygen(set, sk_seed, sk_prf, pk_seed);
    let key = from_seeds(alg, &seeds);
    let vk = key.verifying_key();
    assert_eq!(key.as_bytes(), &expected[..], "private key");
    assert_eq!(vk.as_bytes(), &expected[2 * n..], "public key");
    assert_eq!((key.algorithm(), vk.algorithm()), (alg, alg));
    assert_eq!(alg.parameter_set(), set);
    check_names(alg);

    // The raw interface, into a buffer of fuzzed length.
    let len = usize::from(input.byte()) % (MAX_SIGNING_KEY_LEN + 1);
    let mut buf = vec![0xa5; len];
    let result = slh_keygen_internal(set, sk_seed, sk_prf, pk_seed, &mut buf);
    if len >= 4 * n {
        assert_eq!(result, Ok(4 * n));
        assert_eq!(&buf[..4 * n], &expected[..]);
        assert!(buf[4 * n..].iter().all(|&b| b == 0xa5));
    } else {
        assert_eq!(result, Err(Error::InvalidLength));
        assert!(buf.iter().all(|&b| b == 0xa5));
    }

    // `generate` draws the three seeds at once, and fails with its source.
    let generated = SigningKey::generate(alg, &Fixed(seeds.clone())).expect("a working source");
    assert_eq!(generated.as_bytes(), &expected[..]);
    assert!(matches!(
        SigningKey::generate(alg, &Failing),
        Err(Error::RandomFailure)
    ));

    // Reloading with flips: only `SK.prf` is not bound by `PK.root`.
    let mut bytes = expected.clone();
    flip(input, &mut bytes);
    let only_prf = bytes[..n] == expected[..n] && bytes[2 * n..] == expected[2 * n..];
    match SigningKey::from_bytes(alg, &bytes) {
        Ok(loaded) => {
            assert!(only_prf, "a key with a wrong PK.root loaded");
            assert_eq!(loaded.as_bytes(), &bytes[..]);
            assert_eq!(loaded.verifying_key(), vk);
        }
        Err(e) => {
            assert!(!only_prf, "a consistent key refused: {e:?}");
            assert_eq!(e, Error::InvalidKey);
        }
    }
    assert_eq!(
        VerifyingKey::from_bytes(alg, vk.as_bytes()).as_ref(),
        Ok(vk)
    );

    // Encodings and seeds of the wrong length.
    let len = usize::from(input.byte()) % (MAX_SIGNING_KEY_LEN + 2);
    let zeros = vec![0; len];
    if len != 2 * n {
        assert_eq!(
            VerifyingKey::from_bytes(alg, &zeros),
            Err(Error::InvalidLength)
        );
    }
    if len != 4 * n {
        assert!(matches!(
            SigningKey::from_bytes(alg, &zeros),
            Err(Error::InvalidLength)
        ));
    }
    if len != n {
        assert!(matches!(
            SigningKey::from_seeds(alg, sk_seed, &zeros, pk_seed),
            Err(Error::InvalidLength)
        ));
        let mut buf = [0u8; MAX_SIGNING_KEY_LEN];
        assert_eq!(
            slh_keygen_internal(set, &zeros, sk_prf, pk_seed, &mut buf),
            Err(Error::InvalidLength)
        );
    }

    // Debug output names the algorithm and nothing else.
    for debug in [format!("{key:?}"), format!("{vk:?}")] {
        assert!(debug.contains(&format!("{set:?}")), "{debug}");
        assert!(debug.len() < 120, "{debug}");
    }

    // HashSLH-DSA with a function RFC 9909 does not assign has no OID.
    if alg.oid().is_none() {
        let mut out = [0u8; SigningKey::MAX_PKCS8_LEN];
        assert_eq!(key.to_pkcs8_der(&mut out), Err(Error::Unsupported));
        assert_eq!(vk.to_spki_der(&mut out), Err(Error::Unsupported));
        assert_ne!(alg.pre_hash(), Some(set.rfc9909_pre_hash()));
    }
}

/// Signing with fuzzed seeds, message, context and `opt_rand`.
pub(super) fn sign_op(input: &mut Input<'_>) {
    let (alg, seeds) = fast_key(input);
    let set = alg.parameter_set();
    let n = set.n();
    let sig_len = set.signature_len();
    let key = from_seeds(alg, &seeds);
    let msg = input.field();
    let ctx = input.short_field();
    let deterministic = input.bool();
    let into = input.bool();
    let opt_rand = if deterministic {
        seeds[2 * n..].to_vec()
    } else {
        exact(input, n)
    };
    let spare = input.choose(3);

    let sig = match (deterministic, into) {
        (true, false) => key.sign_deterministic(msg, ctx).expect("signs"),
        (false, false) => key.sign(msg, ctx, &Fixed(opt_rand.clone())).expect("signs"),
        (_, true) => {
            let mut buf = vec![0x5a; sig_len + spare];
            let len = if deterministic {
                key.sign_deterministic_into(msg, ctx, &mut buf)
            } else {
                key.sign_into(msg, ctx, &Fixed(opt_rand.clone()), &mut buf)
            };
            assert_eq!(len, Ok(sig_len));
            assert!(buf[sig_len..].iter().all(|&b| b == 0x5a));
            buf.truncate(sig_len);
            buf
        }
    };
    let m = m_prime(alg, msg, ctx);
    let expected = oracle::sign(set, key.as_bytes(), &[&m], &opt_rand);
    assert_eq!(sig, expected, "signature");

    let check = input.choose(3);
    let corrupt_at = usize::from(input.byte()) % n;
    let mut raw = vec![0x5a; sig_len];
    match check {
        // The internal interface on the harness's `M'`.
        1 => {
            let addrnd = (!deterministic).then_some(&opt_rand[..]);
            assert_eq!(
                slh_sign_internal(set, &m, key.as_bytes(), addrnd, &mut raw),
                Ok(sig_len)
            );
            assert_eq!(raw, sig);
        }
        // A private key whose `PK.root` is wrong never signs.
        2 => {
            let mut sk = key.as_bytes().to_vec();
            sk[3 * n + corrupt_at] ^= 1;
            assert_eq!(
                slh_sign_internal(set, &m, &sk, Some(&opt_rand), &mut raw),
                Err(Error::InvalidKey)
            );
            assert!(raw.iter().all(|&b| b == 0), "a partial signature left");
        }
        _ => {}
    }

    // The signature verifies with both; a flipped byte with neither.
    let vk = key.verifying_key();
    assert_eq!(vk.verify(msg, ctx, &sig), Ok(()));
    assert_eq!(slh_verify_internal(set, &m, &sig, vk.as_bytes()), Ok(()));
    let mut bad = sig.clone();
    flip_one(input, &mut bad);
    assert_eq!(vk.verify(msg, ctx, &bad), Err(Error::InvalidSignature));
    assert_eq!(oracle::verify(set, vk.as_bytes(), &[&m], &bad), Some(false));

    // Another context, and the other of pure and HashSLH-DSA.
    let other_ctx = if ctx.len() < MAX_CONTEXT_LEN {
        [ctx, &[0]].concat()
    } else {
        ctx[1..].to_vec()
    };
    assert_eq!(
        vk.verify(msg, &other_ctx, &sig),
        Err(Error::InvalidSignature)
    );
    let other = match alg.pre_hash() {
        Some(_) => Algorithm::pure(set),
        None => Algorithm::hash(set),
    };
    let other_vk = VerifyingKey::from_bytes(other, vk.as_bytes()).expect("the same key bytes");
    assert_eq!(
        other_vk.verify(msg, ctx, &sig),
        Err(Error::InvalidSignature)
    );

    // Refusals: a 256-byte context, a short buffer, a failing source.
    let long = [0u8; MAX_CONTEXT_LEN + 1];
    let mut short = vec![0u8; sig_len - 1];
    assert_eq!(
        key.sign_into(msg, &long, &Failing, &mut raw),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        key.sign_deterministic_into(msg, &long, &mut raw),
        Err(Error::InvalidLength)
    );
    assert_eq!(vk.verify(msg, &long, &sig), Err(Error::InvalidLength));
    assert_eq!(
        key.sign_into(msg, ctx, &Fixed(opt_rand.clone()), &mut short),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        key.sign_deterministic_into(msg, ctx, &mut short),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        key.sign_into(msg, ctx, &Failing, &mut raw),
        Err(Error::RandomFailure)
    );
    assert_eq!(
        slh_sign_internal(set, &m, key.as_bytes(), None, &mut short),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        slh_sign_internal(set, &m, key.as_bytes(), Some(&[0; 3]), &mut raw),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        slh_sign_internal(set, &m, &key.as_bytes()[1..], None, &mut raw),
        Err(Error::InvalidLength)
    );
}

/// Verification of fuzzed or genuine-then-flipped signatures.
pub(super) fn verify_op(input: &mut Input<'_>) {
    if input.choose(3) == 0 {
        fuzzed_verify(input);
    } else {
        genuine_verify(input);
    }
}

/// Any set, with a fuzzed key, message and signature.
fn fuzzed_verify(input: &mut Input<'_>) {
    let set = *input.pick(&ParameterSet::ALL);
    let alg = algorithm(input, set);
    let pk = input.field();
    let msg = input.field();
    let sig = if input.bool() {
        exact(input, set.signature_len())
    } else {
        input.field().to_vec()
    };
    let ctx = input.short_field();

    let theirs = oracle::verify(set, pk, &[msg], &sig);
    let ours = slh_verify_internal(set, msg, &sig, pk);
    assert_eq!(ours.is_ok(), theirs == Some(true), "raw verdict");
    if let Err(e) = ours {
        assert_eq!(e, Error::InvalidSignature);
    }
    match VerifyingKey::from_bytes(alg, pk) {
        Ok(vk) => {
            let m = m_prime(alg, msg, ctx);
            let theirs = oracle::verify(set, pk, &[&m], &sig);
            let ours = vk.verify(msg, ctx, &sig);
            assert_eq!(ours.is_ok(), theirs == Some(true), "verdict");
            if let Err(e) = ours {
                assert_eq!(e, Error::InvalidSignature);
            }
        }
        Err(e) => {
            assert_eq!(e, Error::InvalidLength);
            assert_eq!(theirs, None);
        }
    }
}

/// A fast set, with a genuine deterministic signature, then flips in the
/// signature and the key and possibly another context.
fn genuine_verify(input: &mut Input<'_>) {
    let (alg, seeds) = fast_key(input);
    let set = alg.parameter_set();
    let key = from_seeds(alg, &seeds);
    let msg = input.field();
    let ctx = input.short_field();
    let genuine = key.sign_deterministic(msg, ctx).expect("signs");
    let mut sig = genuine.clone();
    let mut pk = key.verifying_key().as_bytes().to_vec();
    flip(input, &mut sig);
    flip(input, &mut pk);
    let other_ctx = input.bool() && !ctx.is_empty();
    let ctx = if other_ctx { &ctx[1..] } else { ctx };
    let untouched = sig == genuine && pk == key.verifying_key().as_bytes() && !other_ctx;

    let m = m_prime(alg, msg, ctx);
    let theirs = oracle::verify(set, &pk, &[&m], &sig) == Some(true);
    let vk = VerifyingKey::from_bytes(alg, &pk).expect("a key of the right length");
    assert_eq!(vk.verify(msg, ctx, &sig).is_ok(), theirs, "verdict");
    assert_eq!(slh_verify_internal(set, &m, &sig, &pk).is_ok(), theirs);
    assert_eq!(theirs, untouched);
}
