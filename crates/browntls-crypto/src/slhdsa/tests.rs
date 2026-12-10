//! Unit tests of the internals: the batched SHAKE hash calls against the
//! scalar ones, whole operations on the batched and the scalar path, and
//! the raw interfaces' length and consistency checks.
#![allow(clippy::unwrap_used, clippy::panic, clippy::cast_possible_truncation)]

use std::vec;
use std::vec::Vec;

use super::adrs::{self, Adrs};
use super::hasher::{Hasher, Node, Scalar};
use super::params::{MAX_N, ParameterSet};
use super::shake::Shake;
use super::{sign, slh_keygen_internal, slh_sign_internal, slh_verify_internal};
use crate::Error;

/// Deterministic test bytes.
fn bytes<const N: usize>(seed: u8) -> [u8; N] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
}

fn adrs4(seed: u32) -> [Adrs; 4] {
    core::array::from_fn(|l| {
        let mut a = Adrs::default();
        a.set_layer(seed % 7);
        a.set_tree(u64::from(seed) * 0x0101_0101_0101 + l as u64);
        a.set_type_and_clear(adrs::WOTS_HASH);
        a.set_keypair(seed + 3 * l as u32);
        a.set_chain(l as u32);
        a.set_hash(seed % 15);
        a
    })
}

/// Every batched call of `H` equals four scalar calls, for every `n`.
fn batched_matches_scalar<H: Hasher>(sets: &[ParameterSet]) {
    for (round, &set) in sets.iter().enumerate() {
        let p = set.params();
        let n = p.n;
        let pk_seed: [u8; MAX_N] = bytes(round as u8);
        let sk_seed: [u8; MAX_N] = bytes(0x80 + round as u8);
        let mut batched = H::new(&p, &pk_seed[..n], Some(&sk_seed[..n]));
        let mut scalar = Scalar::<H>::new(&p, &pk_seed[..n], Some(&sk_seed[..n]));
        for seed in 0..8u32 {
            let adrs = adrs4(seed);
            let x: [Node; 4] = core::array::from_fn(|l| bytes(seed as u8 * 4 + l as u8));
            let (mut a, mut b) = (x, x);
            batched.f_x4(&adrs, &mut a);
            scalar.f_x4(&adrs, &mut b);
            assert_eq!(a, b, "{} F", set.name());

            let y: [Node; 4] = core::array::from_fn(|l| bytes(0x40 + seed as u8 * 4 + l as u8));
            let l = core::array::from_fn(|i| &x[i][..n]);
            let r = core::array::from_fn(|i| &y[i][..n]);
            let (mut a, mut b) = ([[0u8; MAX_N]; 4], [[0u8; MAX_N]; 4]);
            batched.h_x4(&adrs, l, r, &mut a);
            scalar.h_x4(&adrs, l, r, &mut b);
            assert_eq!(a, b, "{} H", set.name());

            batched.prf_x4(&adrs, &mut a);
            scalar.prf_x4(&adrs, &mut b);
            assert_eq!(a, b, "{} PRF", set.name());

            // T_l over one block and over several (the WOTS+ and FORS
            // compressions), with every input length a multiple of n.
            for l_count in [1, 3, 14, 35, 67] {
                let data: [Vec<u8>; 4] = core::array::from_fn(|j| {
                    (0..l_count * n)
                        .map(|i| (i * 7 + j * 13 + seed as usize) as u8)
                        .collect()
                });
                let d = core::array::from_fn(|j| data[j].as_slice());
                batched.t_x4(&adrs, d, &mut a);
                scalar.t_x4(&adrs, d, &mut b);
                assert_eq!(a, b, "{} T_{l_count}", set.name());
            }
        }
    }
}

#[test]
fn shake_batched_matches_scalar() {
    batched_matches_scalar::<Shake>(&[
        ParameterSet::Shake128f,
        ParameterSet::Shake192f,
        ParameterSet::Shake256f,
    ]);
}

/// Key generation, signing and verification give the same results on the
/// batched SHAKE path as on the scalar one, for every SHAKE set.
#[test]
fn shake_operations_match_scalar_path() {
    for set in [
        ParameterSet::Shake128f,
        ParameterSet::Shake128s,
        ParameterSet::Shake192f,
        ParameterSet::Shake256f,
    ] {
        let p = set.params();
        let n = p.n;
        let seeds: [u8; 3 * MAX_N] = bytes(set as u8);
        let (sk_seed, pk_seed) = (&seeds[..n], &seeds[2 * n..3 * n]);
        let mut root = [0u8; MAX_N];
        let mut root_scalar = [0u8; MAX_N];
        sign::keygen::<Shake>(&p, sk_seed, pk_seed, &mut root[..n]);
        sign::keygen::<Scalar<Shake>>(&p, sk_seed, pk_seed, &mut root_scalar[..n]);
        assert_eq!(root, root_scalar, "{}", set.name());

        let mut sk = vec![0u8; 4 * n];
        sk[..3 * n].copy_from_slice(&seeds[..3 * n]);
        sk[3 * n..].copy_from_slice(&root[..n]);
        let msg: &[&[u8]] = &[b"batched", b" and scalar"];
        let mut sig = vec![0u8; p.sig_len()];
        let mut sig_scalar = vec![0u8; p.sig_len()];
        sign::sign::<Shake>(&p, msg, &sk, &sk[..n], &mut sig).unwrap();
        sign::sign::<Scalar<Shake>>(&p, msg, &sk, &sk[..n], &mut sig_scalar).unwrap();
        assert_eq!(sig, sig_scalar, "{}", set.name());
        let pk = &sk[2 * n..];
        assert!(sign::verify::<Shake>(&p, msg, &sig, pk));
        assert!(sign::verify::<Scalar<Shake>>(&p, msg, &sig, pk));
        sig[p.sig_len() - 1] ^= 1;
        assert!(!sign::verify::<Shake>(&p, msg, &sig, pk));
        assert!(!sign::verify::<Scalar<Shake>>(&p, msg, &sig, pk));
    }
}

#[test]
fn raw_interfaces_check_lengths() {
    let set = ParameterSet::Sha2_128f;
    let n = set.n();
    let seed = [7u8; 16];
    let mut sk = vec![0u8; 4 * n];
    assert_eq!(
        slh_keygen_internal(set, &seed[..15], &seed, &seed, &mut sk),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        slh_keygen_internal(set, &seed, &seed, &seed, &mut sk[..4 * n - 1]),
        Err(Error::InvalidLength)
    );
    // A longer output buffer is fine.
    let mut long = vec![0u8; 4 * n + 5];
    assert_eq!(
        slh_keygen_internal(set, &seed, &seed, &seed, &mut long),
        Ok(4 * n)
    );
    sk.copy_from_slice(&long[..4 * n]);

    let mut sig = vec![0u8; set.signature_len()];
    let short = &mut vec![0u8; set.signature_len() - 1];
    assert_eq!(
        slh_sign_internal(set, b"m", &sk, None, short),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        slh_sign_internal(set, b"m", &sk[1..], None, &mut sig),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        slh_sign_internal(set, b"m", &sk, Some(&seed[..15]), &mut sig),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        slh_sign_internal(set, b"m", &sk, Some(&seed), &mut sig),
        Ok(set.signature_len())
    );
    let pk = &sk[2 * n..];
    slh_verify_internal(set, b"m", &sig, pk).unwrap();
    for (s, k) in [
        (&sig[..sig.len() - 1], pk),
        (&sig[..], &pk[..pk.len() - 1]),
        (&sig[..0], pk),
    ] {
        assert_eq!(
            slh_verify_internal(set, b"m", s, k),
            Err(Error::InvalidSignature)
        );
    }
    let mut longer = sig.clone();
    longer.push(0);
    assert_eq!(
        slh_verify_internal(set, b"m", &longer, pk),
        Err(Error::InvalidSignature)
    );
    // Another parameter set with the same key length.
    assert_eq!(
        slh_verify_internal(ParameterSet::Shake128f, b"m", &sig, pk),
        Err(Error::InvalidSignature)
    );
}

/// Signing with a key whose `PK.root` does not match its seeds fails and
/// leaves no signature behind.
#[test]
fn inconsistent_key_does_not_sign() {
    for set in [ParameterSet::Sha2_128f, ParameterSet::Shake128f] {
        let n = set.n();
        let seed = [9u8; 16];
        let mut sk = vec![0u8; 4 * n];
        slh_keygen_internal(set, &seed, &seed, &seed, &mut sk).unwrap();
        sk[4 * n - 1] ^= 0x40;
        let mut sig = vec![0xa5u8; set.signature_len()];
        assert_eq!(
            slh_sign_internal(set, b"m", &sk, None, &mut sig),
            Err(Error::InvalidKey)
        );
        assert!(sig.iter().all(|&b| b == 0));
    }
}

/// Time of signing on the batched and on the scalar SHAKE path
/// (`cargo test --release -p browntls-crypto --lib slhdsa::tests::
/// batched_speedup -- --ignored --nocapture`).
#[test]
#[ignore = "timing measurement"]
fn batched_speedup() {
    use std::time::Instant;
    fn time(mut f: impl FnMut()) -> f64 {
        let start = Instant::now();
        let mut n = 0u32;
        while n < 3 || start.elapsed().as_millis() < 1500 {
            f();
            n += 1;
        }
        start.elapsed().as_secs_f64() * 1000.0 / f64::from(n)
    }
    for set in [ParameterSet::Shake128f, ParameterSet::Shake256f] {
        let p = set.params();
        let n = p.n;
        let seeds: [u8; 3 * MAX_N] = bytes(1);
        let mut root = [0u8; MAX_N];
        sign::keygen::<Shake>(&p, &seeds[..n], &seeds[2 * n..3 * n], &mut root[..n]);
        let mut sk = vec![0u8; 4 * n];
        sk[..3 * n].copy_from_slice(&seeds[..3 * n]);
        sk[3 * n..].copy_from_slice(&root[..n]);
        let mut sig = vec![0u8; p.sig_len()];
        let batched = time(|| sign::sign::<Shake>(&p, &[b"m"], &sk, &sk[..n], &mut sig).unwrap());
        let scalar =
            time(|| sign::sign::<Scalar<Shake>>(&p, &[b"m"], &sk, &sk[..n], &mut sig).unwrap());
        let pk = &sk[2 * n..];
        let v_batched = time(|| assert!(sign::verify::<Shake>(&p, &[b"m"], &sig, pk)));
        let v_scalar = time(|| assert!(sign::verify::<Scalar<Shake>>(&p, &[b"m"], &sig, pk)));
        std::println!(
            "{}: sign {batched:.2} ms batched, {scalar:.2} ms scalar; \
             verify {v_batched:.3} ms batched, {v_scalar:.3} ms scalar",
            set.name()
        );
    }
}
