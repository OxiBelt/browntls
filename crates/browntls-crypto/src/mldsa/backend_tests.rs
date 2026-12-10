//! Every available backend against the portable one: each [`Engine`]
//! operation on random inputs over its documented range (and at the range
//! ends), and whole key generation, signing and verification.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::vec::Vec;

use super::backend::{Backend, Engine, Op, stream};
use super::poly::{N, Poly, Q};
use super::rounding::{GAMMA2_32, GAMMA2_88};
use super::{MlDsa44, MlDsa65, MlDsa87, ParameterSet, SigningKey, VerifyingKey};

/// xorshift64* (test data only).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Uniform in `[lo, hi]`, with the ends themselves drawn often.
    fn range(&mut self, lo: i32, hi: i32) -> i32 {
        match self.next() % 16 {
            0 => lo,
            1 => hi,
            _ => {
                let span = (i64::from(hi) - i64::from(lo) + 1) as u64;
                (i64::from(lo) + (self.next() % span) as i64) as i32
            }
        }
    }

    fn poly(&mut self, lo: i32, hi: i32) -> Poly {
        let mut p = Poly::ZERO;
        for c in p.0.iter_mut() {
            *c = self.range(lo, hi);
        }
        p
    }
}

fn portable() -> Engine {
    Engine::new(Backend::Portable).unwrap()
}

/// Every available backend other than the portable one.
fn simd() -> Vec<Engine> {
    Backend::available()
        .filter(|&b| b != Backend::Portable)
        .map(|b| Engine::new(b).unwrap())
        .collect()
}

const TRIALS: usize = 200;
/// The input range of `reduce32` and `freeze`.
const REDUCE_MAX: i32 = i32::MAX - (1 << 22);

#[test]
fn backends_detected() {
    let all: Vec<_> = Backend::available().collect();
    std::println!(
        "ML-DSA backends: {all:?} (selected {:?})",
        Backend::detect()
    );
    assert!(all.contains(&Backend::Portable));
    assert_eq!(all[0], Backend::detect());
    for b in Backend::ALL {
        assert_eq!(Engine::new(b).is_ok(), b.is_available());
    }
}

#[test]
fn streams_are_per_set_and_operation() {
    use crate::accel::Backends;
    let names: Vec<&str> = Backend::streams().iter().map(|s| s.name()).collect();
    assert_eq!(names.len(), 9);
    assert_eq!(stream::<MlDsa44>(Op::Keygen).name(), "keygen (44)");
    assert_eq!(stream::<MlDsa65>(Op::Sign).name(), "sign (65)");
    assert_eq!(stream::<MlDsa87>(Op::Verify).name(), "verify (87)");
}

#[test]
fn ntt_and_inverse_match() {
    let mut rng = Rng(1);
    for e in simd() {
        for _ in 0..TRIALS {
            let a = rng.poly(-Q + 1, Q - 1);
            let (mut x, mut y) = (a, a);
            portable().ntt(&mut x);
            e.ntt(&mut y);
            assert_eq!(x.0, y.0, "ntt {e:?}");
            let (mut x, mut y) = (a, a);
            portable().invntt_tomont(&mut x);
            e.invntt_tomont(&mut y);
            assert_eq!(x.0, y.0, "invntt {e:?}");
        }
    }
}

#[test]
fn pointwise_matches() {
    let mut rng = Rng(2);
    for e in simd() {
        for _ in 0..TRIALS {
            let a = rng.poly(-9 * Q + 1, 9 * Q - 1);
            let b = rng.poly(-9 * Q + 1, 9 * Q - 1);
            let acc = rng.poly(-8 * Q, 8 * Q);
            let (mut x, mut y) = (Poly::ZERO, Poly::ZERO);
            portable().pointwise(&mut x, &a, &b);
            e.pointwise(&mut y, &a, &b);
            assert_eq!(x.0, y.0, "pointwise {e:?}");
            let (mut x, mut y) = (acc, acc);
            portable().pointwise_acc(&mut x, &a, &b);
            e.pointwise_acc(&mut y, &a, &b);
            assert_eq!(x.0, y.0, "pointwise_acc {e:?}");
        }
    }
}

#[test]
fn reductions_match() {
    let mut rng = Rng(3);
    for e in simd() {
        for _ in 0..TRIALS {
            let a = rng.poly(-REDUCE_MAX, REDUCE_MAX);
            let (mut x, mut y) = (a, a);
            portable().reduce(&mut x);
            e.reduce(&mut y);
            assert_eq!(x.0, y.0, "reduce {e:?}");
            let (mut x, mut y) = (a, a);
            portable().freeze(&mut x);
            e.freeze(&mut y);
            assert_eq!(x.0, y.0, "freeze {e:?}");
        }
    }
}

#[test]
fn rounding_matches() {
    let mut rng = Rng(4);
    for e in simd() {
        for trial in 0..TRIALS {
            let gamma2 = if trial % 2 == 0 { GAMMA2_32 } else { GAMMA2_88 };
            // A small bound often rejects nothing, a large one everything;
            // values near the bound exercise both outcomes.
            let bound = rng.range(1, gamma2 + 1);
            let z = rng.poly(-REDUCE_MAX / 2, REDUCE_MAX / 2);
            let d = rng.poly(-REDUCE_MAX / 2, REDUCE_MAX / 2);
            let (mut x, mut y) = (z, z);
            let rx = portable().add_centre_check(&mut x, &d, bound);
            let ry = e.add_centre_check(&mut y, &d, bound);
            assert_eq!((x.0, rx), (y.0, ry), "add_centre_check {e:?}");
            // A centred poly with a few large coefficients.
            let mut c = rng.poly(-bound + 1, bound - 1);
            c.0[(rng.next() % N as u64) as usize] = rng.range(-gamma2, gamma2);
            let (mut x, y) = (c, Poly::ZERO);
            let rx = portable().add_centre_check(&mut x, &y, bound);
            let ry = e.add_centre_check(&mut c, &y, bound);
            assert_eq!((x.0, rx), (c.0, ry), "add_centre_check {e:?}");

            let w = rng.poly(0, Q - 1);
            let (mut x, mut h) = (Poly::ZERO, Poly::ZERO);
            portable().high_bits(&w, &mut x, gamma2);
            e.high_bits(&w, &mut h, gamma2);
            assert_eq!(x.0, h.0, "high_bits {e:?}");

            // Near-boundary inputs: small c s2 and c t0 so that only some
            // coefficients fail and hints are sparse.
            let small = rng.range(1, gamma2);
            let cs2 = rng.poly(-small, small);
            let ct0 = rng.poly(-small, small);
            let beta = rng.range(0, 400);
            let (mut hx, mut hy) = ([0u8; N], [0xffu8; N]);
            let rx = portable().hint_row(&w, &cs2, &ct0, gamma2, beta, &mut hx);
            let ry = e.hint_row(&w, &cs2, &ct0, gamma2, beta, &mut hy);
            assert_eq!((rx, hx), (ry, hy), "hint_row {e:?}");
            let cs2 = rng.poly(-Q + 1, Q - 1);
            let ct0 = rng.poly(-Q + 1, Q - 1);
            let rx = portable().hint_row(&w, &cs2, &ct0, gamma2, beta, &mut hx);
            let ry = e.hint_row(&w, &cs2, &ct0, gamma2, beta, &mut hy);
            assert_eq!((rx, hx), (ry, hy), "hint_row {e:?}");

            let mut hints = [0u8; N];
            for h in hints.iter_mut() {
                // Mostly 0 and 1 (from hint_unpack), sometimes any byte.
                *h = match rng.next() % 8 {
                    0 => rng.next() as u8,
                    1 | 2 => 1,
                    _ => 0,
                };
            }
            let a = rng.poly(-REDUCE_MAX, REDUCE_MAX);
            let (mut x, mut y) = (a, a);
            portable().use_hint(&mut x, &hints, gamma2);
            e.use_hint(&mut y, &hints, gamma2);
            assert_eq!(x.0, y.0, "use_hint {e:?}");
        }
    }
}

#[test]
fn rej_uniform_matches() {
    let mut rng = Rng(5);
    for e in simd() {
        for trial in 0..TRIALS {
            // 168 or 840 bytes; sometimes most candidates are rejected.
            let len = if trial % 2 == 0 { 168 } else { 840 };
            let reject_heavy = trial % 3 == 0;
            let buf: Vec<u8> = (0..len)
                .map(|i| {
                    let b = rng.next() as u8;
                    if reject_heavy && i % 3 == 2 {
                        b | 0x7f
                    } else {
                        b
                    }
                })
                .collect();
            let start = (rng.next() % N as u64) as usize;
            let (mut x, mut y) = (Poly::ZERO, Poly::ZERO);
            let cx = portable().rej_uniform(&mut x, start, &buf);
            let cy = e.rej_uniform(&mut y, start, &buf);
            assert_eq!(cx, cy, "rej_uniform count {e:?}");
            assert_eq!(x.0[..cx], y.0[..cy], "rej_uniform {e:?}");
        }
    }
}

#[test]
fn sample_in_ball_matches() {
    let mut rng = Rng(7);
    for e in simd() {
        for trial in 0..TRIALS {
            let tau = [39, 49, 60][trial % 3];
            let ctilde: [u8; 64] = core::array::from_fn(|_| rng.next() as u8);
            let len = [32, 48, 64][trial % 3];
            let (mut x, mut y) = (Poly::ZERO, rng.poly(-5, 5));
            portable().sample_in_ball(&ctilde[..len], tau, &mut x);
            e.sample_in_ball(&ctilde[..len], tau, &mut y);
            assert_eq!(x.0, y.0, "sample_in_ball {e:?}");
        }
    }
}

fn whole_scheme<P: ParameterSet>() {
    let mut rng = Rng(6 + P::K as u64);
    for _ in 0..8 {
        let seed: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let msg: [u8; 33] = core::array::from_fn(|_| rng.next() as u8);
        let rnd: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let base = SigningKey::<P>::from_seed_with_backend(&seed, Backend::Portable).unwrap();
        let sig = base
            .sign(&msg, b"ctx", &crate::rand::FixedRng::new(&rnd))
            .unwrap();
        let expanded = base.to_expanded_bytes();
        for b in Backend::available() {
            let sk = SigningKey::<P>::from_seed_with_backend(&seed, b).unwrap();
            assert_eq!(sk.backend(), b);
            assert_eq!(sk.verifying_key().backend(), b);
            assert_eq!(sk.to_expanded_bytes().as_ref(), expanded.as_ref(), "{b:?}");
            assert_eq!(sk.verifying_key(), base.verifying_key(), "{b:?}");
            let s = sk
                .sign(&msg, b"ctx", &crate::rand::FixedRng::new(&rnd))
                .unwrap();
            assert_eq!(s.as_ref(), sig.as_ref(), "{b:?}");
            let vk = VerifyingKey::<P>::from_bytes(base.verifying_key().as_bytes())
                .unwrap()
                .with_backend(b)
                .unwrap();
            vk.verify_with_context(&msg, b"ctx", sig.as_ref()).unwrap();
            let mut bad = sig;
            bad.as_mut()[P::LAMBDA / 4 + 3] ^= 1;
            assert!(vk.verify_with_context(&msg, b"ctx", bad.as_ref()).is_err());
            let loaded = SigningKey::<P>::from_expanded_bytes(expanded.as_ref())
                .unwrap()
                .with_backend(b)
                .unwrap();
            assert_eq!(loaded.backend(), b);
            let s = loaded
                .sign(&msg, b"ctx", &crate::rand::FixedRng::new(&rnd))
                .unwrap();
            assert_eq!(s.as_ref(), sig.as_ref(), "{b:?}");
        }
    }
}

#[test]
fn whole_scheme_matches_on_every_backend() {
    whole_scheme::<MlDsa44>();
    whole_scheme::<MlDsa65>();
    whole_scheme::<MlDsa87>();
}

#[test]
fn unavailable_backends_are_refused() {
    for b in Backend::ALL {
        let seed = [1u8; 32];
        let r = SigningKey::<MlDsa44>::from_seed_with_backend(&seed, b);
        assert_eq!(r.is_ok(), b.is_available(), "{b:?}");
        let sk = SigningKey::<MlDsa44>::from_seed(&seed);
        assert_eq!(sk.with_backend(b).is_ok(), b.is_available(), "{b:?}");
    }
}
