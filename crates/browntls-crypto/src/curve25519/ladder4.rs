//! The four-lane Montgomery ladder shared by the vector X25519 backends.
//!
//! A backend module defines a four-lane element type `F4` and the lane-wise
//! operations below, then expands [`ladder4!`] with its target features. The
//! state vector is `S = (x2, z2, x3, z3)` and one ladder step (RFC 7748 §5)
//! runs as three four-way multiplications:
//!
//! 1. `(D, C, A, B) * (A, B, A, B) = (DA, CB, AA, BB)`,
//! 2. `(t0, t1, E, BB) * (t0, t1, a24, AA) = (t0^2, t1^2, a24 E, AA BB)`
//!    with `t0 = DA + CB`, `t1 = CB - DA` and `E = AA - BB`,
//! 3. `(x1, E) * (t1^2, AA + a24 E) = (z3, z2)` (two lanes unused),
//!
//! with lane permutations and blends in between. Unused lanes carry values
//! that are never read back into the state.
//!
//! Operations a backend provides (all lane-wise and constant time):
//!
//! * `from_lanes(&[Fe; 4]) -> F4`, `lane0(&F4) -> Fe`, `lane1(&F4) -> Fe`;
//! * `add` (not carried), `sub` (`a - b` plus a multiple of `p`, not
//!   carried; `b` carried), `carry` (any `add`/`sub` output to a carried
//!   element), `mul` (carried inputs, carried output);
//! * `perm::<{ lanes(..) }>` (lane `l` of the result is lane `I_l` of the
//!   input) and `blend::<MASK>` (lane `l` from the second operand when bit
//!   `l` of `MASK` is set);
//! * `cswap(&F4, u64)`: swaps lanes `(0, 1)` with `(2, 3)` when the bit is 1;
//! * `wipe(&mut F4)`: overwrites the state.

/// Lane-index immediate: lane `l` of the result takes input lane `I_l`
/// (the `_mm256_permute4x64_epi64` encoding).
pub(super) const fn lanes(l0: i32, l1: i32, l2: i32, l3: i32) -> i32 {
    l0 | (l1 << 2) | (l2 << 4) | (l3 << 6)
}

// Blend masks: `Bl` takes lane `l` from the second operand.
/// Lane 0 from the second operand (used by the fixed-base comb only).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(super) const B0: i32 = 0b0001;
/// Lane 1 from the second operand.
pub(super) const B1: i32 = 0b0010;
/// Lane 2 from the second operand.
pub(super) const B2: i32 = 0b0100;
/// Lane 3 from the second operand.
pub(super) const B3: i32 = 0b1000;

/// Expands to `fn ladder(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32]`, the
/// ladder on a clamped scalar, with the given target features (if any).
macro_rules! ladder4 {
    ($($features:literal)?) => {
        $(#[target_feature(enable = $features)])?
        fn ladder(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
            use $crate::curve25519::field::Fe;
            use $crate::curve25519::ladder4::{B1, B2, B3, lanes};
            use $crate::zeroize::Zeroize;

            let x1 = Fe::from_bytes(u);
            let x1v = from_lanes(&[x1; 4]);
            let a24 = from_lanes(&[Fe([121_665, 0, 0, 0, 0]); 4]);
            let mut s = from_lanes(&[Fe::ONE, Fe::ZERO, x1, Fe::ONE]);
            let mut swap = 0u64;
            for t in (0..255).rev() {
                let kt = u64::from((k[t >> 3] >> (t & 7)) & 1);
                swap ^= kt;
                s = cswap(&s, swap);
                swap = kt;

                // (A, B, C, D) = (x2 + z2, x2 - z2, x3 + z3, x3 - z3).
                let p = perm::<{ lanes(1, 0, 3, 2) }>(&s);
                let abcd = carry(&blend::<{ B1 | B3 }>(&add(&s, &p), &sub(&p, &s)));
                // M = (DA, CB, AA, BB).
                let m = mul(
                    &perm::<{ lanes(3, 2, 0, 1) }>(&abcd),
                    &perm::<{ lanes(0, 1, 0, 1) }>(&abcd),
                );
                // T = (t0, t1, E, BB) = (DA + CB, CB - DA, AA - BB, BB).
                let q = perm::<{ lanes(1, 0, 3, 2) }>(&m);
                let t = carry(&blend::<B3>(
                    &blend::<{ B1 | B2 }>(&add(&m, &q), &sub(&m, &q)),
                    &m,
                ));
                // N = T * (t0, t1, a24, AA) = (x3, t1^2, a24 E, x2).
                let y2 = blend::<B3>(&blend::<B2>(&t, &a24), &perm::<{ lanes(0, 1, 3, 2) }>(&m));
                let n = mul(&t, &y2);
                // Lane 2 of W: AA + a24 E.
                let w = carry(&add(&n, &m));
                // Z = (x1, E) * (t1^2, AA + a24 E) = (z3, z2).
                let z = mul(
                    &blend::<B1>(&x1v, &perm::<{ lanes(0, 2, 2, 3) }>(&t)),
                    &perm::<{ lanes(1, 2, 2, 3) }>(&blend::<B2>(&n, &w)),
                );
                // S = (x2, z2, x3, z3) = (N[3], Z[1], N[0], Z[0]).
                s = blend::<{ B1 | B3 }>(
                    &perm::<{ lanes(3, 3, 0, 0) }>(&n),
                    &perm::<{ lanes(0, 1, 0, 0) }>(&z),
                );
            }
            s = cswap(&s, swap);
            let mut x2 = lane0(&s);
            let mut z2 = lane1(&s);
            wipe(&mut s);
            let mut r = x2.mul(&z2.invert());
            let out = r.to_bytes();
            for v in [&mut x2, &mut z2, &mut r] {
                v.0.zeroize();
            }
            out
        }
    };
}

pub(super) use ladder4;
