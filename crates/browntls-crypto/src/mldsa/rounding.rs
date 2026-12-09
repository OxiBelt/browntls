//! Rounding (FIPS 204 §7.4, Algorithms 35 to 40): `Power2Round`,
//! `Decompose`, `HighBits`, `LowBits`, `MakeHint` and `UseHint`.
//!
//! Every input is the representative in `[0, q)`. `Decompose` divides by
//! `2 gamma2` with a multiply-shift (the reference implementation's
//! constants), never with `/` or `%`, because during signing its input
//! depends on the secret mask `y` and on `s2`. Its two conditional
//! corrections take their masks from [`sign_mask`], a best-effort value
//! barrier that discourages the compiler from turning them into branches.
//! Only [`use_hint`], which runs during verification on public data,
//! branches.

use super::poly::{D, N, Poly, Q, abs_ge, centre, freeze, norm_ge, sign_mask};

/// `(q - 1) / 88`, the `gamma2` of ML-DSA-44.
pub(crate) const GAMMA2_88: i32 = (Q - 1) / 88;
/// `(q - 1) / 32`, the `gamma2` of ML-DSA-65 and ML-DSA-87.
pub(crate) const GAMMA2_32: i32 = (Q - 1) / 32;

/// `Power2Round(r)` (Algorithm 35): `(r1, r0)` with `r = r1 2^d + r0` and
/// `r0` in `(-2^(d-1), 2^(d-1)]`.
#[inline]
pub(crate) fn power2round(r: i32) -> (i32, i32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    (r1, r - (r1 << D))
}

/// `Decompose(r)` (Algorithm 36) for `gamma2` in `{GAMMA2_88, GAMMA2_32}`:
/// `(r1, r0)` with `r = r1 2 gamma2 + r0 mod q`, `r0` in `(-gamma2, gamma2]`,
/// except that `r - r0 = q - 1` yields `r1 = 0` and `r0 - 1`.
#[inline]
pub(crate) fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    // ceil(r / 128), then a fixed-point multiply that rounds to the nearest
    // multiple of 2 gamma2 / 128 (exact for every r in [0, q)).
    let mut r1 = (r + 127) >> 7;
    if gamma2 == GAMMA2_32 {
        r1 = (r1 * 1025 + (1 << 21)) >> 22;
        // (q - 1) / (2 gamma2) = 16 wraps to 0.
        r1 &= 15;
    } else {
        debug_assert!(gamma2 == GAMMA2_88);
        r1 = (r1 * 11275 + (1 << 23)) >> 24;
        // (q - 1) / (2 gamma2) = 44 wraps to 0.
        r1 ^= sign_mask(43 - r1) & r1;
    }
    let mut r0 = r - r1 * 2 * gamma2;
    // Centre: r0 > (q - 1) / 2 means the wrapped case, r0 - q.
    r0 -= sign_mask((Q - 1) / 2 - r0) & Q;
    (r1, r0)
}

/// `HighBits(r)` (Algorithm 37).
#[inline]
pub(crate) fn high_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).0
}

/// `LowBits(r)` (Algorithm 38). Signing takes `r0` from [`decompose`]
/// directly.
#[cfg(test)]
pub(crate) fn low_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).1
}

/// `MakeHint(z, r)` (Algorithm 39) given `r` and `r + z`, both in `[0, q)`:
/// `1` if their high bits differ, otherwise `0`; branch-free.
#[inline]
pub(crate) fn make_hint(r: i32, r_plus_z: i32, gamma2: i32) -> i32 {
    let diff = high_bits(r, gamma2) ^ high_bits(r_plus_z, gamma2);
    // diff is small and non-negative: (diff | -diff) has its sign bit set
    // iff diff != 0.
    ((diff | diff.wrapping_neg()) >> 31) & 1
}

/// `UseHint(h, r)` (Algorithm 40). Public data only (verification).
#[inline]
pub(crate) fn use_hint(h: bool, r: i32, gamma2: i32) -> i32 {
    let (r1, r0) = decompose(r, gamma2);
    if !h {
        return r1;
    }
    let m = (Q - 1) / (2 * gamma2);
    if r0 > 0 {
        if r1 == m - 1 { 0 } else { r1 + 1 }
    } else if r1 == 0 {
        m - 1
    } else {
        r1 - 1
    }
}

/// `z = centre(z + e)` on every coefficient, then `-1` if any `|z|` is at
/// least `bound`, otherwise `0` ([`norm_ge`]). Inputs: `|z + e|` within the
/// range of [`freeze`]. Branch-free; every coefficient is checked.
pub(crate) fn add_centre_check(z: &mut Poly, e: &Poly, bound: i32) -> i32 {
    for (c, &x) in z.0.iter_mut().zip(e.0.iter()) {
        *c = centre(*c + x);
    }
    norm_ge(z, bound)
}

/// `out = HighBits(w)` coefficient-wise, for `w` in `[0, q)`.
pub(crate) fn high_bits_poly(w: &Poly, out: &mut Poly, gamma2: i32) {
    for (o, &c) in out.0.iter_mut().zip(w.0.iter()) {
        *o = high_bits(c, gamma2);
    }
}

/// One row of the signing checks (FIPS 204 Algorithm 7, lines 21 to 28),
/// with `w` in `[0, q)` and `cs2 = c s2`, `ct0 = c t0` in `(-q, q)`:
///
/// * `ct0` is centred and `||c t0|| >= gamma2` rejects;
/// * `r = freeze(w - c s2)`, and `||LowBits(r)|| >= gamma2 - beta`
///   rejects;
/// * `hints[i] = MakeHint(-c t0, r + c t0)`, as `0` or `1`.
///
/// Returns `(reject, count)`: `reject` is `-1` if a check of this row
/// failed, otherwise `0`; `count` is the number of hints set. Branch-free;
/// every coefficient is processed.
pub(crate) fn hint_row(
    w: &Poly,
    cs2: &Poly,
    ct0: &Poly,
    gamma2: i32,
    beta: i32,
    hints: &mut [u8; N],
) -> (i32, i32) {
    let mut reject = 0i32;
    let mut count = 0i32;
    for i in 0..N {
        let ct0 = centre(ct0.0[i]);
        reject |= abs_ge(ct0, gamma2);
        let a = freeze(w.0[i] - cs2.0[i]);
        reject |= abs_ge(decompose(a, gamma2).1, gamma2 - beta);
        let b = freeze(a + ct0);
        let hint = make_hint(b, a, gamma2);
        // hint is 0 or 1.
        hints[i] = hint as u8;
        count += hint;
    }
    (reject, count)
}

/// `w = UseHint(h, freeze(w))` coefficient-wise, for `w` within the range
/// of [`freeze`] (verification: public data).
pub(crate) fn use_hint_poly(w: &mut Poly, hints: &[u8; N], gamma2: i32) {
    for (c, &h) in w.0.iter_mut().zip(hints.iter()) {
        *c = use_hint(h != 0, freeze(*c), gamma2);
    }
}
