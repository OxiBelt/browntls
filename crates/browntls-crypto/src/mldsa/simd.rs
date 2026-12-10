//! The SIMD backends' arithmetic, written once over a [`Lanes`] type that
//! holds `LANES` signed 32-bit coefficients in one vector register.
//!
//! Each architecture module supplies the lane operations (AVX2 and AVX-512
//! on x86-64, NEON on aarch64) and the two shuffles of the NTT layers whose
//! butterflies lie within one vector, and monomorphises the generic code
//! below inside `#[target_feature]` functions, so that the operations are
//! compiled with the instructions of that backend.
//!
//! Every function computes exactly what its portable counterpart in
//! [`super::poly`] or [`super::rounding`] computes, for the input ranges
//! documented there:
//!
//! * Montgomery multiplication: with `t = a b q^-1 mod 2^32` (the low half
//!   of a product, as the portable code takes it), `a b - t q` is a
//!   multiple of `2^32`, so the difference of the high halves of `a b` and
//!   `t q` is the exact quotient that the portable `(a b - t q) >> 32`
//!   computes ([`Lanes::mont_mul`]).
//! * The NTT runs the same butterflies with the same zetas in the same
//!   layer order as [`super::poly::ntt`] and
//!   [`super::poly::invntt_tomont`]; only the grouping of independent
//!   butterflies into vectors differs, and integer arithmetic does not
//!   depend on it.
//! * Reductions and rounding use the portable formulas, with each
//!   multiplication by a constant either a lane multiplication or the same
//!   value as a sum of shifts, and the conditional corrections as masks
//!   from arithmetic shifts.
//!
//! There is no branch or memory index that depends on a coefficient: masks
//! come from arithmetic shifts and lane comparisons, and the per-row
//! results of signing (reject bit, hint count) are folded with OR and ADD.

use super::poly::{INVNTT_F, N, Poly, Q, QINV, ZETAS};
use super::rounding::{GAMMA2_32, GAMMA2_88};

/// `LANES` signed 32-bit lanes of one vector register. Every value exists
/// only inside a function compiled with the instructions the type needs.
///
/// Implementations must be `#[inline(always)]`, so that the generic code is
/// compiled with the caller's target features.
pub(super) trait Lanes: Copy {
    /// Number of 32-bit lanes.
    const LANES: usize;

    /// Loads `LANES` coefficients from the start of `src`.
    fn load(src: &[i32]) -> Self;
    /// Stores the lanes to the start of `dst`.
    fn store(self, dst: &mut [i32]);
    /// Loads `LANES` bytes from the start of `src`, zero-extended.
    fn load_u8(src: &[u8]) -> Self;
    /// Stores the low byte of each lane to the start of `dst`.
    fn store_u8(self, dst: &mut [u8]);
    /// Every lane `x`.
    fn splat(x: i32) -> Self;
    /// Wrapping lane addition.
    fn add(self, b: Self) -> Self;
    /// Wrapping lane subtraction.
    fn sub(self, b: Self) -> Self;
    /// Low 32 bits of the lane products.
    fn mul_lo(self, b: Self) -> Self;
    /// Bitwise AND.
    fn and(self, b: Self) -> Self;
    /// Bitwise XOR.
    fn xor(self, b: Self) -> Self;
    /// Bitwise OR.
    fn or(self, b: Self) -> Self;
    /// Arithmetic right shift by `S`.
    fn srai<const S: i32>(self) -> Self;
    /// Left shift by `S`.
    fn slli<const S: i32>(self) -> Self;
    /// Lane absolute value (never applied to `i32::MIN`).
    fn abs(self) -> Self;
    /// `-1` in the lanes where `self == b`, otherwise `0`.
    fn cmpeq(self, b: Self) -> Self;
    /// `self b 2^-32 mod q` exactly as [`super::poly::mont_reduce`] of the
    /// product, with `bq = b q^-1 mod 2^32` given.
    fn mont_mul(self, b: Self, bq: Self) -> Self;
    /// [`Lanes::mont_mul`] for `b` and `bq` with all lanes equal (from
    /// [`Lanes::splat`]).
    #[inline(always)]
    fn mont_mul_splat(self, b: Self, bq: Self) -> Self {
        self.mont_mul(b, bq)
    }
    /// [`Lanes::mont_mul`] with `bq` computed from `b`.
    fn mont_mul_var(self, b: Self) -> Self;
    /// The shuffle into butterfly position of the NTT layer `len =
    /// 2^LOG < LANES`: from the consecutive vectors `a` and `b` (a pair of
    /// `2 LANES` coefficients), the lanes at the type's offsets for this
    /// layer (the `offsets` its [`IntraTables`] were built with) and those
    /// `len` above them.
    fn split<const LOG: usize>(a: Self, b: Self) -> (Self, Self);
    /// The inverse of [`Lanes::split`].
    fn join<const LOG: usize>(x: Self, y: Self) -> (Self, Self);
}

/// Per-lane zetas of the layers whose butterflies lie within one vector,
/// for each layer `len = 2^i` (index `i`): entry `m LANES + l` is the zeta
/// of lane `l` of the `m`-th vector pair. `fwd` for the NTT, `inv` (negated)
/// for the inverse; `_q` holds each zeta times `q^-1 mod 2^32`.
pub(super) struct IntraTables {
    fwd: [[i32; 128]; 4],
    fwd_q: [[i32; 128]; 4],
    inv: [[i32; 128]; 4],
    inv_q: [[i32; 128]; 4],
}

/// The [`IntraTables`] of a [`Lanes`] type with `lanes` lanes whose
/// [`Lanes::split`] for layer `2^i` puts the coefficient at offset
/// `offsets[i][l]` of a vector pair in lane `l` of its first result.
pub(super) const fn intra_tables(lanes: usize, offsets: [[u8; 16]; 4]) -> IntraTables {
    let mut t = IntraTables {
        fwd: [[0; 128]; 4],
        fwd_q: [[0; 128]; 4],
        inv: [[0; 128]; 4],
        inv_q: [[0; 128]; 4],
    };
    let mut i = 0;
    while i < 4 {
        let len = 1 << i;
        if len < lanes {
            let mut m = 0;
            while m < N / (2 * lanes) {
                let mut l = 0;
                while l < lanes {
                    let block = (2 * lanes * m + offsets[i][l] as usize) / (2 * len);
                    let f = ZETAS[128 / len + block];
                    let v = -ZETAS[256 / len - 1 - block];
                    t.fwd[i][m * lanes + l] = f;
                    t.fwd_q[i][m * lanes + l] = f.wrapping_mul(QINV);
                    t.inv[i][m * lanes + l] = v;
                    t.inv_q[i][m * lanes + l] = v.wrapping_mul(QINV);
                    l += 1;
                }
                m += 1;
            }
        }
        i += 1;
    }
    t
}

/// Loads a polynomial into `v` (`N / LANES` vectors).
#[inline(always)]
pub(super) fn load<V: Lanes>(p: &Poly, v: &mut [V]) {
    for (x, c) in v.iter_mut().zip(p.0.chunks_exact(V::LANES)) {
        *x = V::load(c);
    }
}

/// Stores `v` (`N / LANES` vectors) to a polynomial.
#[inline(always)]
pub(super) fn store<V: Lanes>(v: &[V], p: &mut Poly) {
    for (x, c) in v.iter().zip(p.0.chunks_exact_mut(V::LANES)) {
        x.store(c);
    }
}

/// One intra-vector layer `len = 2^LOG` of the NTT (`INV = false`) or of
/// the inverse NTT.
#[inline(always)]
fn intra_layer<V: Lanes, const LOG: usize, const INV: bool>(v: &mut [V], t: &IntraTables) {
    let (z, zq) = if INV {
        (&t.inv[LOG], &t.inv_q[LOG])
    } else {
        (&t.fwd[LOG], &t.fwd_q[LOG])
    };
    for (m, pair) in v.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let (x, y) = V::split::<LOG>(pair[0], pair[1]);
        let zv = V::load(&z[m * V::LANES..]);
        let zqv = V::load(&zq[m * V::LANES..]);
        let (a, b) = if INV {
            (x.add(y), x.sub(y).mont_mul(zv, zqv))
        } else {
            let t = y.mont_mul(zv, zqv);
            (x.add(t), x.sub(t))
        };
        let (a, b) = V::join::<LOG>(a, b);
        pair[0] = a;
        pair[1] = b;
    }
}

/// The forward NTT ([`super::poly::ntt`]) on `v` (`N / LANES` vectors).
#[inline(always)]
pub(super) fn ntt<V: Lanes>(v: &mut [V], t: &IntraTables) {
    let lanes = V::LANES;
    let mut len = 128;
    while len >= lanes {
        let step = len / lanes;
        let blocks = 128 / len;
        for b in 0..blocks {
            let z = ZETAS[blocks + b];
            let (zv, zqv) = (V::splat(z), V::splat(z.wrapping_mul(QINV)));
            let (lo, hi) = v[2 * b * step..2 * (b + 1) * step].split_at_mut(step);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = y.mont_mul_splat(zv, zqv);
                *y = x.sub(t);
                *x = x.add(t);
            }
        }
        len >>= 1;
    }
    if lanes > 8 {
        intra_layer::<V, 3, false>(v, t);
    }
    if lanes > 4 {
        intra_layer::<V, 2, false>(v, t);
    }
    intra_layer::<V, 1, false>(v, t);
    intra_layer::<V, 0, false>(v, t);
}

/// The inverse NTT with the Montgomery factor
/// ([`super::poly::invntt_tomont`]) on `v` (`N / LANES` vectors).
#[inline(always)]
pub(super) fn invntt_tomont<V: Lanes>(v: &mut [V], t: &IntraTables) {
    let lanes = V::LANES;
    intra_layer::<V, 0, true>(v, t);
    intra_layer::<V, 1, true>(v, t);
    if lanes > 4 {
        intra_layer::<V, 2, true>(v, t);
    }
    if lanes > 8 {
        intra_layer::<V, 3, true>(v, t);
    }
    let mut len = lanes;
    while len < N {
        let step = len / lanes;
        let blocks = 128 / len;
        for b in 0..blocks {
            let z = -ZETAS[256 / len - 1 - b];
            let (zv, zqv) = (V::splat(z), V::splat(z.wrapping_mul(QINV)));
            let (lo, hi) = v[2 * b * step..2 * (b + 1) * step].split_at_mut(step);
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = *x;
                *x = t.add(*y);
                *y = t.sub(*y).mont_mul_splat(zv, zqv);
            }
        }
        len <<= 1;
    }
    let (f, fq) = (V::splat(INVNTT_F), V::splat(INVNTT_F.wrapping_mul(QINV)));
    for x in v.iter_mut() {
        *x = x.mont_mul_splat(f, fq);
    }
}

/// `out = a * b 2^-32` ([`super::poly::pointwise`]).
#[inline(always)]
pub(super) fn pointwise<V: Lanes>(out: &mut Poly, a: &Poly, b: &Poly) {
    let l = V::LANES;
    for ((o, x), y) in out
        .0
        .chunks_exact_mut(l)
        .zip(a.0.chunks_exact(l))
        .zip(b.0.chunks_exact(l))
    {
        V::load(x).mont_mul_var(V::load(y)).store(o);
    }
}

/// `acc += a * b 2^-32` ([`super::poly::pointwise_acc`]).
#[inline(always)]
pub(super) fn pointwise_acc<V: Lanes>(acc: &mut Poly, a: &Poly, b: &Poly) {
    let l = V::LANES;
    for ((o, x), y) in acc
        .0
        .chunks_exact_mut(l)
        .zip(a.0.chunks_exact(l))
        .zip(b.0.chunks_exact(l))
    {
        let p = V::load(x).mont_mul_var(V::load(y));
        V::load(o).add(p).store(o);
    }
}

/// [`super::poly::reduce32`]: `a - q ((a + 2^22) >> 23)`, with
/// `q = 2^23 - 2^13 + 1` multiplied as shifts.
#[inline(always)]
fn reduce32<V: Lanes>(a: V) -> V {
    let t = a.add(V::splat(1 << 22)).srai::<23>();
    a.sub(t.slli::<23>()).add(t.slli::<13>()).sub(t)
}

/// [`super::poly::caddq`].
#[inline(always)]
fn caddq<V: Lanes>(a: V) -> V {
    a.add(a.srai::<31>().and(V::splat(Q)))
}

/// [`super::poly::freeze`].
#[inline(always)]
fn freeze<V: Lanes>(a: V) -> V {
    caddq(reduce32(a))
}

/// [`super::poly::centre`].
#[inline(always)]
fn centre<V: Lanes>(a: V) -> V {
    let a = freeze(a);
    a.sub(V::splat((Q - 1) / 2).sub(a).srai::<31>().and(V::splat(Q)))
}

/// [`super::poly::abs_ge`]: `-1` in the lanes where `|a| >= bound`.
#[inline(always)]
fn abs_ge<V: Lanes>(a: V, bound: V) -> V {
    bound.sub(V::splat(1)).sub(a.abs()).srai::<31>()
}

/// [`super::rounding::decompose`] for `gamma2 = (q - 1) / 32` (`G32`) or
/// `(q - 1) / 88`.
#[inline(always)]
fn decompose<V: Lanes, const G32: bool>(r: V) -> (V, V) {
    let r1 = r.add(V::splat(127)).srai::<7>();
    let (r1, r0) = if G32 {
        // r1 * 1025, then r1 * 2 gamma2 = r1 (2^19 - 2^9).
        let r1 = r1
            .slli::<10>()
            .add(r1)
            .add(V::splat(1 << 21))
            .srai::<22>()
            .and(V::splat(15));
        (r1, r.sub(r1.slli::<19>()).add(r1.slli::<9>()))
    } else {
        let r1 = r1
            .mul_lo(V::splat(11275))
            .add(V::splat(1 << 23))
            .srai::<24>();
        let r1 = r1.xor(V::splat(43).sub(r1).srai::<31>().and(r1));
        (r1, r.sub(r1.mul_lo(V::splat(2 * GAMMA2_88))))
    };
    let r0 = r0.sub(V::splat((Q - 1) / 2).sub(r0).srai::<31>().and(V::splat(Q)));
    (r1, r0)
}

/// [`super::rounding::add_centre_check`].
#[inline(always)]
pub(super) fn add_centre_check<V: Lanes>(z: &mut Poly, e: &Poly, bound: i32) -> i32 {
    let l = V::LANES;
    let b = V::splat(bound);
    let mut acc = V::splat(0);
    for (c, x) in z.0.chunks_exact_mut(l).zip(e.0.chunks_exact(l)) {
        let v = centre(V::load(c).add(V::load(x)));
        acc = acc.or(abs_ge(v, b));
        v.store(c);
    }
    let mut lanes = [0i32; 16];
    acc.store(&mut lanes);
    lanes.iter().fold(0, |a, &x| a | x)
}

/// [`super::rounding::high_bits_poly`].
#[inline(always)]
pub(super) fn high_bits<V: Lanes>(w: &Poly, out: &mut Poly, gamma2: i32) {
    let l = V::LANES;
    for (o, c) in out.0.chunks_exact_mut(l).zip(w.0.chunks_exact(l)) {
        let r1 = if gamma2 == GAMMA2_32 {
            decompose::<V, true>(V::load(c)).0
        } else {
            decompose::<V, false>(V::load(c)).0
        };
        r1.store(o);
    }
}

/// [`super::rounding::hint_row`] for one `gamma2` (`G32`).
#[inline(always)]
fn hint_row_g<V: Lanes, const G32: bool>(
    w: &Poly,
    cs2: &Poly,
    ct0: &Poly,
    gamma2: i32,
    beta: i32,
    hints: &mut [u8; N],
) -> (i32, i32) {
    let l = V::LANES;
    let g2 = V::splat(gamma2);
    let low = V::splat(gamma2 - beta);
    let one = V::splat(1);
    let mut reject = V::splat(0);
    let mut count = V::splat(0);
    for (i, h) in hints.chunks_exact_mut(l).enumerate() {
        let ct0 = centre(V::load(&ct0.0[i * l..]));
        reject = reject.or(abs_ge(ct0, g2));
        let a = freeze(V::load(&w.0[i * l..]).sub(V::load(&cs2.0[i * l..])));
        let (a1, a0) = decompose::<V, G32>(a);
        reject = reject.or(abs_ge(a0, low));
        let b1 = decompose::<V, G32>(freeze(a.add(ct0))).0;
        // 1 where the high bits differ.
        let hint = one.sub(a1.cmpeq(b1).and(one));
        count = count.add(hint);
        hint.store_u8(h);
    }
    let mut r = [0i32; 16];
    let mut c = [0i32; 16];
    reject.store(&mut r);
    count.store(&mut c);
    (r[..l].iter().fold(0, |a, &x| a | x), c[..l].iter().sum())
}

/// [`super::rounding::hint_row`].
#[inline(always)]
pub(super) fn hint_row<V: Lanes>(
    w: &Poly,
    cs2: &Poly,
    ct0: &Poly,
    gamma2: i32,
    beta: i32,
    hints: &mut [u8; N],
) -> (i32, i32) {
    if gamma2 == GAMMA2_32 {
        hint_row_g::<V, true>(w, cs2, ct0, gamma2, beta, hints)
    } else {
        hint_row_g::<V, false>(w, cs2, ct0, gamma2, beta, hints)
    }
}

/// [`super::rounding::use_hint_poly`] for one `gamma2` (`G32`); public
/// data.
#[inline(always)]
fn use_hint_g<V: Lanes, const G32: bool>(w: &mut Poly, hints: &[u8; N]) {
    let l = V::LANES;
    let m = V::splat(if G32 { 16 } else { 44 });
    let m1 = V::splat(if G32 { 15 } else { 43 });
    let zero = V::splat(0);
    for (c, h) in w.0.chunks_exact_mut(l).zip(hints.chunks_exact(l)) {
        let (r1, r0) = decompose::<V, G32>(freeze(V::load(c)));
        // +1 where r0 > 0, otherwise -1; 0 without a hint.
        let pos = zero.sub(r0).srai::<31>();
        let delta = pos.and(V::splat(2)).sub(V::splat(1));
        let no_hint = V::load_u8(h).cmpeq(zero);
        let delta = delta.and(no_hint.xor(V::splat(-1)));
        let x = r1.add(delta);
        let x = x.add(x.srai::<31>().and(m));
        let x = x.sub(m1.sub(x).srai::<31>().and(m));
        x.store(c);
    }
}

/// [`super::rounding::use_hint_poly`] (public data).
#[inline(always)]
pub(super) fn use_hint<V: Lanes>(w: &mut Poly, hints: &[u8; N], gamma2: i32) {
    if gamma2 == GAMMA2_32 {
        use_hint_g::<V, true>(w, hints);
    } else {
        use_hint_g::<V, false>(w, hints);
    }
}

/// [`super::poly::reduce`].
#[inline(always)]
pub(super) fn reduce<V: Lanes>(p: &mut Poly) {
    for c in p.0.chunks_exact_mut(V::LANES) {
        reduce32(V::load(c)).store(c);
    }
}

/// [`super::poly::freeze_poly`].
#[inline(always)]
pub(super) fn freeze_poly<V: Lanes>(p: &mut Poly) {
    for c in p.0.chunks_exact_mut(V::LANES) {
        freeze(V::load(c)).store(c);
    }
}

/// Lane indices `0..16`.
const IOTA: [i32; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// The swap step of `SampleInBall` ([`super::sample::sample_in_ball`]):
/// `c_i <- c_j`, then `c_j <- sign`, reading and writing every coefficient
/// through lane masks that compare the positions with `j`.
///
/// One pass reads the old `c_j` and writes the sign at `j`; then `c_i`,
/// which is still zero unless `j = i` (positions from `i` on are zero
/// before step `i`, and only position `j` was written), becomes `c_i | c_j`:
/// the old `c_j` if `j < i`, and the sign if `j = i` (old `c_j = 0`).
#[inline(always)]
fn ball_swap<V: Lanes>(c: &mut Poly, i: usize, j: i32, sign: i32) {
    let l = V::LANES;
    let jv = V::splat(j);
    let sv = V::splat(sign);
    let step = V::splat(l as i32);
    let mut idx = V::load(&IOTA);
    let mut acc = V::splat(0);
    for x in c.0.chunks_exact_mut(l) {
        let v = V::load(x);
        let m = idx.cmpeq(jv);
        acc = acc.or(v.and(m));
        // v ^ ((v ^ sign) & m): sign where m is set.
        v.xor(v.xor(sv).and(m)).store(x);
        idx = idx.add(step);
    }
    let mut lanes = [0i32; 16];
    acc.store(&mut lanes);
    c.0[i] |= lanes.iter().fold(0, |a, &x| a | x);
}

/// [`super::sample::sample_in_ball`] with the vector swap.
#[inline(always)]
pub(super) fn sample_in_ball<V: Lanes>(ctilde: &[u8], tau: usize, c: &mut Poly) {
    super::sample::sample_in_ball_with(ctilde, tau, c, ball_swap::<V>);
}
