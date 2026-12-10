//! X25519 with AVX-512 IFMA on four lanes (x86-64).
//!
//! Each 256-bit vector holds four field elements, one per 64-bit lane, in
//! radix 2^51 (five vectors per four elements). The variable-base ladder is
//! the shared four-lane one ([`super::ladder4`]); the fixed-base comb of
//! public-key generation runs its mixed additions as two four-way
//! multiplications each ([`add_affine`]).
//!
//! A product is formed with `vpmadd52luq`/`vpmadd52huq`: the low halves of
//! the 25 limb products land at weight `2^(51 (i + j))` and the high halves
//! at `2^(51 (i + j) + 52)`, twice the next radix position. The upper five
//! positions fold back times 19 and one parallel carry pass follows.
//!
//! # Limb bounds
//!
//! IFMA reads only the low 52 bits of each input limb, so every
//! multiplication operand must have limbs below `2^52`. A *carried* element
//! (the output of [`mul`] or [`carry`]) has limbs below `2^51 + 2^16`.
//! Sums and biased differences of carried elements have limbs below `2^54`
//! and are always carried before they are multiplied; the column sums of a
//! product stay below `2^62`. Portable elements entering the vectors are
//! reduced (limbs below `2^51 + 2^13`).
//!
//! Every instruction sequence and memory access is independent of the data;
//! the conditional swap is a masked blend. Only entered when [`available`]
//! is true.
#![allow(unsafe_code)]

use core::arch::x86_64::*;

use super::edwards::{AffineNiels, EdwardsPoint, base_digits, select};
use super::field::{Fe, opaque_mask};
use crate::ct::Choice;
use crate::zeroize::Zeroize;

/// Whether the CPU has AVX-512 (F, VL) and IFMA.
#[inline]
pub(crate) fn available() -> bool {
    let f = crate::cpu::features();
    f.x86_avx512() && f.x86_avx512_ifma()
}

/// Four field elements, lane `l` of limb vector `i` holding limb `i` of
/// element `l`.
#[derive(Clone, Copy)]
struct F4([__m256i; 5]);

const MASK51: i64 = (1 << 51) - 1;

/// `x * 19` on each lane (no overflow for `x < 2^59`).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn times19(x: __m256i) -> __m256i {
    _mm256_add_epi64(
        _mm256_add_epi64(_mm256_slli_epi64::<4>(x), _mm256_slli_epi64::<1>(x)),
        x,
    )
}

/// One parallel carry pass: limbs below `2^62` in, carried limbs out.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn carry_limbs(z: [__m256i; 5]) -> F4 {
    let m = _mm256_set1_epi64x(MASK51);
    let c = z.map(|v| _mm256_srli_epi64::<51>(v));
    let l = z.map(|v| _mm256_and_si256(v, m));
    F4([
        _mm256_add_epi64(l[0], times19(c[4])),
        _mm256_add_epi64(l[1], c[0]),
        _mm256_add_epi64(l[2], c[1]),
        _mm256_add_epi64(l[3], c[2]),
        _mm256_add_epi64(l[4], c[3]),
    ])
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn carry(a: &F4) -> F4 {
    carry_limbs(a.0)
}

/// Lane-wise `a + b` (not carried).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn add(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| _mm256_add_epi64(a.0[i], b.0[i])))
}

/// Lane-wise `a - b + 4p` (not carried); `b` must be carried.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn sub(a: &F4, b: &F4) -> F4 {
    // 4p in radix 2^51: (2^53 - 76, 2^53 - 4, 2^53 - 4, 2^53 - 4, 2^53 - 4).
    let b0 = _mm256_set1_epi64x((1 << 53) - 76);
    let bi = _mm256_set1_epi64x((1 << 53) - 4);
    F4(core::array::from_fn(|i| {
        let bias = if i == 0 { b0 } else { bi };
        _mm256_sub_epi64(_mm256_add_epi64(a.0[i], bias), b.0[i])
    }))
}

/// Lane-wise product of carried elements; the result is carried.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn mul(a: &F4, b: &F4) -> F4 {
    let z = _mm256_setzero_si256();
    let mut lo = [z; 9];
    let mut hi = [z; 9];
    for i in 0..5 {
        for j in 0..5 {
            lo[i + j] = _mm256_madd52lo_epu64(lo[i + j], a.0[i], b.0[j]);
            hi[i + j] = _mm256_madd52hi_epu64(hi[i + j], a.0[i], b.0[j]);
        }
    }
    // Column k is lo[k] + 2 hi[k - 1]; columns 5..9 fold back times 19.
    // Each lo/hi sum is below 5 * 2^52, a column below 2^57 and a folded
    // column below 2^62.
    let col = |k: usize| -> __m256i {
        let l = if k < 9 { lo[k] } else { z };
        let h = if k > 0 {
            _mm256_slli_epi64::<1>(hi[k - 1])
        } else {
            z
        };
        _mm256_add_epi64(l, h)
    };
    carry_limbs(core::array::from_fn(|k| {
        _mm256_add_epi64(col(k), times19(col(k + 5)))
    }))
}

/// Lane `l` of the result is lane `I_l` of `a` (see [`super::ladder4`]).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn perm<const IMM: i32>(a: &F4) -> F4 {
    F4(a.0.map(|v| _mm256_permute4x64_epi64::<IMM>(v)))
}

/// Lane `l` from `b` where bit `l` of `MASK` is set, else from `a`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn blend<const MASK: i32>(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| {
        _mm256_mask_blend_epi64(MASK as __mmask8, a.0[i], b.0[i])
    }))
}

/// Swaps lanes `(0, 1)` with `(2, 3)` when `bit` is 1 (masked blend).
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn cswap(s: &F4, bit: u64) -> F4 {
    let mask = _mm256_set1_epi64x(opaque_mask(Choice::from_bit(bit)) as i64);
    let swapped = perm::<{ super::ladder4::lanes(2, 3, 0, 1) }>(s);
    F4(core::array::from_fn(|i| {
        _mm256_blendv_epi8(s.0[i], swapped.0[i], mask)
    }))
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn from_lanes(f: &[Fe; 4]) -> F4 {
    F4(core::array::from_fn(|i| {
        _mm256_set_epi64x(
            f[3].0[i] as i64,
            f[2].0[i] as i64,
            f[1].0[i] as i64,
            f[0].0[i] as i64,
        )
    }))
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn lane<const L: i32>(a: &F4) -> Fe {
    Fe(a.0.map(|v| _mm256_extract_epi64::<L>(v) as u64))
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn lane0(a: &F4) -> Fe {
    lane::<0>(a)
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn lane1(a: &F4) -> Fe {
    lane::<1>(a)
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn to_lanes(a: &F4) -> [Fe; 4] {
    [lane::<0>(a), lane::<1>(a), lane::<2>(a), lane::<3>(a)]
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn wipe(a: &mut F4) {
    *a = F4([_mm256_setzero_si256(); 5]);
    core::hint::black_box(a);
}

super::ladder4::ladder4!("avx2,avx512f,avx512vl,avx512ifma");

// ---------------------------------------------------------------------------
// Fixed-base multiplication (public keys).
// ---------------------------------------------------------------------------

/// Mixed addition `P + Q` of an extended point `P = (X, Y, Z, T)` (one
/// coordinate per lane, carried) and a table point in Niels form, as two
/// four-way multiplications (Hisil–Wong–Carter–Dawson 2008, `a = -1`):
///
/// 1. `(Y - X, Y + X, T, 2Z) * (y - x, y + x, 2dxy, 1) = (A, B, C, D)`,
/// 2. `(E, G, F, E) * (F, H, G, H) = (X3, Y3, Z3, T3)` with `E = B - A`,
///    `F = D - C`, `G = D + C` and `H = B + A`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn add_affine(p: &F4, q: &AffineNiels) -> F4 {
    use super::ladder4::{B0, B1, B2, lanes};
    let yy = perm::<{ lanes(1, 1, 3, 2) }>(p);
    let xx = perm::<{ lanes(0, 0, 3, 2) }>(p);
    let u = carry(&blend::<B0>(
        &blend::<B2>(&add(&yy, &xx), &yy),
        &sub(&yy, &xx),
    ));
    let q = from_lanes(&[q.y_minus_x, q.y_plus_x, q.xy2d, Fe::ONE]);
    let r = mul(&u, &q);
    let r1 = perm::<{ lanes(1, 3, 3, 1) }>(&r);
    let r2 = perm::<{ lanes(0, 2, 2, 0) }>(&r);
    // (H, G, G, H) and (E, F, F, E).
    let hg = add(&r1, &r2);
    let ef = sub(&r1, &r2);
    let m1 = carry(&blend::<B1>(&ef, &hg));
    let m2 = carry(&blend::<B0>(
        &perm::<{ lanes(0, 0, 1, 3) }>(&hg),
        &perm::<{ lanes(1, 1, 1, 1) }>(&ef),
    ));
    mul(&m1, &m2)
}

/// `x25519(k, 9)` for a clamped scalar: the fixed-base comb of
/// [`EdwardsPoint::mul_base`] with four-way mixed additions, then
/// `u = (Z + Y) / (Z - Y)`.
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn base(k: &[u8; 32]) -> [u8; 32] {
    let mut e = base_digits(k);
    let mut p = from_lanes(&EdwardsPoint::IDENTITY.coords());
    for i in (1..64).step_by(2) {
        p = add_affine(&p, &select(i / 2, e[i] as i8));
    }
    let mut c = to_lanes(&p);
    let mut h = EdwardsPoint::from_coords(&c).mul_by_16();
    c = h.coords();
    p = from_lanes(&c);
    for i in (0..64).step_by(2) {
        p = add_affine(&p, &select(i / 2, e[i] as i8));
    }
    h = EdwardsPoint::from_coords(&to_lanes(&p));
    let out = h.to_montgomery_u();
    e.zeroize();
    for f in c.iter_mut() {
        f.0.zeroize();
    }
    wipe(&mut p);
    h = EdwardsPoint::IDENTITY;
    core::hint::black_box(&h);
    out
}

/// `x25519(k, 9)` with an already clamped scalar.
///
/// # Panics
///
/// Panics if AVX-512 IFMA is unavailable (a dispatch bug, never
/// input-driven).
pub(super) fn x25519_base(k: &[u8; 32]) -> [u8; 32] {
    assert!(available(), "AVX-512 IFMA backend without CPU support");
    // SAFETY: AVX-512 F/VL and IFMA support was verified just above (AVX2 is
    // implied by AVX-512 F).
    unsafe { base(k) }
}

/// X25519 with an already clamped scalar.
///
/// # Panics
///
/// Panics if AVX-512 IFMA is unavailable (a dispatch bug, never
/// input-driven).
pub(super) fn x25519(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    assert!(available(), "AVX-512 IFMA backend without CPU support");
    // SAFETY: AVX-512 F/VL and IFMA support was verified just above (AVX2 is
    // implied by AVX-512 F).
    unsafe { ladder(k, u) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The largest limb of a carried element.
    const MAX: u64 = (1 << 51) + (1 << 16) - 1;

    /// Carried-bound elements: extremes, then pseudo-random limbs.
    fn inputs() -> [[Fe; 4]; 6] {
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st % (MAX + 1)
        };
        let max = Fe([MAX; 5]);
        let mut v = [[max, Fe::ZERO, Fe::ONE, max]; 6];
        for set in v.iter_mut().skip(1) {
            for e in set.iter_mut() {
                *e = Fe(core::array::from_fn(|_| next()));
            }
        }
        v
    }

    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
    fn check(got: &F4, want: [Fe; 4]) {
        for (g, w) in to_lanes(got).iter().zip(want) {
            assert_eq!(g.to_bytes(), w.to_bytes());
        }
    }

    /// Products, sums and differences of `a` and `b` (one element per lane)
    /// against the portable field arithmetic.
    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
    fn check_pair(a: &[Fe; 4], b: &[Fe; 4]) {
        let (x, y) = (from_lanes(a), from_lanes(b));
        let m = mul(&x, &y);
        check(&m, core::array::from_fn(|l| a[l].mul(&b[l])));
        // Products feed products directly.
        check(
            &mul(&m, &m),
            core::array::from_fn(|l| a[l].mul(&b[l]).square()),
        );
        let s = carry(&add(&x, &y));
        check(&s, core::array::from_fn(|l| a[l].add(&b[l])));
        check(
            &carry(&sub(&x, &y)),
            core::array::from_fn(|l| a[l].sub(&b[l])),
        );
        // A carried sum is a valid multiplication operand.
        check(
            &mul(&s, &s),
            core::array::from_fn(|l| a[l].add(&b[l]).square()),
        );
    }

    /// Products, sums and differences at the limb bounds agree with the
    /// portable field arithmetic.
    #[test]
    fn field_ops_match_portable_at_bounds() {
        if !available() {
            return;
        }
        let v = inputs();
        for a in &v {
            for b in &v {
                // SAFETY: AVX-512 IFMA support was checked above.
                unsafe { check_pair(a, b) };
            }
        }
    }
}
