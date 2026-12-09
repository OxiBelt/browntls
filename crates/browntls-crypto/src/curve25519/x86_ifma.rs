//! X25519 Montgomery ladder with AVX-512 IFMA on four lanes (x86-64).
//!
//! Each 256-bit vector holds four field elements, one per 64-bit lane, in
//! radix 2^51 (five vectors per four elements). A ladder step runs as three
//! four-way multiplications:
//!
//! 1. `(D, C, A, B) * (A, B, A, B) = (DA, CB, AA, BB)`,
//! 2. `(t0, t1, E, BB) * (t0, t1, a24, AA) = (t0^2, t1^2, a24 E, AA BB)`
//!    with `t0 = DA + CB`, `t1 = CB - DA` and `E = AA - BB`,
//! 3. `(x1, E) * (t1^2, AA + a24 E) = (z3, z2)` (two lanes idle),
//!
//! with lane permutations and blends between them (RFC 7748 §5).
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
//! product stay below `2^62`.
//!
//! Every instruction sequence and memory access is independent of the data;
//! the conditional swap is a masked blend. Only entered when [`available`]
//! is true.
#![allow(unsafe_code)]

use core::arch::x86_64::*;

use super::field::{Fe, opaque_mask};
use crate::ct::Choice;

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
fn lane0(a: &F4) -> Fe {
    Fe(a.0.map(|v| _mm256_extract_epi64::<0>(v) as u64))
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn lane1(a: &F4) -> Fe {
    Fe(a.0.map(|v| _mm256_extract_epi64::<1>(v) as u64))
}

#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl,avx512ifma")]
fn wipe(a: &mut F4) {
    *a = F4([_mm256_setzero_si256(); 5]);
    core::hint::black_box(a);
}

super::ladder4::ladder4!("avx2,avx512f,avx512vl,avx512ifma");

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
