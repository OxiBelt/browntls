//! X25519 Montgomery ladder with AVX2 on four lanes (x86-64).
//!
//! Each 256-bit vector holds four field elements, one per 64-bit lane, in
//! radix 2^25.5 (ten limbs alternating 26 and 25 bits, ten vectors per four
//! elements). The ladder is the shared four-lane one ([`super::ladder4`]);
//! products use `vpmuludq` (32 x 32 -> 64 bits) in the schoolbook form of
//! the ref10 field multiplication: odd-by-odd limb products count twice, and
//! products past `2^255` fold back times 19 through a premultiplied operand.
//!
//! # Limb bounds
//!
//! A *carried* element (the output of [`mul`] or [`carry`]) has limbs below
//! `2^26 + 2^15` (even) and `2^25 + 2^15` (odd), so the premultiplied
//! operands stay below `2^32` as `vpmuludq` requires and each product column
//! below `2^61`. Sums and biased differences of carried elements are always
//! carried before they are multiplied.
//!
//! Every instruction sequence and memory access is independent of the data;
//! the conditional swap is a masked blend. Only entered when [`available`]
//! is true.
#![allow(unsafe_code)]

use core::arch::x86_64::*;

use super::field::{Fe, opaque_mask};
use crate::ct::Choice;

/// Whether the CPU has AVX2.
#[inline]
pub(crate) fn available() -> bool {
    crate::cpu::features().x86_avx2()
}

/// Four field elements, lane `l` of limb vector `i` holding limb `i` of
/// element `l`.
#[derive(Clone, Copy)]
struct F4([__m256i; 10]);

/// Bit width of limb `i`.
const fn width(i: usize) -> i32 {
    if i % 2 == 0 { 26 } else { 25 }
}

/// One carry `h[i] -> h[i + 1]` (times 19 into `h[0]` for `i = 9`).
#[inline]
#[target_feature(enable = "avx2")]
fn carry_one(h: &mut [__m256i; 10], i: usize) {
    let (c, m) = if i % 2 == 0 {
        (
            _mm256_srli_epi64::<26>(h[i]),
            _mm256_set1_epi64x((1 << 26) - 1),
        )
    } else {
        (
            _mm256_srli_epi64::<25>(h[i]),
            _mm256_set1_epi64x((1 << 25) - 1),
        )
    };
    h[i] = _mm256_and_si256(h[i], m);
    if i == 9 {
        // c < 2^37: 19 c by shifts (`vpmuludq` would read only 32 bits).
        let c19 = _mm256_add_epi64(
            _mm256_add_epi64(_mm256_slli_epi64::<4>(c), _mm256_slli_epi64::<1>(c)),
            c,
        );
        h[0] = _mm256_add_epi64(h[0], c19);
    } else {
        h[i + 1] = _mm256_add_epi64(h[i + 1], c);
    }
}

/// Carries limbs below `2^61` into a carried element (the ref10 order: two
/// interleaved chains, then the wrap-around).
#[inline]
#[target_feature(enable = "avx2")]
fn carry_limbs(mut h: [__m256i; 10]) -> F4 {
    for (a, b) in [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8)] {
        carry_one(&mut h, a);
        carry_one(&mut h, b);
    }
    carry_one(&mut h, 9);
    carry_one(&mut h, 0);
    F4(h)
}

#[inline]
#[target_feature(enable = "avx2")]
fn carry(a: &F4) -> F4 {
    carry_limbs(a.0)
}

/// Lane-wise `a + b` (not carried).
#[inline]
#[target_feature(enable = "avx2")]
fn add(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| _mm256_add_epi64(a.0[i], b.0[i])))
}

/// Lane-wise `a - b + 4p` (not carried); `b` must be carried.
#[inline]
#[target_feature(enable = "avx2")]
fn sub(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| {
        let bias = match i {
            0 => (1 << 28) - 76,
            _ => (4i64 << width(i)) - 4,
        };
        _mm256_sub_epi64(_mm256_add_epi64(a.0[i], _mm256_set1_epi64x(bias)), b.0[i])
    }))
}

/// Lane-wise product of carried elements; the result is carried.
#[inline]
#[target_feature(enable = "avx2")]
fn mul(f: &F4, g: &F4) -> F4 {
    let nineteen = _mm256_set1_epi64x(19);
    let g19: [__m256i; 10] = core::array::from_fn(|j| _mm256_mul_epu32(g.0[j], nineteen));
    let f2: [__m256i; 10] = core::array::from_fn(|i| {
        if i % 2 == 1 {
            _mm256_add_epi64(f.0[i], f.0[i])
        } else {
            f.0[i]
        }
    });
    let mut h = [_mm256_setzero_si256(); 10];
    // Fully unrolled: LLVM does not unroll the 100 products on its own.
    macro_rules! row {
        ($i:literal: $($j:literal)*) => {$(
            let a = if $i % 2 == 1 && $j % 2 == 1 { f2[$i] } else { f.0[$i] };
            let b = if $i + $j >= 10 { g19[$j] } else { g.0[$j] };
            h[($i + $j) % 10] = _mm256_add_epi64(h[($i + $j) % 10], _mm256_mul_epu32(a, b));
        )*};
    }
    macro_rules! rows {
        ($($i:literal)*) => {$( row!($i: 0 1 2 3 4 5 6 7 8 9); )*};
    }
    rows!(0 1 2 3 4 5 6 7 8 9);
    carry_limbs(h)
}

/// Lane `l` of the result is lane `I_l` of `a` (see [`super::ladder4`]).
#[inline]
#[target_feature(enable = "avx2")]
fn perm<const IMM: i32>(a: &F4) -> F4 {
    F4(a.0.map(|v| _mm256_permute4x64_epi64::<IMM>(v)))
}

/// Lane `l` from `b` where bit `l` of `MASK` is set, else from `a`.
#[inline]
#[target_feature(enable = "avx2")]
fn blend<const MASK: i32>(a: &F4, b: &F4) -> F4 {
    let bit = |l: i32| -i64::from((MASK >> l) & 1);
    let m = _mm256_set_epi64x(bit(3), bit(2), bit(1), bit(0));
    F4(core::array::from_fn(|i| {
        _mm256_blendv_epi8(a.0[i], b.0[i], m)
    }))
}

/// Swaps lanes `(0, 1)` with `(2, 3)` when `bit` is 1 (masked blend).
#[inline]
#[target_feature(enable = "avx2")]
fn cswap(s: &F4, bit: u64) -> F4 {
    let mask = _mm256_set1_epi64x(opaque_mask(Choice::from_bit(bit)) as i64);
    let swapped = perm::<{ super::ladder4::lanes(2, 3, 0, 1) }>(s);
    F4(core::array::from_fn(|i| {
        _mm256_blendv_epi8(s.0[i], swapped.0[i], mask)
    }))
}

/// Radix 2^51 limbs (below `2^52`) to radix 2^25.5.
fn split(f: &Fe) -> [u64; 10] {
    core::array::from_fn(|i| {
        let l = f.0[i / 2];
        if i % 2 == 0 {
            l & ((1 << 26) - 1)
        } else {
            l >> 26
        }
    })
}

#[inline]
#[target_feature(enable = "avx2")]
fn from_lanes(f: &[Fe; 4]) -> F4 {
    let s = f.map(|e| split(&e));
    F4(core::array::from_fn(|i| {
        _mm256_set_epi64x(
            s[3][i] as i64,
            s[2][i] as i64,
            s[1][i] as i64,
            s[0][i] as i64,
        )
    }))
}

/// Lane `L` as a portable element (radix 2^51 limbs below `2^52`).
#[inline]
#[target_feature(enable = "avx2")]
fn lane<const L: i32>(a: &F4) -> Fe {
    let l: [u64; 10] = a.0.map(|v| _mm256_extract_epi64::<L>(v) as u64);
    Fe(core::array::from_fn(|i| l[2 * i] + (l[2 * i + 1] << 26)))
}

#[inline]
#[target_feature(enable = "avx2")]
fn lane0(a: &F4) -> Fe {
    lane::<0>(a)
}

#[inline]
#[target_feature(enable = "avx2")]
fn lane1(a: &F4) -> Fe {
    lane::<1>(a)
}

#[inline]
#[target_feature(enable = "avx2")]
fn wipe(a: &mut F4) {
    *a = F4([_mm256_setzero_si256(); 10]);
    core::hint::black_box(a);
}

super::ladder4::ladder4!("avx2");

/// X25519 with an already clamped scalar.
///
/// # Panics
///
/// Panics if AVX2 is unavailable (a dispatch bug, never input-driven).
pub(super) fn x25519(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    assert!(available(), "AVX2 backend without CPU support");
    // SAFETY: AVX2 support was verified just above.
    unsafe { ladder(k, u) }
}
