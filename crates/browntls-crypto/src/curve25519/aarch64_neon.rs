//! X25519 Montgomery ladder with Advanced SIMD (NEON) on four lanes
//! (aarch64).
//!
//! Each 128-bit vector holds limb `i` of four field elements, one per 32-bit
//! lane, in radix 2^25.5 (ten limbs alternating 26 and 25 bits). The ladder
//! is the shared four-lane one ([`super::ladder4`]); products use
//! `umlal`/`umlal2` (32 x 32 -> 64 bits, two lanes each) in the schoolbook
//! form of the ref10 field multiplication, carried in 64-bit lanes and
//! narrowed back.
//!
//! # Limb bounds
//!
//! A *carried* element has limbs below `2^26 + 2^15` (even) and
//! `2^25 + 2^15` (odd); premultiplied operands stay below `2^32` and product
//! columns below `2^61`. Sums and biased differences of carried elements
//! (below `2^29`) are carried in 32-bit lanes before they are multiplied.
//!
//! Every instruction sequence and memory access is independent of the data;
//! the conditional swap is a bitwise select.
#![allow(unsafe_code)]

use core::arch::aarch64::*;

use super::field::{Fe, opaque_mask};
use crate::ct::Choice;

/// Whether the CPU has Advanced SIMD.
#[inline]
pub(crate) fn available() -> bool {
    crate::cpu::features().arm_neon()
}

#[derive(Clone, Copy)]
struct F4([uint32x4_t; 10]);

const fn width(i: usize) -> i32 {
    if i % 2 == 0 { 26 } else { 25 }
}

/// Carries 32-bit limbs below `2^31` (ref10 order).
#[inline]
#[target_feature(enable = "neon")]
fn carry(a: &F4) -> F4 {
    let mut h = a.0;
    let one = |h: &mut [uint32x4_t; 10], i: usize| {
        let (c, m) = if i % 2 == 0 {
            (vshrq_n_u32::<26>(h[i]), vdupq_n_u32((1 << 26) - 1))
        } else {
            (vshrq_n_u32::<25>(h[i]), vdupq_n_u32((1 << 25) - 1))
        };
        h[i] = vandq_u32(h[i], m);
        if i == 9 {
            h[0] = vmlaq_n_u32(h[0], c, 19);
        } else {
            h[i + 1] = vaddq_u32(h[i + 1], c);
        }
    };
    for (x, y) in [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8)] {
        one(&mut h, x);
        one(&mut h, y);
    }
    one(&mut h, 9);
    one(&mut h, 0);
    F4(h)
}

#[inline]
#[target_feature(enable = "neon")]
fn add(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| vaddq_u32(a.0[i], b.0[i])))
}

/// `a - b + 4p` (not carried); `b` must be carried.
#[inline]
#[target_feature(enable = "neon")]
fn sub(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| {
        let bias = match i {
            0 => (1u32 << 28) - 76,
            _ => (4u32 << width(i)) - 4,
        };
        vsubq_u32(vaddq_u32(a.0[i], vdupq_n_u32(bias)), b.0[i])
    }))
}

/// One 64-bit carry `h[i] -> h[i + 1]` on a pair of halves.
#[inline]
#[target_feature(enable = "neon")]
fn carry64(h: &mut [[uint64x2_t; 2]; 10], i: usize) {
    for half in 0..2 {
        let (c, m) = if i % 2 == 0 {
            (vshrq_n_u64::<26>(h[i][half]), vdupq_n_u64((1 << 26) - 1))
        } else {
            (vshrq_n_u64::<25>(h[i][half]), vdupq_n_u64((1 << 25) - 1))
        };
        h[i][half] = vandq_u64(h[i][half], m);
        if i == 9 {
            // c < 2^37: 19 c = 16 c + 2 c + c.
            let c19 = vaddq_u64(vaddq_u64(vshlq_n_u64::<4>(c), vshlq_n_u64::<1>(c)), c);
            h[0][half] = vaddq_u64(h[0][half], c19);
        } else {
            h[i + 1][half] = vaddq_u64(h[i + 1][half], c);
        }
    }
}

/// Lane-wise product of carried elements; the result is carried.
#[inline]
#[target_feature(enable = "neon")]
fn mul(f: &F4, g: &F4) -> F4 {
    let g19: [uint32x4_t; 10] = core::array::from_fn(|j| vmulq_n_u32(g.0[j], 19));
    let f2: [uint32x4_t; 10] = core::array::from_fn(|i| {
        if i % 2 == 1 {
            vshlq_n_u32::<1>(f.0[i])
        } else {
            f.0[i]
        }
    });
    let z = vdupq_n_u64(0);
    let mut h = [[z; 2]; 10];
    macro_rules! row {
        ($i:literal: $($j:literal)*) => {$(
            let a = if $i % 2 == 1 && $j % 2 == 1 { f2[$i] } else { f.0[$i] };
            let b = if $i + $j >= 10 { g19[$j] } else { g.0[$j] };
            let k = ($i + $j) % 10;
            h[k][0] = vmlal_u32(h[k][0], vget_low_u32(a), vget_low_u32(b));
            h[k][1] = vmlal_high_u32(h[k][1], a, b);
        )*};
    }
    macro_rules! rows {
        ($($i:literal)*) => {$( row!($i: 0 1 2 3 4 5 6 7 8 9); )*};
    }
    rows!(0 1 2 3 4 5 6 7 8 9);
    for (x, y) in [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8)] {
        carry64(&mut h, x);
        carry64(&mut h, y);
    }
    carry64(&mut h, 9);
    carry64(&mut h, 0);
    F4(h.map(|[lo, hi]| vmovn_high_u64(vmovn_u64(lo), hi)))
}

/// Byte-shuffle table for [`perm`].
const fn perm_table(imm: i32) -> [u8; 16] {
    let mut t = [0u8; 16];
    let mut b = 0;
    while b < 16 {
        let src = ((imm >> (2 * (b / 4))) & 3) as usize;
        t[b] = (4 * src + b % 4) as u8;
        b += 1;
    }
    t
}

/// Lane `l` of the result is lane `I_l` of `a` (see [`super::ladder4`]).
#[inline]
#[target_feature(enable = "neon")]
fn perm<const IMM: i32>(a: &F4) -> F4 {
    let t = const { perm_table(IMM) };
    // SAFETY: `t` is a 16-byte array.
    let idx = unsafe { vld1q_u8(t.as_ptr()) };
    F4(a.0.map(|v| vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), idx))))
}

/// Lane `l` from `b` where bit `l` of `MASK` is set, else from `a`.
#[inline]
#[target_feature(enable = "neon")]
fn blend<const MASK: i32>(a: &F4, b: &F4) -> F4 {
    let m: [u32; 4] = const {
        let mut m = [0u32; 4];
        let mut l = 0;
        while l < 4 {
            m[l] = 0u32.wrapping_sub(((MASK >> l) & 1) as u32);
            l += 1;
        }
        m
    };
    // SAFETY: `m` is a 4-word array.
    let m = unsafe { vld1q_u32(m.as_ptr()) };
    F4(core::array::from_fn(|i| vbslq_u32(m, b.0[i], a.0[i])))
}

/// Swaps lanes `(0, 1)` with `(2, 3)` when `bit` is 1 (bitwise select).
#[inline]
#[target_feature(enable = "neon")]
fn cswap(s: &F4, bit: u64) -> F4 {
    let mask = vdupq_n_u32(opaque_mask(Choice::from_bit(bit)) as u32);
    F4(s.0.map(|v| vbslq_u32(mask, vextq_u32::<2>(v, v), v)))
}

fn split(f: &Fe) -> [u32; 10] {
    core::array::from_fn(|i| {
        let l = f.0[i / 2];
        (if i % 2 == 0 {
            l & ((1 << 26) - 1)
        } else {
            l >> 26
        }) as u32
    })
}

#[inline]
#[target_feature(enable = "neon")]
fn from_lanes(f: &[Fe; 4]) -> F4 {
    let s = f.map(|e| split(&e));
    F4(core::array::from_fn(|i| {
        let w = [s[0][i], s[1][i], s[2][i], s[3][i]];
        // SAFETY: `w` is a 4-word array.
        unsafe { vld1q_u32(w.as_ptr()) }
    }))
}

#[inline]
#[target_feature(enable = "neon")]
fn lane<const L: i32>(a: &F4) -> Fe {
    let l: [u64; 10] = a.0.map(|v| u64::from(vgetq_lane_u32::<L>(v)));
    Fe(core::array::from_fn(|i| l[2 * i] + (l[2 * i + 1] << 26)))
}

#[inline]
#[target_feature(enable = "neon")]
fn lane0(a: &F4) -> Fe {
    lane::<0>(a)
}

#[inline]
#[target_feature(enable = "neon")]
fn lane1(a: &F4) -> Fe {
    lane::<1>(a)
}

#[inline]
#[target_feature(enable = "neon")]
fn wipe(a: &mut F4) {
    *a = F4([vdupq_n_u32(0); 10]);
    core::hint::black_box(a);
}

super::ladder4::ladder4!("neon");

/// X25519 with an already clamped scalar.
///
/// # Panics
///
/// Panics if Advanced SIMD is unavailable (a dispatch bug).
pub(super) fn x25519(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    assert!(available(), "NEON backend without CPU support");
    // SAFETY: Advanced SIMD support was verified just above.
    unsafe { ladder(k, u) }
}
