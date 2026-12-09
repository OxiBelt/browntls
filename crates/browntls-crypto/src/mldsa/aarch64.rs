//! aarch64 Advanced SIMD (NEON) backend: [`Lanes`] on 4 x i32 lanes.
//!
//! Montgomery multiplication is `(sqdmulh(a, b) - sqdmulh(a b q^-1, q)) / 2`
//! (`SHSUB`): `sqdmulh` yields `floor(2 a b / 2^32)`, and since `a b - t q`
//! is a multiple of `2^32` the two doubled high halves differ by exactly
//! twice the portable result, which the halving subtraction recovers
//! (`sqdmulh` saturates only when both operands are `i32::MIN`, which no
//! coefficient, zeta or `q` is). The intra-vector NTT layers use `TRN1`/
//! `TRN2` on 64-bit and 32-bit elements. The uniform rejection filter of
//! `ExpandA` stays scalar.
//!
//! The module is compiled only when NEON is enabled at build time (it is part
//! of every aarch64 Linux/macOS target).
#![allow(unsafe_code)]

use core::arch::aarch64::*;

use super::poly::{N, Poly, Q, QINV};
use super::simd::{self, IntraTables, Lanes, intra_tables};

// SAFETY (every `unsafe` block in the `Lanes` impl below): `Neon` values
// only exist inside the `#[target_feature(enable = "neon")]` functions of
// this module, which is compiled only with NEON enabled and only reached
// through an `Engine` for `Backend::Neon` (NEON detected). Loads and
// stores go through slices of at least the accessed length, sliced first
// (which panics otherwise); the element loads have no alignment
// requirement beyond that of `i32`.

/// Four 32-bit lanes in a Q register.
#[derive(Clone, Copy)]
struct Neon(int32x4_t);

/// Split order: layer `len = 2` takes the low 64-bit halves, `len = 1` the
/// even lanes.
const NEON_OFFSETS: [[u8; 16]; 4] = [
    [0, 4, 2, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 1, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0; 16],
    [0; 16],
];

static NEON_TABLES: IntraTables = intra_tables(4, NEON_OFFSETS);

#[inline]
#[target_feature(enable = "neon")]
fn load_u8_neon(src: &[u8]) -> int32x4_t {
    let w = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
    let h = vget_low_u16(vmovl_u8(vcreate_u8(u64::from(w))));
    vreinterpretq_s32_u32(vmovl_u16(h))
}

/// The narrowing keeps the low bits, which hold the stored 0 or 1.
#[inline]
#[target_feature(enable = "neon")]
fn store_u8_neon(v: int32x4_t, dst: &mut [u8]) {
    let h = vmovn_s32(v);
    let b = vmovn_u16(vreinterpretq_u16_s16(vcombine_s16(h, h)));
    let w = vget_lane_u32::<0>(vreinterpret_u32_u8(b));
    dst[..4].copy_from_slice(&w.to_le_bytes());
}

#[inline]
#[target_feature(enable = "neon")]
fn cmpeq_neon(a: int32x4_t, b: int32x4_t) -> int32x4_t {
    vreinterpretq_s32_u32(vceqq_s32(a, b))
}

#[inline]
#[target_feature(enable = "neon")]
fn mont_mul_neon(a: int32x4_t, b: int32x4_t, bq: int32x4_t) -> int32x4_t {
    let hi = vqdmulhq_s32(a, b);
    let t = vmulq_s32(a, bq);
    let c = vqdmulhq_s32(t, vdupq_n_s32(Q));
    vhsubq_s32(hi, c)
}

#[inline]
#[target_feature(enable = "neon")]
fn mont_mul_var_neon(a: int32x4_t, b: int32x4_t) -> int32x4_t {
    mont_mul_neon(a, b, vmulq_s32(b, vdupq_n_s32(QINV)))
}

#[inline]
#[target_feature(enable = "neon")]
fn split_neon<const LOG: usize>(a: int32x4_t, b: int32x4_t) -> (int32x4_t, int32x4_t) {
    if LOG == 1 {
        let (a, b) = (vreinterpretq_s64_s32(a), vreinterpretq_s64_s32(b));
        (
            vreinterpretq_s32_s64(vtrn1q_s64(a, b)),
            vreinterpretq_s32_s64(vtrn2q_s64(a, b)),
        )
    } else {
        (vtrn1q_s32(a, b), vtrn2q_s32(a, b))
    }
}

impl Lanes for Neon {
    const LANES: usize = 4;

    #[inline(always)]
    fn load(src: &[i32]) -> Self {
        let s = &src[..4];
        // SAFETY: see the module comment; 4 `i32`s.
        Self(unsafe { vld1q_s32(s.as_ptr()) })
    }
    #[inline(always)]
    fn store(self, dst: &mut [i32]) {
        let d = &mut dst[..4];
        // SAFETY: see the module comment; 4 `i32`s.
        unsafe { vst1q_s32(d.as_mut_ptr(), self.0) }
    }
    #[inline(always)]
    fn load_u8(src: &[u8]) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { load_u8_neon(src) })
    }
    #[inline(always)]
    fn store_u8(self, dst: &mut [u8]) {
        // SAFETY: see the module comment.
        unsafe { store_u8_neon(self.0, dst) }
    }
    #[inline(always)]
    fn splat(x: i32) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { vdupq_n_s32(x) })
    }
    #[inline(always)]
    fn add(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { vaddq_s32(self.0, b.0) })
    }
    #[inline(always)]
    fn sub(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { vsubq_s32(self.0, b.0) })
    }
    #[inline(always)]
    fn mul_lo(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { vmulq_s32(self.0, b.0) })
    }
    #[inline(always)]
    fn and(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { vandq_s32(self.0, b.0) })
    }
    #[inline(always)]
    fn xor(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { veorq_s32(self.0, b.0) })
    }
    #[inline(always)]
    fn or(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { vorrq_s32(self.0, b.0) })
    }
    #[inline(always)]
    fn srai<const S: i32>(self) -> Self {
        // SAFETY: see the module comment; every use has 1 <= S <= 31.
        Self(unsafe { vshrq_n_s32::<S>(self.0) })
    }
    #[inline(always)]
    fn slli<const S: i32>(self) -> Self {
        // SAFETY: see the module comment; every use has 0 <= S <= 31.
        Self(unsafe { vshlq_n_s32::<S>(self.0) })
    }
    #[inline(always)]
    fn abs(self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { vabsq_s32(self.0) })
    }
    #[inline(always)]
    fn cmpeq(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { cmpeq_neon(self.0, b.0) })
    }
    #[inline(always)]
    fn mont_mul(self, b: Self, bq: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { mont_mul_neon(self.0, b.0, bq.0) })
    }
    #[inline(always)]
    fn mont_mul_var(self, b: Self) -> Self {
        // SAFETY: see the module comment.
        Self(unsafe { mont_mul_var_neon(self.0, b.0) })
    }
    #[inline(always)]
    fn split<const LOG: usize>(a: Self, b: Self) -> (Self, Self) {
        // SAFETY: see the module comment.
        let (x, y) = unsafe { split_neon::<LOG>(a.0, b.0) };
        (Self(x), Self(y))
    }
    #[inline(always)]
    fn join<const LOG: usize>(x: Self, y: Self) -> (Self, Self) {
        // Each split shuffle is its own inverse on the pair.
        Self::split::<LOG>(x, y)
    }
}

#[target_feature(enable = "neon")]
fn ntt_neon(p: &mut Poly) {
    let mut v = [Neon::splat(0); 64];
    simd::load(p, &mut v);
    simd::ntt(&mut v, &NEON_TABLES);
    simd::store(&v, p);
    // The copy may hold a secret polynomial.
    crate::zeroize::zeroize_with(&mut v, Neon::splat(0));
}

#[target_feature(enable = "neon")]
fn invntt_neon(p: &mut Poly) {
    let mut v = [Neon::splat(0); 64];
    simd::load(p, &mut v);
    simd::invntt_tomont(&mut v, &NEON_TABLES);
    simd::store(&v, p);
    // The copy may hold a secret polynomial.
    crate::zeroize::zeroize_with(&mut v, Neon::splat(0));
}

#[target_feature(enable = "neon")]
fn pointwise_neon(out: &mut Poly, a: &Poly, b: &Poly) {
    simd::pointwise::<Neon>(out, a, b);
}

#[target_feature(enable = "neon")]
fn pointwise_acc_neon(acc: &mut Poly, a: &Poly, b: &Poly) {
    simd::pointwise_acc::<Neon>(acc, a, b);
}

#[target_feature(enable = "neon")]
fn reduce_neon(p: &mut Poly) {
    simd::reduce::<Neon>(p);
}

#[target_feature(enable = "neon")]
fn freeze_neon(p: &mut Poly) {
    simd::freeze_poly::<Neon>(p);
}

#[target_feature(enable = "neon")]
fn add_centre_check_neon(z: &mut Poly, e: &Poly, bound: i32) -> i32 {
    simd::add_centre_check::<Neon>(z, e, bound)
}

#[target_feature(enable = "neon")]
fn high_bits_neon(w: &Poly, out: &mut Poly, gamma2: i32) {
    simd::high_bits::<Neon>(w, out, gamma2);
}

#[target_feature(enable = "neon")]
fn hint_row_neon(
    w: &Poly,
    cs2: &Poly,
    ct0: &Poly,
    gamma2: i32,
    beta: i32,
    hints: &mut [u8; N],
) -> (i32, i32) {
    simd::hint_row::<Neon>(w, cs2, ct0, gamma2, beta, hints)
}

#[target_feature(enable = "neon")]
fn use_hint_neon(w: &mut Poly, hints: &[u8; N], gamma2: i32) {
    simd::use_hint::<Neon>(w, hints, gamma2);
}

#[target_feature(enable = "neon")]
fn sample_in_ball_neon(ctilde: &[u8], tau: usize, c: &mut Poly) {
    simd::sample_in_ball::<Neon>(ctilde, tau, c);
}

/// Safe entry points. Callers hold an `Engine` for `Backend::Neon`, which
/// is only constructed when NEON is available (see `backend::Engine`).
pub(super) mod neon {
    use super::super::poly::{N, Poly};

    macro_rules! entry {
        ($(fn $name:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)? => $imp:ident;)*) => {$(
            pub(in super::super) fn $name($($arg: $ty),*) $(-> $ret)? {
                // SAFETY: this module is compiled only with NEON enabled at
                // build time, and it is only reached through an `Engine` for
                // `Backend::Neon`, which requires NEON to be detected.
                unsafe { super::$imp($($arg),*) }
            }
        )*};
    }

    entry! {
        fn ntt(p: &mut Poly) => ntt_neon;
        fn invntt_tomont(p: &mut Poly) => invntt_neon;
        fn pointwise(out: &mut Poly, a: &Poly, b: &Poly) => pointwise_neon;
        fn pointwise_acc(acc: &mut Poly, a: &Poly, b: &Poly) => pointwise_acc_neon;
        fn reduce(p: &mut Poly) => reduce_neon;
        fn freeze(p: &mut Poly) => freeze_neon;
        fn add_centre_check(z: &mut Poly, e: &Poly, bound: i32) -> i32 => add_centre_check_neon;
        fn high_bits(w: &Poly, out: &mut Poly, gamma2: i32) => high_bits_neon;
        fn hint_row(
            w: &Poly, cs2: &Poly, ct0: &Poly, gamma2: i32, beta: i32, hints: &mut [u8; N]
        ) -> (i32, i32) => hint_row_neon;
        fn use_hint(w: &mut Poly, hints: &[u8; N], gamma2: i32) => use_hint_neon;
        fn sample_in_ball(ctilde: &[u8], tau: usize, c: &mut Poly) => sample_in_ball_neon;
    }

    /// The scalar filter: rejection sampling of public data gains little
    /// from 4-lane compaction.
    pub(in super::super) fn rej_uniform(out: &mut Poly, ctr: usize, buf: &[u8]) -> usize {
        super::super::sample::rej_uniform(out, ctr, buf)
    }
}
