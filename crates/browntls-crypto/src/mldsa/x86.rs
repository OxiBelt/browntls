//! x86-64 backends: AVX2 (8 x i32 lanes, x86-64-v3) and AVX-512 (16 x i32
//! lanes, x86-64-v4) implementations of [`Lanes`], and the vectorised
//! uniform rejection filter of `ExpandA`.
//!
//! Montgomery multiplication takes the 64-bit products of the even lanes
//! and, after a 64-bit shift, of the odd lanes (`VPMULDQ`); the low half of
//! `a b - t q` is zero, so its high half is the portable result exactly
//! (see [`super::simd`]).
//!
//! The intra-vector NTT layers shuffle a pair of vectors into butterfly
//! position and back: AVX2 with 128-bit lane permutes, 64-bit unpacks and
//! a shift-and-blend, AVX-512 with two-source permutes (`VPERMT2D`) in the
//! canonical lane order.
#![allow(unsafe_code)]

use core::arch::x86_64::*;

use super::poly::{N, Poly, Q, QINV};
use super::simd::{self, IntraTables, Lanes, intra_tables};

// SAFETY (every `unsafe` block in the `Lanes` impls below): `Avx2` values
// only exist inside the `#[target_feature(enable = "avx2")]` functions of
// this module and `Avx512` values inside the
// `#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]` ones,
// which enable the instructions used and are only entered after run-time
// detection of those features (`backend::Engine`). Loads and stores go
// through slices of at least the accessed length, sliced first (which
// panics otherwise); the unaligned forms have no alignment requirement.

/// Eight 32-bit lanes in a YMM register (AVX2).
#[derive(Clone, Copy)]
struct Avx2(__m256i);

/// AVX2 split order: layer `len = 4` takes the low 128-bit halves, `len = 2`
/// the low 64-bit pairs of each half and `len = 1` the even lanes.
const AVX2_OFFSETS: [[u8; 16]; 4] = [
    [0, 8, 2, 10, 4, 12, 6, 14, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 1, 8, 9, 4, 5, 12, 13, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 1, 2, 3, 8, 9, 10, 11, 0, 0, 0, 0, 0, 0, 0, 0],
    [0; 16],
];

static AVX2_TABLES: IntraTables = intra_tables(8, AVX2_OFFSETS);

/// `a b 2^-32` per lane given the even-lane products `even` and the
/// odd-lane products `odd` (64-bit) and the matching `t = a b q^-1` values
/// `te`, `to` (in the low halves).
#[inline]
#[target_feature(enable = "avx2")]
fn mont_finish_avx2(even: __m256i, odd: __m256i, te: __m256i, to: __m256i) -> __m256i {
    let q = _mm256_set1_epi32(Q);
    let re = _mm256_sub_epi64(even, _mm256_mul_epi32(te, q));
    let ro = _mm256_sub_epi64(odd, _mm256_mul_epi32(to, q));
    _mm256_blend_epi32::<0xaa>(_mm256_srli_epi64::<32>(re), ro)
}

#[inline]
#[target_feature(enable = "avx2")]
fn mont_mul_avx2(a: __m256i, b: __m256i, bq: __m256i) -> __m256i {
    let a_odd = _mm256_srli_epi64::<32>(a);
    let even = _mm256_mul_epi32(a, b);
    let odd = _mm256_mul_epi32(a_odd, _mm256_srli_epi64::<32>(b));
    let te = _mm256_mul_epi32(a, bq);
    let to = _mm256_mul_epi32(a_odd, _mm256_srli_epi64::<32>(bq));
    mont_finish_avx2(even, odd, te, to)
}

/// [`mont_mul_avx2`] for `b` and `bq` with equal lanes: `VPMULDQ` reads the
/// low half of each 64-bit lane, which holds the common value.
#[inline]
#[target_feature(enable = "avx2")]
fn mont_mul_splat_avx2(a: __m256i, b: __m256i, bq: __m256i) -> __m256i {
    let a_odd = _mm256_srli_epi64::<32>(a);
    let even = _mm256_mul_epi32(a, b);
    let odd = _mm256_mul_epi32(a_odd, b);
    let te = _mm256_mul_epi32(a, bq);
    let to = _mm256_mul_epi32(a_odd, bq);
    mont_finish_avx2(even, odd, te, to)
}

#[inline]
#[target_feature(enable = "avx2")]
fn mont_mul_var_avx2(a: __m256i, b: __m256i) -> __m256i {
    let qinv = _mm256_set1_epi32(QINV);
    let even = _mm256_mul_epi32(a, b);
    let odd = _mm256_mul_epi32(_mm256_srli_epi64::<32>(a), _mm256_srli_epi64::<32>(b));
    // The low halves of the products times q^-1.
    let te = _mm256_mul_epi32(even, qinv);
    let to = _mm256_mul_epi32(odd, qinv);
    mont_finish_avx2(even, odd, te, to)
}

#[inline]
#[target_feature(enable = "avx2")]
fn split_avx2<const LOG: usize>(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    match LOG {
        2 => (
            _mm256_permute2x128_si256::<0x20>(a, b),
            _mm256_permute2x128_si256::<0x31>(a, b),
        ),
        1 => (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b)),
        _ => (
            _mm256_blend_epi32::<0xaa>(a, _mm256_slli_epi64::<32>(b)),
            _mm256_blend_epi32::<0xaa>(_mm256_srli_epi64::<32>(a), b),
        ),
    }
}

#[inline]
#[target_feature(enable = "avx2")]
fn load_u8_avx2(src: &[u8]) -> __m256i {
    let s = &src[..8];
    // SAFETY: `s` holds 8 bytes.
    let x = unsafe { _mm_loadl_epi64(s.as_ptr().cast()) };
    _mm256_cvtepu8_epi32(x)
}

/// The packs saturate, which keeps bytes 0 and 1 (the only values stored).
#[inline]
#[target_feature(enable = "avx2")]
fn store_u8_avx2(v: __m256i, dst: &mut [u8]) {
    let d = &mut dst[..8];
    let w = _mm_packs_epi32(_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v));
    let b = _mm_packus_epi16(w, w);
    // SAFETY: `d` holds 8 bytes.
    unsafe { _mm_storel_epi64(d.as_mut_ptr().cast(), b) }
}

impl Lanes for Avx2 {
    const LANES: usize = 8;

    #[inline(always)]
    fn load(src: &[i32]) -> Self {
        let s = &src[..8];
        // SAFETY: see the module comment (AVX2); 32 bytes.
        Self(unsafe { _mm256_loadu_si256(s.as_ptr().cast()) })
    }
    #[inline(always)]
    fn store(self, dst: &mut [i32]) {
        let d = &mut dst[..8];
        // SAFETY: see the module comment (AVX2); 32 bytes.
        unsafe { _mm256_storeu_si256(d.as_mut_ptr().cast(), self.0) }
    }
    #[inline(always)]
    fn load_u8(src: &[u8]) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { load_u8_avx2(src) })
    }
    #[inline(always)]
    fn store_u8(self, dst: &mut [u8]) {
        // SAFETY: see the module comment (AVX2).
        unsafe { store_u8_avx2(self.0, dst) }
    }
    #[inline(always)]
    fn splat(x: i32) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_set1_epi32(x) })
    }
    #[inline(always)]
    fn add(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_add_epi32(self.0, b.0) })
    }
    #[inline(always)]
    fn sub(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_sub_epi32(self.0, b.0) })
    }
    #[inline(always)]
    fn mul_lo(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_mullo_epi32(self.0, b.0) })
    }
    #[inline(always)]
    fn and(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_and_si256(self.0, b.0) })
    }
    #[inline(always)]
    fn xor(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_xor_si256(self.0, b.0) })
    }
    #[inline(always)]
    fn or(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_or_si256(self.0, b.0) })
    }
    #[inline(always)]
    fn srai<const S: i32>(self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_srai_epi32::<S>(self.0) })
    }
    #[inline(always)]
    fn slli<const S: i32>(self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_slli_epi32::<S>(self.0) })
    }
    #[inline(always)]
    fn abs(self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_abs_epi32(self.0) })
    }
    #[inline(always)]
    fn cmpeq(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { _mm256_cmpeq_epi32(self.0, b.0) })
    }
    #[inline(always)]
    fn mont_mul(self, b: Self, bq: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { mont_mul_avx2(self.0, b.0, bq.0) })
    }
    #[inline(always)]
    fn mont_mul_splat(self, b: Self, bq: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { mont_mul_splat_avx2(self.0, b.0, bq.0) })
    }
    #[inline(always)]
    fn mont_mul_var(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX2).
        Self(unsafe { mont_mul_var_avx2(self.0, b.0) })
    }
    #[inline(always)]
    fn split<const LOG: usize>(a: Self, b: Self) -> (Self, Self) {
        // SAFETY: see the module comment (AVX2).
        let (x, y) = unsafe { split_avx2::<LOG>(a.0, b.0) };
        (Self(x), Self(y))
    }
    #[inline(always)]
    fn join<const LOG: usize>(x: Self, y: Self) -> (Self, Self) {
        // Each split shuffle is its own inverse on the pair.
        Self::split::<LOG>(x, y)
    }
}

/// Sixteen 32-bit lanes in a ZMM register (AVX-512F/BW/DQ/VL).
#[derive(Clone, Copy)]
struct Avx512(__m512i);

/// The `offsets` of [`intra_tables`] for a split whose first result holds
/// the coefficients of a vector pair with bit `len` clear, in increasing
/// order.
const fn canonical_offsets(lanes: usize) -> [[u8; 16]; 4] {
    let mut o = [[0u8; 16]; 4];
    let mut i = 0;
    while i < 4 {
        let len = 1 << i;
        let mut l = 0;
        while l < lanes {
            o[i][l] = ((l / len) * 2 * len + l % len) as u8;
            l += 1;
        }
        i += 1;
    }
    o
}

const AVX512_OFFSETS: [[u8; 16]; 4] = canonical_offsets(16);

static AVX512_TABLES: IntraTables = intra_tables(16, AVX512_OFFSETS);

/// `VPERMT2D` indices of the shuffles of layer `2^i`: `split_x`/`split_y`
/// gather the butterfly operands from `a || b`, `join_a`/`join_b` return
/// them from `x || y`.
struct Perms {
    split_x: [[i32; 16]; 4],
    split_y: [[i32; 16]; 4],
    join_a: [[i32; 16]; 4],
    join_b: [[i32; 16]; 4],
}

const fn perms() -> Perms {
    let mut p = Perms {
        split_x: [[0; 16]; 4],
        split_y: [[0; 16]; 4],
        join_a: [[0; 16]; 4],
        join_b: [[0; 16]; 4],
    };
    let mut i = 0;
    while i < 4 {
        let len = 1 << i;
        let mut l = 0;
        while l < 16 {
            let off = AVX512_OFFSETS[i][l] as usize;
            p.split_x[i][l] = off as i32;
            p.split_y[i][l] = (off + len) as i32;
            // Coefficient `off` of the pair comes from lane `l` of `x`,
            // `off + len` from lane `l` of `y` (index 16 + l).
            let (dst, src) = (off, l as i32);
            if dst < 16 {
                p.join_a[i][dst] = src;
            } else {
                p.join_b[i][dst - 16] = src;
            }
            let dst = off + len;
            if dst < 16 {
                p.join_a[i][dst] = 16 + src;
            } else {
                p.join_b[i][dst - 16] = 16 + src;
            }
            l += 1;
        }
        i += 1;
    }
    p
}

static PERMS: Perms = perms();

/// `a b 2^-32` per lane, as [`mont_finish_avx2`].
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn mont_finish_avx512(even: __m512i, odd: __m512i, te: __m512i, to: __m512i) -> __m512i {
    let q = _mm512_set1_epi32(Q);
    let re = _mm512_sub_epi64(even, _mm512_mul_epi32(te, q));
    let ro = _mm512_sub_epi64(odd, _mm512_mul_epi32(to, q));
    _mm512_mask_blend_epi32(0xaaaa, _mm512_srli_epi64::<32>(re), ro)
}

#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn mont_mul_avx512(a: __m512i, b: __m512i, bq: __m512i) -> __m512i {
    let a_odd = _mm512_srli_epi64::<32>(a);
    let even = _mm512_mul_epi32(a, b);
    let odd = _mm512_mul_epi32(a_odd, _mm512_srli_epi64::<32>(b));
    let te = _mm512_mul_epi32(a, bq);
    let to = _mm512_mul_epi32(a_odd, _mm512_srli_epi64::<32>(bq));
    mont_finish_avx512(even, odd, te, to)
}

/// [`mont_mul_avx512`] for `b` and `bq` with equal lanes, as
/// [`mont_mul_splat_avx2`].
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn mont_mul_splat_avx512(a: __m512i, b: __m512i, bq: __m512i) -> __m512i {
    let a_odd = _mm512_srli_epi64::<32>(a);
    let even = _mm512_mul_epi32(a, b);
    let odd = _mm512_mul_epi32(a_odd, b);
    let te = _mm512_mul_epi32(a, bq);
    let to = _mm512_mul_epi32(a_odd, bq);
    mont_finish_avx512(even, odd, te, to)
}

#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn mont_mul_var_avx512(a: __m512i, b: __m512i) -> __m512i {
    let qinv = _mm512_set1_epi32(QINV);
    let even = _mm512_mul_epi32(a, b);
    let odd = _mm512_mul_epi32(_mm512_srli_epi64::<32>(a), _mm512_srli_epi64::<32>(b));
    let te = _mm512_mul_epi32(even, qinv);
    let to = _mm512_mul_epi32(odd, qinv);
    mont_finish_avx512(even, odd, te, to)
}

/// `(a || b)` permuted by `ix` and by `iy` (`VPERMT2D`).
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn permute2_avx512(a: __m512i, b: __m512i, ix: &[i32; 16], iy: &[i32; 16]) -> (__m512i, __m512i) {
    // SAFETY: `ix` holds 16 `i32`s (64 bytes).
    let ix = unsafe { _mm512_loadu_si512(ix.as_ptr().cast()) };
    // SAFETY: as above, for `iy`.
    let iy = unsafe { _mm512_loadu_si512(iy.as_ptr().cast()) };
    (
        _mm512_permutex2var_epi32(a, ix, b),
        _mm512_permutex2var_epi32(a, iy, b),
    )
}

#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn load_u8_avx512(src: &[u8]) -> __m512i {
    let s = &src[..16];
    // SAFETY: `s` holds 16 bytes.
    let x = unsafe { _mm_loadu_si128(s.as_ptr().cast()) };
    _mm512_cvtepu8_epi32(x)
}

/// `VPMOVDB` truncates, which keeps the stored values 0 and 1.
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn store_u8_avx512(v: __m512i, dst: &mut [u8]) {
    let d = &mut dst[..16];
    let b = _mm512_cvtepi32_epi8(v);
    // SAFETY: `d` holds 16 bytes.
    unsafe { _mm_storeu_si128(d.as_mut_ptr().cast(), b) }
}

#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn cmpeq_avx512(a: __m512i, b: __m512i) -> __m512i {
    _mm512_movm_epi32(_mm512_cmpeq_epi32_mask(a, b))
}

impl Lanes for Avx512 {
    const LANES: usize = 16;

    #[inline(always)]
    fn load(src: &[i32]) -> Self {
        let s = &src[..16];
        // SAFETY: see the module comment (AVX-512); 64 bytes.
        Self(unsafe { _mm512_loadu_si512(s.as_ptr().cast()) })
    }
    #[inline(always)]
    fn store(self, dst: &mut [i32]) {
        let d = &mut dst[..16];
        // SAFETY: see the module comment (AVX-512); 64 bytes.
        unsafe { _mm512_storeu_si512(d.as_mut_ptr().cast(), self.0) }
    }
    #[inline(always)]
    fn load_u8(src: &[u8]) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { load_u8_avx512(src) })
    }
    #[inline(always)]
    fn store_u8(self, dst: &mut [u8]) {
        // SAFETY: see the module comment (AVX-512).
        unsafe { store_u8_avx512(self.0, dst) }
    }
    #[inline(always)]
    fn splat(x: i32) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_set1_epi32(x) })
    }
    #[inline(always)]
    fn add(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_add_epi32(self.0, b.0) })
    }
    #[inline(always)]
    fn sub(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_sub_epi32(self.0, b.0) })
    }
    #[inline(always)]
    fn mul_lo(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_mullo_epi32(self.0, b.0) })
    }
    #[inline(always)]
    fn and(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_and_si512(self.0, b.0) })
    }
    #[inline(always)]
    fn xor(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_xor_si512(self.0, b.0) })
    }
    #[inline(always)]
    fn or(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_or_si512(self.0, b.0) })
    }
    #[inline(always)]
    fn srai<const S: i32>(self) -> Self {
        // SAFETY: see the module comment (AVX-512). `S` is a constant
        // below 32 (folded into the immediate form).
        Self(unsafe { srai_avx512(self.0, S) })
    }
    #[inline(always)]
    fn slli<const S: i32>(self) -> Self {
        // SAFETY: see the module comment (AVX-512), as for `srai`.
        Self(unsafe { slli_avx512(self.0, S) })
    }
    #[inline(always)]
    fn abs(self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { _mm512_abs_epi32(self.0) })
    }
    #[inline(always)]
    fn cmpeq(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { cmpeq_avx512(self.0, b.0) })
    }
    #[inline(always)]
    fn mont_mul(self, b: Self, bq: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { mont_mul_avx512(self.0, b.0, bq.0) })
    }
    #[inline(always)]
    fn mont_mul_splat(self, b: Self, bq: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { mont_mul_splat_avx512(self.0, b.0, bq.0) })
    }
    #[inline(always)]
    fn mont_mul_var(self, b: Self) -> Self {
        // SAFETY: see the module comment (AVX-512).
        Self(unsafe { mont_mul_var_avx512(self.0, b.0) })
    }
    #[inline(always)]
    fn split<const LOG: usize>(a: Self, b: Self) -> (Self, Self) {
        let (ix, iy) = (&PERMS.split_x[LOG], &PERMS.split_y[LOG]);
        // SAFETY: see the module comment (AVX-512).
        let (x, y) = unsafe { permute2_avx512(a.0, b.0, ix, iy) };
        (Self(x), Self(y))
    }
    #[inline(always)]
    fn join<const LOG: usize>(x: Self, y: Self) -> (Self, Self) {
        let (ia, ib) = (&PERMS.join_a[LOG], &PERMS.join_b[LOG]);
        // SAFETY: see the module comment (AVX-512).
        let (a, b) = unsafe { permute2_avx512(x.0, y.0, ia, ib) };
        (Self(a), Self(b))
    }
}

/// `VPSRAD` by a count (a constant at every use).
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn srai_avx512(a: __m512i, s: i32) -> __m512i {
    _mm512_sra_epi32(a, _mm_cvtsi32_si128(s))
}

/// `VPSLLD` by a count (a constant at every use).
#[inline]
#[target_feature(enable = "avx512f,avx512vl,avx512bw,avx512dq")]
fn slli_avx512(a: __m512i, s: i32) -> __m512i {
    _mm512_sll_epi32(a, _mm_cvtsi32_si128(s))
}

/// `REJ_IDX[m]`: the positions of the set bits of `m`, in increasing order,
/// then zeros.
static REJ_IDX: [[u8; 8]; 256] = {
    let mut t = [[0u8; 8]; 256];
    let mut m = 0;
    while m < 256 {
        let mut n = 0;
        let mut j = 0;
        while j < 8 {
            if m & (1 << j) != 0 {
                t[m][n] = j as u8;
                n += 1;
            }
            j += 1;
        }
        m += 1;
    }
    t
};

/// The uniform rejection filter of `RejNTTPoly`
/// ([`super::sample::rej_uniform`]), eight candidates at a time while at
/// least eight output slots and 32 input bytes remain. Public data: the
/// acceptance mask indexes a table.
#[target_feature(enable = "avx2")]
fn rej_uniform_avx2(out: &mut Poly, mut ctr: usize, buf: &[u8]) -> usize {
    let mut pos = 0;
    let mask = _mm256_set1_epi32(0x7f_ffff);
    let bound = _mm256_set1_epi32(Q);
    let idx8 = _mm256_setr_epi8(
        0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1, 4, 5, 6, -1, 7, 8, 9, -1, 10, 11, 12,
        -1, 13, 14, 15, -1,
    );
    while ctr + 8 <= N && pos + 32 <= buf.len() {
        let src = &buf[pos..pos + 32];
        // SAFETY: AVX2 is enabled for this function and was detected
        // (`backend::Engine`); `src` holds 32 bytes.
        let d = unsafe { _mm256_loadu_si256(src.as_ptr().cast()) };
        // Bytes 0..16 in the low half and 8..24 in the high half, then
        // eight three-byte candidates in the low bytes of the lanes.
        let d = _mm256_permute4x64_epi64::<0x94>(d);
        let d = _mm256_and_si256(_mm256_shuffle_epi8(d, idx8), mask);
        pos += 24;
        // Accepted lanes (d < q) have the sign bit of d - q set.
        let good = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_sub_epi32(d, bound)));
        let good = (good & 0xff) as usize;
        let idx = &REJ_IDX[good];
        // SAFETY: as above; `idx` holds 8 bytes.
        let perm = _mm256_cvtepu8_epi32(unsafe { _mm_loadl_epi64(idx.as_ptr().cast()) });
        let d = _mm256_permutevar8x32_epi32(d, perm);
        let dst = &mut out.0[ctr..ctr + 8];
        // SAFETY: as above; `dst` holds 8 `i32`s. Lanes past the accepted
        // ones are overwritten later: every slot below the final count is
        // written by an accepted candidate in order.
        unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), d) };
        ctr += good.count_ones() as usize;
    }
    super::sample::rej_uniform(out, ctr, &buf[pos..])
}

macro_rules! lanes_entry {
    ($feat:literal, $ty:ident, $count:literal, $tables:ident,
     $ntt:ident, $invntt:ident, $pw:ident, $pwacc:ident, $reduce:ident, $freeze:ident,
     $acc:ident, $hb:ident, $hint:ident, $use:ident, $ball:ident) => {
        #[target_feature(enable = $feat)]
        fn $ntt(p: &mut Poly) {
            let mut v = [$ty::splat(0); $count];
            simd::load(p, &mut v);
            simd::ntt(&mut v, &$tables);
            simd::store(&v, p);
            // The copy may hold a secret polynomial.
            crate::zeroize::zeroize_with(&mut v, $ty::splat(0));
        }

        #[target_feature(enable = $feat)]
        fn $invntt(p: &mut Poly) {
            let mut v = [$ty::splat(0); $count];
            simd::load(p, &mut v);
            simd::invntt_tomont(&mut v, &$tables);
            simd::store(&v, p);
            // The copy may hold a secret polynomial.
            crate::zeroize::zeroize_with(&mut v, $ty::splat(0));
        }

        #[target_feature(enable = $feat)]
        fn $pw(out: &mut Poly, a: &Poly, b: &Poly) {
            simd::pointwise::<$ty>(out, a, b);
        }

        #[target_feature(enable = $feat)]
        fn $pwacc(acc: &mut Poly, a: &Poly, b: &Poly) {
            simd::pointwise_acc::<$ty>(acc, a, b);
        }

        #[target_feature(enable = $feat)]
        fn $reduce(p: &mut Poly) {
            simd::reduce::<$ty>(p);
        }

        #[target_feature(enable = $feat)]
        fn $freeze(p: &mut Poly) {
            simd::freeze_poly::<$ty>(p);
        }

        #[target_feature(enable = $feat)]
        fn $acc(z: &mut Poly, e: &Poly, bound: i32) -> i32 {
            simd::add_centre_check::<$ty>(z, e, bound)
        }

        #[target_feature(enable = $feat)]
        fn $hb(w: &Poly, out: &mut Poly, gamma2: i32) {
            simd::high_bits::<$ty>(w, out, gamma2);
        }

        #[target_feature(enable = $feat)]
        fn $hint(
            w: &Poly,
            cs2: &Poly,
            ct0: &Poly,
            gamma2: i32,
            beta: i32,
            hints: &mut [u8; N],
        ) -> (i32, i32) {
            simd::hint_row::<$ty>(w, cs2, ct0, gamma2, beta, hints)
        }

        #[target_feature(enable = $feat)]
        fn $use(w: &mut Poly, hints: &[u8; N], gamma2: i32) {
            simd::use_hint::<$ty>(w, hints, gamma2);
        }

        #[target_feature(enable = $feat)]
        fn $ball(ctilde: &[u8], tau: usize, c: &mut Poly) {
            simd::sample_in_ball::<$ty>(ctilde, tau, c);
        }
    };
}

lanes_entry!(
    "avx2",
    Avx2,
    32,
    AVX2_TABLES,
    ntt_avx2,
    invntt_avx2,
    pointwise_avx2,
    pointwise_acc_avx2,
    reduce_avx2,
    freeze_avx2,
    add_centre_check_avx2,
    high_bits_avx2,
    hint_row_avx2,
    use_hint_avx2,
    sample_in_ball_avx2
);

lanes_entry!(
    "avx512f,avx512vl,avx512bw,avx512dq",
    Avx512,
    16,
    AVX512_TABLES,
    ntt_avx512,
    invntt_avx512,
    pointwise_avx512,
    pointwise_acc_avx512,
    reduce_avx512,
    freeze_avx512,
    add_centre_check_avx512,
    high_bits_avx512,
    hint_row_avx512,
    use_hint_avx512,
    sample_in_ball_avx512
);

/// Safe entry points. Callers hold an `Engine` for `Backend::Avx2` (the
/// `avx2` module) or `Backend::Avx512` (the `avx512` module), which is only
/// constructed when the CPU was detected to support those instructions (see
/// `backend::Engine`).
macro_rules! entry {
    ($backend:literal: $(fn $name:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)? => $imp:ident;)*) => {$(
        pub(in super::super) fn $name($($arg: $ty),*) $(-> $ret)? {
            // SAFETY: only reached through an `Engine` for this backend,
            // which requires its instructions to be detected.
            unsafe { super::$imp($($arg),*) }
        }
    )*};
}

pub(super) mod avx2 {
    use super::super::poly::{N, Poly};

    entry! { "AVX2":
        fn ntt(p: &mut Poly) => ntt_avx2;
        fn invntt_tomont(p: &mut Poly) => invntt_avx2;
        fn pointwise(out: &mut Poly, a: &Poly, b: &Poly) => pointwise_avx2;
        fn pointwise_acc(acc: &mut Poly, a: &Poly, b: &Poly) => pointwise_acc_avx2;
        fn reduce(p: &mut Poly) => reduce_avx2;
        fn freeze(p: &mut Poly) => freeze_avx2;
        fn add_centre_check(z: &mut Poly, e: &Poly, bound: i32) -> i32 => add_centre_check_avx2;
        fn high_bits(w: &Poly, out: &mut Poly, gamma2: i32) => high_bits_avx2;
        fn hint_row(
            w: &Poly, cs2: &Poly, ct0: &Poly, gamma2: i32, beta: i32, hints: &mut [u8; N]
        ) -> (i32, i32) => hint_row_avx2;
        fn use_hint(w: &mut Poly, hints: &[u8; N], gamma2: i32) => use_hint_avx2;
        fn sample_in_ball(ctilde: &[u8], tau: usize, c: &mut Poly) => sample_in_ball_avx2;
        fn rej_uniform(out: &mut Poly, ctr: usize, buf: &[u8]) -> usize => rej_uniform_avx2;
    }
}

pub(super) mod avx512 {
    use super::super::poly::{N, Poly};

    entry! { "AVX-512":
        fn ntt(p: &mut Poly) => ntt_avx512;
        fn invntt_tomont(p: &mut Poly) => invntt_avx512;
        fn pointwise(out: &mut Poly, a: &Poly, b: &Poly) => pointwise_avx512;
        fn pointwise_acc(acc: &mut Poly, a: &Poly, b: &Poly) => pointwise_acc_avx512;
        fn reduce(p: &mut Poly) => reduce_avx512;
        fn freeze(p: &mut Poly) => freeze_avx512;
        fn add_centre_check(z: &mut Poly, e: &Poly, bound: i32) -> i32 => add_centre_check_avx512;
        fn high_bits(w: &Poly, out: &mut Poly, gamma2: i32) => high_bits_avx512;
        fn hint_row(
            w: &Poly, cs2: &Poly, ct0: &Poly, gamma2: i32, beta: i32, hints: &mut [u8; N]
        ) -> (i32, i32) => hint_row_avx512;
        fn use_hint(w: &mut Poly, hints: &[u8; N], gamma2: i32) => use_hint_avx512;
        fn sample_in_ball(ctilde: &[u8], tau: usize, c: &mut Poly) => sample_in_ball_avx512;
        // The AVX-512 backend requires AVX2 as well.
        fn rej_uniform(out: &mut Poly, ctr: usize, buf: &[u8]) -> usize => rej_uniform_avx2;
    }
}
