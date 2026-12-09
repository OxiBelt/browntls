//! Pseudorandom sampling (FIPS 204 §7.3): `RejNTTPoly` (one entry of
//! `ExpandA`), `RejBoundedPoly` (one entry of `ExpandS`), `ExpandMask` and
//! `SampleInBall`.
//!
//! The first three come in two forms: one polynomial from one SHAKE
//! instance, and up to four polynomials from the four-way batched
//! [`Shake128x4`] / [`Shake256x4`], whose output streams equal those of
//! four single instances. Key generation, signing and verification use the
//! batched form; the single form is used for a batch of one and by tests.
//!
//! Side channels: `RejNTTPoly` samples the public matrix `A` and may branch
//! freely. `RejBoundedPoly` and `SampleInBall` consume a data-dependent
//! number of XOF bytes, and `RejBoundedPoly` branches on whether a nibble is
//! accepted; the accepted values themselves are computed and stored without
//! secret-dependent branches or indices (`SampleInBall` reads and writes
//! through masked scans of all 256 positions with opaque masks; see
//! [`sample_in_ball`]). By the rejection-sampling argument
//! the rejection pattern is independent of the accepted values, so the
//! timing reveals nothing about them. The batched `RejBoundedPoly` squeezes
//! all four instances until the last one is complete, so its length
//! depends on the slowest of the four. `ExpandMask` is straight-line code.

use super::backend::Engine;
use super::encode::unpack_bits;
use super::poly::{N, Poly, Q};
use crate::hash::{Shake128, Shake128x4, Shake256, Shake256x4};
use crate::zeroize::Zeroizing;

/// SHAKE128 rate: 56 three-byte candidates of `RejNTTPoly`.
const SHAKE128_RATE: usize = 168;
/// SHAKE256 rate.
const SHAKE256_RATE: usize = 136;
/// Bytes squeezed up front for `RejNTTPoly`: five blocks hold 280
/// candidates, which are enough for 256 accepted ones except with
/// probability below `2^-200` (each is rejected with probability below
/// `2^-9`).
const REJ_NTT_INITIAL: usize = 5 * SHAKE128_RATE;

/// The uniform rejection filter of `RejNTTPoly` (Algorithm 30, lines 4
/// to 9, with `CoeffFromThreeBytes`, Algorithm 14): appends the candidates
/// of `buf` (a multiple of three bytes) that are below `q` to `out` from
/// position `ctr` until it is full, and returns the new count. Public data.
pub(crate) fn rej_uniform(out: &mut Poly, mut ctr: usize, buf: &[u8]) -> usize {
    for c in buf.as_chunks::<3>().0 {
        if ctr == N {
            break;
        }
        let z = u32::from(c[0]) | (u32::from(c[1]) << 8) | ((u32::from(c[2]) & 0x7f) << 16);
        if z < Q as u32 {
            out.0[ctr] = z as i32;
            ctr += 1;
        }
    }
    ctr
}

/// The XOF input `rho || s || r` of the matrix entry `A[r][s]`.
fn a_seed(rho: &[u8; 32], (r, s): (u8, u8)) -> [u8; 34] {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = s;
    seed[33] = r;
    seed
}

/// `RejNTTPoly(rho || s || r)` (Algorithm 30): the entry `A[r][s]` of the
/// public matrix `A`, in the NTT domain, coefficients in `[0, q)`.
pub(crate) fn rej_ntt_poly(e: Engine, rho: &[u8; 32], s: u8, r: u8, out: &mut Poly) {
    let mut h = Shake128::new();
    h.update(&a_seed(rho, (r, s)));
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; SHAKE128_RATE];
    let mut ctr = 0;
    while ctr < N {
        xof.read(&mut buf);
        ctr = e.rej_uniform(out, ctr, &buf);
    }
}

/// `RejNTTPoly` for the entries `A[r][s]` named by `rs` (one to four
/// `(r, s)` pairs), written to the matching elements of `out`, with one
/// batched SHAKE128 for all of them.
pub(crate) fn rej_ntt_polys(e: Engine, rho: &[u8; 32], rs: &[(u8, u8)], out: &mut [Poly]) {
    debug_assert!(rs.len() == out.len() && (1..=4).contains(&rs.len()));
    if let ([(r, s)], [p]) = (rs, &mut *out) {
        rej_ntt_poly(e, rho, *s, *r, p);
        return;
    }
    let n = rs.len();
    // Unused lanes repeat the first entry.
    let seeds: [[u8; 34]; 4] = core::array::from_fn(|l| a_seed(rho, rs[l.min(n - 1)]));
    let mut xof = Shake128x4::new([&seeds[0], &seeds[1], &seeds[2], &seeds[3]]);
    let mut buf = [[0u8; REJ_NTT_INITIAL]; 4];
    xof.squeeze(&mut buf);
    let mut ctr = [0usize; 4];
    for ((c, p), b) in ctr.iter_mut().zip(out.iter_mut()).zip(&buf) {
        *c = e.rej_uniform(p, 0, b);
    }
    let mut blk = [[0u8; SHAKE128_RATE]; 4];
    while ctr[..n].iter().any(|&c| c < N) {
        xof.squeeze_blocks(&mut blk);
        for ((c, p), b) in ctr.iter_mut().zip(out.iter_mut()).zip(&blk) {
            if *c < N {
                *c = e.rej_uniform(p, *c, b);
            }
        }
    }
}

/// `CoeffFromHalfByte(b)` (Algorithm 15) for a nibble `b`: `(value, ok)`
/// with `ok = 1` when `b` is accepted. Branch-free; `b mod 5` is a
/// multiply-shift.
#[inline]
fn coeff_from_half_byte(b: u32, eta: usize) -> (i32, u32) {
    if eta == 2 {
        // For b < 16, (205 b) >> 10 = floor(b / 5).
        let m5 = b - 5 * ((205 * b) >> 10);
        (2 - m5 as i32, (b.wrapping_sub(15) >> 31) & 1)
    } else {
        (4 - b as i32, (b.wrapping_sub(9) >> 31) & 1)
    }
}

/// The rejection filter of `RejBoundedPoly` (Algorithm 31, lines 5 to
/// 14): appends the accepted nibbles of `buf` to `out` from position `ctr`
/// until it is full, and returns the new count.
fn rej_bounded(out: &mut Poly, mut ctr: usize, buf: &[u8], eta: usize) -> usize {
    for &byte in buf {
        for nibble in [u32::from(byte & 15), u32::from(byte >> 4)] {
            let (value, ok) = coeff_from_half_byte(nibble, eta);
            // Branching on acceptance reveals only which nibbles were
            // rejected, which is independent of the accepted values.
            if ok == 1 && ctr < N {
                out.0[ctr] = value;
                ctr += 1;
            }
        }
    }
    ctr
}

/// The XOF input `rho' || IntegerToBytes(nonce, 2)` of `ExpandS` and
/// `ExpandMask` (secret).
fn prf_seed(rho_prime: &[u8; 64], nonce: u16) -> Zeroizing<[u8; 66]> {
    let mut seed = Zeroizing([0u8; 66]);
    seed[..64].copy_from_slice(rho_prime);
    seed[64..].copy_from_slice(&nonce.to_le_bytes());
    seed
}

/// `RejBoundedPoly(rho' || IntegerToBytes(nonce, 2))` (Algorithm 31): a
/// polynomial with coefficients in `[-eta, eta]` (secret).
pub(crate) fn rej_bounded_poly(rho_prime: &[u8; 64], nonce: u16, eta: usize, out: &mut Poly) {
    let mut h = Shake256::new();
    h.update(&*prf_seed(rho_prime, nonce));
    let mut xof = h.finalize_xof();
    let mut buf = Zeroizing([0u8; SHAKE256_RATE]);
    let mut ctr = 0;
    while ctr < N {
        xof.read(&mut buf.0);
        ctr = rej_bounded(out, ctr, &buf.0, eta);
    }
}

/// `RejBoundedPoly` for one to four consecutive nonces from `nonce0`,
/// written to `out`, with one batched SHAKE256.
pub(crate) fn rej_bounded_polys(rho_prime: &[u8; 64], nonce0: u16, eta: usize, out: &mut [Poly]) {
    debug_assert!((1..=4).contains(&out.len()));
    if let [p] = out {
        rej_bounded_poly(rho_prime, nonce0, eta, p);
        return;
    }
    let n = out.len();
    // Unused lanes repeat the first nonce.
    let seeds: [Zeroizing<[u8; 66]>; 4] = core::array::from_fn(|l| {
        let l = if l < n { l } else { 0 };
        prf_seed(rho_prime, nonce0 + l as u16)
    });
    let mut xof = Shake256x4::new([&*seeds[0], &*seeds[1], &*seeds[2], &*seeds[3]]);
    let mut blk = Zeroizing([[0u8; SHAKE256_RATE]; 4]);
    let mut ctr = [0usize; 4];
    while ctr[..n].iter().any(|&c| c < N) {
        xof.squeeze_blocks(&mut blk.0);
        for ((c, p), b) in ctr.iter_mut().zip(out.iter_mut()).zip(blk.0.iter()) {
            if *c < N {
                *c = rej_bounded(p, *c, b, eta);
            }
        }
    }
}

/// One polynomial of `ExpandMask(rho'', kappa)` (Algorithm 34): the
/// coefficients `gamma1 - v` of `BitUnpack(H(rho'' || IntegerToBytes(nonce,
/// 2)), gamma1 - 1, gamma1)`, in `[-gamma1 + 1, gamma1]` (secret).
pub(crate) fn expand_mask_poly(
    rho2: &[u8; 64],
    nonce: u16,
    gamma1: i32,
    bits: usize,
    out: &mut Poly,
) {
    let mut h = Shake256::new();
    h.update(&*prf_seed(rho2, nonce));
    // At most 32 * 20 = 640 bytes.
    let mut buf = Zeroizing([0u8; 640]);
    let buf = &mut buf.0[..32 * bits];
    h.finalize_xof().read(buf);
    mask_from_bytes(buf, gamma1, bits, out);
}

/// `gamma1 - BitUnpack(buf)`.
fn mask_from_bytes(buf: &[u8], gamma1: i32, bits: usize, out: &mut Poly) {
    unpack_bits(buf, bits, out);
    for c in out.0.iter_mut() {
        *c = gamma1 - *c;
    }
}

/// `ExpandMask` for one to four consecutive nonces from `nonce0`, written
/// to `out`, with one batched SHAKE256.
pub(crate) fn expand_mask_polys(
    rho2: &[u8; 64],
    nonce0: u16,
    gamma1: i32,
    bits: usize,
    out: &mut [Poly],
) {
    debug_assert!((1..=4).contains(&out.len()));
    if let [p] = out {
        expand_mask_poly(rho2, nonce0, gamma1, bits, p);
        return;
    }
    let n = out.len();
    let seeds: [Zeroizing<[u8; 66]>; 4] = core::array::from_fn(|l| {
        let l = if l < n { l } else { 0 };
        prf_seed(rho2, nonce0.wrapping_add(l as u16))
    });
    let mut xof = Shake256x4::new([&*seeds[0], &*seeds[1], &*seeds[2], &*seeds[3]]);
    // 640 bytes take five permutations, as do the 576 of 18-bit masks.
    let mut buf = Zeroizing([[0u8; 640]; 4]);
    xof.squeeze(&mut buf.0);
    for (p, b) in out.iter_mut().zip(buf.0.iter()) {
        mask_from_bytes(&b[..32 * bits], gamma1, bits, p);
    }
}

/// `SampleInBall(c~)` (Algorithm 29): the challenge with `tau` coefficients
/// `+-1` and the rest zero.
///
/// The Fisher-Yates swap target `j` is chosen by rejection (`j <= i`); the
/// number of bytes consumed leaks, the accepted `j` does not. For each `i`
/// the swap computes a mask for every one of the 256 positions (all-ones at
/// `j`), passes the whole mask array through [`core::hint::black_box`] (a
/// best-effort barrier, not a guarantee) so that the optimiser is not
/// shown that the masks are one-hot, and then reads
/// `c_j` and writes the sign with masked selects over all 256 positions.
/// Positions above `i` are zero and never equal `j`, so scanning the fixed
/// range gives the same result as scanning `0..=i`, with no loop tail whose
/// length depends on `i`. Not inlined, so that its code can be inspected.
/// The SIMD backends run the same steps with [`sample_in_ball_with`] and a
/// vector form of the masked scans.
#[inline(never)]
pub(crate) fn sample_in_ball(ctilde: &[u8], tau: usize, c: &mut Poly) {
    let mut masks = Zeroizing([0i32; N]);
    sample_in_ball_with(ctilde, tau, c, |c, i, j, sign| {
        for (m, k) in masks.0.iter_mut().enumerate() {
            *k = eq_mask(m as i32, j);
        }
        // Value barrier (best effort): the masks are meant to be opaque
        // afterwards, to discourage turning selects on them back into
        // branches or indexed accesses.
        let masks = core::hint::black_box(&mut masks.0);
        // c_i <- c_j, read with a masked scan.
        let mut cj = 0;
        for (&v, &k) in c.0.iter().zip(masks.iter()) {
            cj |= v & k;
        }
        c.0[i] = cj;
        // c_j <- sign, written with a masked scan.
        for (v, &k) in c.0.iter_mut().zip(masks.iter()) {
            *v = (*v & !k) | (sign & k);
        }
    });
}

/// `SampleInBall` with the swap step `swap(c, i, j, sign)` (`c_i <- c_j`,
/// then `c_j <- sign`), which must not branch on or index by `j`.
#[inline(always)]
pub(crate) fn sample_in_ball_with(
    ctilde: &[u8],
    tau: usize,
    c: &mut Poly,
    mut swap: impl FnMut(&mut Poly, usize, i32, i32),
) {
    let mut h = Shake256::new();
    h.update(ctilde);
    let mut xof = h.finalize_xof();
    let mut buf = Zeroizing([0u8; 136]);
    xof.read(&mut buf.0);
    let mut signs = Zeroizing([u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ])]);
    let mut pos = 8;
    *c = Poly::ZERO;
    for i in N - tau..N {
        let j = loop {
            if pos == buf.len() {
                xof.read(&mut buf.0);
                pos = 0;
            }
            let b = usize::from(buf[pos]);
            pos += 1;
            if b <= i {
                break b as i32;
            }
        };
        // (-1)^h[i + tau - 256], taking the sign bits in order.
        let sign = 1 - 2 * (signs[0] & 1) as i32;
        signs[0] >>= 1;
        swap(c, i, j, sign);
    }
}

/// `-1` if `a == b`, otherwise `0` (for `0 <= a, b < 2^31`).
#[inline]
fn eq_mask(a: i32, b: i32) -> i32 {
    let d = a ^ b;
    !((d | d.wrapping_neg()) >> 31)
}
