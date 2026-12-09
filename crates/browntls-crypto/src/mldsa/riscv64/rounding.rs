//! RVV kernels of the rounding steps of signing (`HighBits`, the hint row
//! and its reject checks, the centred add-and-check) and of the
//! `SampleInBall` swap. The snippet macros come from the parent module.
#![allow(unsafe_code)]

use core::arch::asm;

use super::super::poly::{N, Poly, Q};
use super::super::rounding::GAMMA2_32;
use super::i;

/// [`super::super::rounding::add_centre_check`].
///
/// # Safety
///
/// RVV 1.0 must be available.
pub(super) unsafe fn add_centre_check_rvv(z: &mut Poly, e: &Poly, bound: i32) -> i32 {
    let acc: isize;
    // SAFETY: RVV is available (caller); `z` and `e` hold `N` `i32`s each
    // and do not alias (borrow rules).
    unsafe {
        rvv!([
            "li {acc}, 0",
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vle32.v v0, ({z})",
            "vle32.v v4, ({e})",
            "vadd.vv v0, v0, v4",
            freeze!("v0", "v4"),
            centre_step!("v0", "v4"),
            "vse32.v v0, ({z})",
            abs_ge!("v0", "{bm1}", "v8", "v4"),
            "vmv.s.x v12, zero",
            "vredor.vs v12, v8, v12",
            "vmv.x.s {t}, v12",
            "or {acc}, {acc}, {t}",
            "sub {n}, {n}, {vl}",
            "slli {vl}, {vl}, 2",
            "add {z}, {z}, {vl}",
            "add {e}, {e}, {vl}",
            "bnez {n}, 2b",
        ]
            z = inout(reg) z.0.as_mut_ptr() => _,
            e = inout(reg) e.0.as_ptr() => _,
            n = inout(reg) N => _,
            vl = out(reg) _,
            t = out(reg) _,
            acc = out(reg) acc,
            bm1 = in(reg) i(bound - 1),
            c22 = in(reg) 1isize << 22,
            half = in(reg) i((Q - 1) / 2),
            q = in(reg) i(Q),
        );
    }
    // The OR of sign-extended masks: 0 or -1.
    acc as i32
}

/// The constants of `HighBits` for one `gamma2`: `(k1, k2, 2 gamma2)`.
fn hb_consts(gamma2: i32) -> (isize, isize, isize) {
    if gamma2 == GAMMA2_32 {
        (1 << 21, 0, i(2 * gamma2))
    } else {
        (11275, 1 << 23, i(2 * gamma2))
    }
}

/// [`super::super::rounding::high_bits_poly`].
///
/// # Safety
///
/// RVV 1.0 must be available.
pub(super) unsafe fn high_bits_rvv(w: &Poly, out: &mut Poly, gamma2: i32) {
    let (k1, k2, _) = hb_consts(gamma2);
    let (w, o) = (w.0.as_ptr(), out.0.as_mut_ptr());
    macro_rules! kernel {
        ($g:ident) => {
            // SAFETY: RVV is available (caller); `w` and `out` hold `N`
            // `i32`s each and do not alias (borrow rules).
            unsafe {
                rvv!([
                    "2:",
                    "vsetvli {vl}, {n}, e32, m4, ta, ma",
                    "vle32.v v0, ({w})",
                    high_bits!($g, "v0", "v4", "v8"),
                    "vse32.v v4, ({o})",
                    "sub {n}, {n}, {vl}",
                    "slli {vl}, {vl}, 2",
                    "add {w}, {w}, {vl}",
                    "add {o}, {o}, {vl}",
                    "bnez {n}, 2b",
                ]
                    w = inout(reg) w => _,
                    o = inout(reg) o => _,
                    n = inout(reg) N => _,
                    vl = out(reg) _,
                    c127 = in(reg) 127isize,
                    k1 = in(reg) k1,
                    k2 = in(reg) k2,
                    c43 = in(reg) 43isize,
                );
            }
        };
    }
    if gamma2 == GAMMA2_32 {
        kernel!(g32);
    } else {
        kernel!(g88);
    }
}

/// [`super::super::rounding::hint_row`].
///
/// # Safety
///
/// RVV 1.0 must be available.
pub(super) unsafe fn hint_row_rvv(
    w: &Poly,
    cs2: &Poly,
    ct0: &Poly,
    gamma2: i32,
    beta: i32,
    hints: &mut [u8; N],
) -> (i32, i32) {
    let (k1, k2, g2x2) = hb_consts(gamma2);
    let (w, cs2, ct0, h) = (
        w.0.as_ptr(),
        cs2.0.as_ptr(),
        ct0.0.as_ptr(),
        hints.as_mut_ptr(),
    );
    let (reject, count): (isize, isize);
    // Registers (LMUL = 2): v2 c t0 centred, v6 r = freeze(w - c s2), v8
    // HighBits(r), v10 LowBits(r), v12 r + c t0 frozen, v14 its HighBits,
    // v20 reject lanes, v16/v18/v19 hint bytes, v4 and v24 temporaries.
    macro_rules! kernel {
        ($g:ident) => {
            // SAFETY: RVV is available (caller); `w`, `cs2` and `ct0` hold
            // `N` `i32`s and `hints` `N` bytes, written only through `h`.
            unsafe {
                rvv!([
                    "li {rej}, 0",
                    "li {cnt}, 0",
                    "2:",
                    "vsetvli {vl}, {n}, e32, m2, ta, ma",
                    "vle32.v v2, ({ct0})",
                    freeze!("v2", "v4"),
                    centre_step!("v2", "v4"),
                    abs_ge!("v2", "{g2m1}", "v20", "v4"),
                    "vle32.v v6, ({w})",
                    "vle32.v v4, ({cs2})",
                    "vsub.vv v6, v6, v4",
                    freeze!("v6", "v4"),
                    high_bits!($g, "v6", "v8", "v4"),
                    low_bits!("v6", "v8", "v10", "v4"),
                    abs_ge!("v10", "{lowm1}", "v24", "v4"),
                    "vor.vv v20, v20, v24",
                    "vadd.vv v12, v6, v2",
                    freeze!("v12", "v4"),
                    high_bits!($g, "v12", "v14", "v4"),
                    "vmsne.vv v0, v8, v14",
                    "vcpop.m {t}, v0",
                    "add {cnt}, {cnt}, {t}",
                    "vmv.v.i v16, 0",
                    "vmerge.vim v16, v16, 1, v0",
                    "vsetvli zero, {vl}, e16, m1, ta, ma",
                    "vnsrl.wi v18, v16, 0",
                    "vsetvli zero, {vl}, e8, mf2, ta, ma",
                    "vnsrl.wi v19, v18, 0",
                    "vse8.v v19, ({h})",
                    "vsetvli zero, {vl}, e32, m2, ta, ma",
                    "vmv.s.x v24, zero",
                    "vredor.vs v24, v20, v24",
                    "vmv.x.s {t}, v24",
                    "or {rej}, {rej}, {t}",
                    "sub {n}, {n}, {vl}",
                    "add {h}, {h}, {vl}",
                    "slli {vl}, {vl}, 2",
                    "add {w}, {w}, {vl}",
                    "add {cs2}, {cs2}, {vl}",
                    "add {ct0}, {ct0}, {vl}",
                    "bnez {n}, 2b",
                ]
                    w = inout(reg) w => _,
                    cs2 = inout(reg) cs2 => _,
                    ct0 = inout(reg) ct0 => _,
                    h = inout(reg) h => _,
                    n = inout(reg) N => _,
                    vl = out(reg) _,
                    t = out(reg) _,
                    rej = out(reg) reject,
                    cnt = out(reg) count,
                    g2m1 = in(reg) i(gamma2 - 1),
                    lowm1 = in(reg) i(gamma2 - beta - 1),
                    c22 = in(reg) 1isize << 22,
                    half = in(reg) i((Q - 1) / 2),
                    q = in(reg) i(Q),
                    c127 = in(reg) 127isize,
                    k1 = in(reg) k1,
                    k2 = in(reg) k2,
                    c43 = in(reg) 43isize,
                    g2x2 = in(reg) g2x2,
                );
            }
        };
    }
    if gamma2 == GAMMA2_32 {
        kernel!(g32);
    } else {
        kernel!(g88);
    }
    // reject is an OR of sign-extended masks (0 or -1); count is at most N.
    (reject as i32, count as i32)
}

/// The swap step of `SampleInBall`: writes `sign` at position `j` and
/// returns the old `c_j`, both through masks comparing every position with
/// `j` (see `simd::ball_swap` for why `c_i |= ` the result completes it).
///
/// # Safety
///
/// RVV 1.0 must be available.
pub(super) unsafe fn ball_swap_rvv(c: &mut Poly, j: i32, sign: i32) -> i32 {
    let cj: isize;
    // SAFETY: RVV is available (caller); `c` holds `N` `i32`s.
    unsafe {
        rvv!([
            "li {acc}, 0",
            "li {k}, 0",
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vle32.v v4, ({c})",
            "vid.v v8",
            "vadd.vx v8, v8, {k}",
            "vmseq.vx v0, v8, {j}",
            "vmv.v.i v12, 0",
            "vmerge.vvm v12, v12, v4, v0",
            "vmerge.vxm v4, v4, {sign}, v0",
            "vse32.v v4, ({c})",
            "vmv.s.x v16, zero",
            "vredor.vs v16, v12, v16",
            "vmv.x.s {t}, v16",
            "or {acc}, {acc}, {t}",
            "add {k}, {k}, {vl}",
            "sub {n}, {n}, {vl}",
            "slli {vl}, {vl}, 2",
            "add {c}, {c}, {vl}",
            "bnez {n}, 2b",
        ]
            c = inout(reg) c.0.as_mut_ptr() => _,
            n = inout(reg) N => _,
            vl = out(reg) _,
            k = out(reg) _,
            t = out(reg) _,
            acc = out(reg) cj,
            j = in(reg) i(j),
            sign = in(reg) i(sign),
        );
    }
    // Sign-extended coefficient values (0 or +-1).
    cj as i32
}
