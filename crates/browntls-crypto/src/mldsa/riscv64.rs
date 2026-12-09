//! riscv64 RVV 1.0 backend: NTT, inverse NTT, pointwise products,
//! reductions, the rounding steps of signing and the masked swaps of
//! `SampleInBall` with SEW = 32.
//!
//! The kernels are vector-length agnostic: every loop strip-mines with
//! `vsetvli`, so they are correct for any VLEN (tested with 128, 256 and
//! 1024). NTT layers with runs of at least 16 butterflies sharing one zeta
//! use unit-stride accesses with a scalar zeta; the short layers
//! (`len <= 8`) gather one butterfly per block with strided accesses and a
//! vector of per-block zetas.
//!
//! Montgomery multiplication is `vmulh(a, b) - vmulh(vmul(a, b q^-1), q)`:
//! the low halves of `a b` and `t q` agree, so the difference of the high
//! halves is exactly the portable `(a b - t q) >> 32`. Reductions and
//! rounding use the portable formulas with masks from arithmetic shifts
//! (`vsra.vi ..., 31`), compares into the mask register only where the
//! result is merged or counted (`vmsne`, `vmseq`, `vcpop`), and OR
//! reductions (`vredor`) for the reject bits; nothing branches on a
//! coefficient. The code is written with inline assembly (RVV intrinsics
//! are not available on stable Rust) and is only entered after RVV 1.0 was
//! detected. `UseHint` (public data) and the uniform rejection filter of
//! `ExpandA` stay scalar.
#![allow(unsafe_code)]

use core::arch::asm;

use super::poly::{N, Poly, Q, QINV, ZETAS};

/// `asm!` inside `.option arch, +v`, with every vector register clobbered
/// (they are all caller-saved). Operands follow the template list and end
/// with a comma.
macro_rules! rvv {
    ([$($tpl:tt)*] $($op:tt)*) => {
        asm!(
            ".option push",
            ".option arch, +v",
            $($tpl)*
            ".option pop",
            $($op)*
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        )
    };
}

/// `$x = freeze($x)` ([`super::poly::freeze`]) with temporary `$t`; needs
/// `{c22}` = `2^22` and `{q}`.
macro_rules! freeze {
    ($x:literal, $t:literal) => {
        concat!(
            "vadd.vx ",
            $t,
            ", ",
            $x,
            ", {c22}\n",
            "vsra.vi ",
            $t,
            ", ",
            $t,
            ", 23\n",
            "vmul.vx ",
            $t,
            ", ",
            $t,
            ", {q}\n",
            "vsub.vv ",
            $x,
            ", ",
            $x,
            ", ",
            $t,
            "\n",
            "vsra.vi ",
            $t,
            ", ",
            $x,
            ", 31\n",
            "vand.vx ",
            $t,
            ", ",
            $t,
            ", {q}\n",
            "vadd.vv ",
            $x,
            ", ",
            $x,
            ", ",
            $t,
            "\n",
        )
    };
}

/// `$x -= ((q - 1) / 2 - $x < 0) q`: the final step of `centre` and of
/// `Decompose`; needs `{half}` and `{q}`.
macro_rules! centre_step {
    ($x:literal, $t:literal) => {
        concat!(
            "vrsub.vx ",
            $t,
            ", ",
            $x,
            ", {half}\n",
            "vsra.vi ",
            $t,
            ", ",
            $t,
            ", 31\n",
            "vand.vx ",
            $t,
            ", ",
            $t,
            ", {q}\n",
            "vsub.vv ",
            $x,
            ", ",
            $x,
            ", ",
            $t,
            "\n",
        )
    };
}

/// `$m = (|$x| >= $bm1 + 1)` as `-1`/`0` ([`super::poly::abs_ge`] with
/// `$bm1 = bound - 1`), with temporary `$t`.
macro_rules! abs_ge {
    ($x:literal, $bm1:literal, $m:literal, $t:literal) => {
        concat!(
            "vsra.vi ",
            $t,
            ", ",
            $x,
            ", 31\n",
            "vxor.vv ",
            $m,
            ", ",
            $x,
            ", ",
            $t,
            "\n",
            "vsub.vv ",
            $m,
            ", ",
            $m,
            ", ",
            $t,
            "\n",
            "vrsub.vx ",
            $m,
            ", ",
            $m,
            ", ",
            $bm1,
            "\n",
            "vsra.vi ",
            $m,
            ", ",
            $m,
            ", 31\n",
        )
    };
}

/// `$r1 = HighBits($r)` for `gamma2 = (q - 1) / 32` (`g32`) or
/// `(q - 1) / 88` (`g88`), with temporary `$t`; needs `{c127}`, `{k1}`
/// (`2^21` or `11275`), `{k2}` (`2^23`, `g88` only) and `{c43}` (`g88`).
macro_rules! high_bits {
    (g32, $r:literal, $r1:literal, $t:literal) => {
        concat!(
            "vadd.vx ",
            $r1,
            ", ",
            $r,
            ", {c127}\n",
            "vsra.vi ",
            $r1,
            ", ",
            $r1,
            ", 7\n",
            "vsll.vi ",
            $t,
            ", ",
            $r1,
            ", 10\n",
            "vadd.vv ",
            $r1,
            ", ",
            $t,
            ", ",
            $r1,
            "\n",
            "vadd.vx ",
            $r1,
            ", ",
            $r1,
            ", {k1}\n",
            "vsra.vi ",
            $r1,
            ", ",
            $r1,
            ", 22\n",
            "vand.vi ",
            $r1,
            ", ",
            $r1,
            ", 15\n",
            // The operands of the gamma2 = (q - 1) / 88 variant.
            "# {k2} {c43}\n",
        )
    };
    (g88, $r:literal, $r1:literal, $t:literal) => {
        concat!(
            "vadd.vx ",
            $r1,
            ", ",
            $r,
            ", {c127}\n",
            "vsra.vi ",
            $r1,
            ", ",
            $r1,
            ", 7\n",
            "vmul.vx ",
            $r1,
            ", ",
            $r1,
            ", {k1}\n",
            "vadd.vx ",
            $r1,
            ", ",
            $r1,
            ", {k2}\n",
            "vsra.vi ",
            $r1,
            ", ",
            $r1,
            ", 24\n",
            "vrsub.vx ",
            $t,
            ", ",
            $r1,
            ", {c43}\n",
            "vsra.vi ",
            $t,
            ", ",
            $t,
            ", 31\n",
            "vand.vv ",
            $t,
            ", ",
            $t,
            ", ",
            $r1,
            "\n",
            "vxor.vv ",
            $r1,
            ", ",
            $r1,
            ", ",
            $t,
            "\n",
        )
    };
}

/// `$r0 = LowBits($r)` given `$r1 = HighBits($r)`, with temporary `$t`;
/// needs `{g2x2}` (`2 gamma2`), `{half}` and `{q}`.
macro_rules! low_bits {
    ($r:literal, $r1:literal, $r0:literal, $t:literal) => {
        concat!(
            "vmul.vx ",
            $t,
            ", ",
            $r1,
            ", {g2x2}\n",
            "vsub.vv ",
            $r0,
            ", ",
            $r,
            ", ",
            $t,
            "\n",
            centre_step!($r0, $t),
        )
    };
}

const fn i(x: i32) -> isize {
    x as isize
}

/// Cooley-Tukey butterflies `t = zeta b[j]`, `b[j] = a[j] - t`,
/// `a[j] += t` for `n` elements at unit stride.
///
/// # Safety
///
/// RVV 1.0 must be available, `a` and `b` must be valid for `n` `i32` reads
/// and writes, and the ranges must not overlap.
unsafe fn ct_vx(a: *mut i32, b: *mut i32, n: usize, z: i32, zq: i32) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        rvv!([
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vle32.v v0, ({a})",
            "vle32.v v4, ({b})",
            "vmulh.vx v8, v4, {z}",
            "vmul.vx v12, v4, {zq}",
            "vmulh.vx v12, v12, {q}",
            "vsub.vv v8, v8, v12",
            "vsub.vv v4, v0, v8",
            "vadd.vv v0, v0, v8",
            "vse32.v v0, ({a})",
            "vse32.v v4, ({b})",
            "sub {n}, {n}, {vl}",
            "slli {vl}, {vl}, 2",
            "add {a}, {a}, {vl}",
            "add {b}, {b}, {vl}",
            "bnez {n}, 2b",
        ]
            a = inout(reg) a => _,
            b = inout(reg) b => _,
            n = inout(reg) n => _,
            vl = out(reg) _,
            z = in(reg) i(z),
            zq = in(reg) i(zq),
            q = in(reg) i(Q),
        );
    }
}

/// Cooley-Tukey butterflies on `n` strided pairs `(a[j s], b[j s])` with
/// zetas `zp[j]` (`zqp[j] = zp[j] q^-1`); `stride` is in bytes.
///
/// # Safety
///
/// RVV 1.0 must be available; `a + j stride` and `b + j stride` must be valid,
/// distinct `i32` locations for `j < n`, and `zp`, `zqp` valid for `n` reads.
unsafe fn ct_strided(
    a: *mut i32,
    b: *mut i32,
    stride: usize,
    zp: *const i32,
    zqp: *const i32,
    n: usize,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        rvv!([
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vlse32.v v0, ({a}), {s}",
            "vlse32.v v4, ({b}), {s}",
            "vle32.v v8, ({zp})",
            "vle32.v v12, ({zqp})",
            "vmulh.vv v16, v4, v8",
            "vmul.vv v20, v4, v12",
            "vmulh.vx v20, v20, {q}",
            "vsub.vv v16, v16, v20",
            "vsub.vv v4, v0, v16",
            "vadd.vv v0, v0, v16",
            "vsse32.v v0, ({a}), {s}",
            "vsse32.v v4, ({b}), {s}",
            "sub {n}, {n}, {vl}",
            "mul {t}, {vl}, {s}",
            "add {a}, {a}, {t}",
            "add {b}, {b}, {t}",
            "slli {vl}, {vl}, 2",
            "add {zp}, {zp}, {vl}",
            "add {zqp}, {zqp}, {vl}",
            "bnez {n}, 2b",
        ]
            a = inout(reg) a => _,
            b = inout(reg) b => _,
            zp = inout(reg) zp => _,
            zqp = inout(reg) zqp => _,
            n = inout(reg) n => _,
            s = in(reg) stride,
            vl = out(reg) _,
            t = out(reg) _,
            q = in(reg) i(Q),
        );
    }
}

/// Gentleman-Sande butterflies `t = a[j]`, `a[j] = t + b[j]`,
/// `b[j] = zeta (t - b[j])` for `n` elements at unit stride.
///
/// # Safety
///
/// As for [`ct_vx`].
unsafe fn gs_vx(a: *mut i32, b: *mut i32, n: usize, z: i32, zq: i32) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        rvv!([
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vle32.v v0, ({a})",
            "vle32.v v4, ({b})",
            "vsub.vv v8, v0, v4",
            "vadd.vv v0, v0, v4",
            "vmulh.vx v12, v8, {z}",
            "vmul.vx v16, v8, {zq}",
            "vmulh.vx v16, v16, {q}",
            "vsub.vv v12, v12, v16",
            "vse32.v v0, ({a})",
            "vse32.v v12, ({b})",
            "sub {n}, {n}, {vl}",
            "slli {vl}, {vl}, 2",
            "add {a}, {a}, {vl}",
            "add {b}, {b}, {vl}",
            "bnez {n}, 2b",
        ]
            a = inout(reg) a => _,
            b = inout(reg) b => _,
            n = inout(reg) n => _,
            vl = out(reg) _,
            z = in(reg) i(z),
            zq = in(reg) i(zq),
            q = in(reg) i(Q),
        );
    }
}

/// Gentleman-Sande butterflies on `n` strided pairs with zetas `zp[j]`.
///
/// # Safety
///
/// As for [`ct_strided`].
unsafe fn gs_strided(
    a: *mut i32,
    b: *mut i32,
    stride: usize,
    zp: *const i32,
    zqp: *const i32,
    n: usize,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        rvv!([
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vlse32.v v0, ({a}), {s}",
            "vlse32.v v4, ({b}), {s}",
            "vle32.v v8, ({zp})",
            "vle32.v v12, ({zqp})",
            "vsub.vv v16, v0, v4",
            "vadd.vv v0, v0, v4",
            "vmulh.vv v20, v16, v8",
            "vmul.vv v24, v16, v12",
            "vmulh.vx v24, v24, {q}",
            "vsub.vv v20, v20, v24",
            "vsse32.v v0, ({a}), {s}",
            "vsse32.v v20, ({b}), {s}",
            "sub {n}, {n}, {vl}",
            "mul {t}, {vl}, {s}",
            "add {a}, {a}, {t}",
            "add {b}, {b}, {t}",
            "slli {vl}, {vl}, 2",
            "add {zp}, {zp}, {vl}",
            "add {zqp}, {zqp}, {vl}",
            "bnez {n}, 2b",
        ]
            a = inout(reg) a => _,
            b = inout(reg) b => _,
            zp = inout(reg) zp => _,
            zqp = inout(reg) zqp => _,
            n = inout(reg) n => _,
            s = in(reg) stride,
            vl = out(reg) _,
            t = out(reg) _,
            q = in(reg) i(Q),
        );
    }
}

/// `p[j] = p[j] f 2^-32` (Montgomery) for every coefficient.
///
/// # Safety
///
/// RVV 1.0 must be available.
unsafe fn mul_const(p: &mut Poly, f: i32, fq: i32) {
    // SAFETY: RVV is available (caller); `p` holds `N` `i32`s.
    unsafe {
        rvv!([
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vle32.v v0, ({p})",
            "vmulh.vx v4, v0, {f}",
            "vmul.vx v8, v0, {fq}",
            "vmulh.vx v8, v8, {q}",
            "vsub.vv v4, v4, v8",
            "vse32.v v4, ({p})",
            "sub {n}, {n}, {vl}",
            "slli {vl}, {vl}, 2",
            "add {p}, {p}, {vl}",
            "bnez {n}, 2b",
        ]
            p = inout(reg) p.0.as_mut_ptr() => _,
            n = inout(reg) N => _,
            vl = out(reg) _,
            f = in(reg) i(f),
            fq = in(reg) i(fq),
            q = in(reg) i(Q),
        );
    }
}

/// `out = a b 2^-32`, or `out += a b 2^-32` if `acc`.
///
/// # Safety
///
/// RVV 1.0 must be available.
unsafe fn mul_poly(out: &mut Poly, a: &Poly, b: &Poly, acc: bool) {
    let (o, a, b) = (out.0.as_mut_ptr(), a.0.as_ptr(), b.0.as_ptr());
    // SAFETY: RVV is available (caller); each pointer addresses `N` `i32`s,
    // and `out` does not alias `a` or `b` (borrow rules).
    unsafe {
        rvv!([
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vle32.v v0, ({a})",
            "vle32.v v4, ({b})",
            "vmul.vv v8, v0, v4",
            "vmul.vx v8, v8, {qinv}",
            "vmulh.vx v8, v8, {q}",
            "vmulh.vv v12, v0, v4",
            "vsub.vv v12, v12, v8",
            "beqz {acc}, 3f",
            "vle32.v v16, ({o})",
            "vadd.vv v12, v12, v16",
            "3:",
            "vse32.v v12, ({o})",
            "sub {n}, {n}, {vl}",
            "slli {vl}, {vl}, 2",
            "add {a}, {a}, {vl}",
            "add {b}, {b}, {vl}",
            "add {o}, {o}, {vl}",
            "bnez {n}, 2b",
        ]
            o = inout(reg) o => _,
            a = inout(reg) a => _,
            b = inout(reg) b => _,
            n = inout(reg) N => _,
            vl = out(reg) _,
            acc = in(reg) usize::from(acc),
            qinv = in(reg) i(QINV),
            q = in(reg) i(Q),
        );
    }
}

/// `reduce32` on every coefficient, then `caddq` too if `freeze`.
///
/// # Safety
///
/// RVV 1.0 must be available.
unsafe fn reduce_poly(p: &mut Poly, freeze: bool) {
    // SAFETY: RVV is available (caller); `p` holds `N` `i32`s.
    unsafe {
        rvv!([
            "2:",
            "vsetvli {vl}, {n}, e32, m4, ta, ma",
            "vle32.v v0, ({p})",
            "vadd.vx v4, v0, {c22}",
            "vsra.vi v4, v4, 23",
            "vmul.vx v4, v4, {q}",
            "vsub.vv v0, v0, v4",
            "beqz {freeze}, 3f",
            "vsra.vi v4, v0, 31",
            "vand.vx v4, v4, {q}",
            "vadd.vv v0, v0, v4",
            "3:",
            "vse32.v v0, ({p})",
            "sub {n}, {n}, {vl}",
            "slli {vl}, {vl}, 2",
            "add {p}, {p}, {vl}",
            "bnez {n}, 2b",
        ]
            p = inout(reg) p.0.as_mut_ptr() => _,
            n = inout(reg) N => _,
            vl = out(reg) _,
            freeze = in(reg) usize::from(freeze),
            c22 = in(reg) 1isize << 22,
            q = in(reg) i(Q),
        );
    }
}

/// The rounding and `SampleInBall` kernels (they use the snippet macros
/// above, so the module follows them).
mod rounding;

// ---------------------------------------------------------------------------
// Entry points. Callers hold an `Engine` for `Backend::Rvv`, which is only
// constructed after RVV 1.0 was detected (see `backend::Engine`).
// ---------------------------------------------------------------------------

/// `ZETAS[k] q^-1`.
static ZETAS_QINV: [i32; N] = {
    let mut t = [0i32; N];
    let mut k = 0;
    while k < N {
        t[k] = ZETAS[k].wrapping_mul(QINV);
        k += 1;
    }
    t
};

/// `INV_ZETAS.0[256 - 2 n + j] = -ZETAS[2 n - 1 - j]` for each power of two
/// `n` (the zeta of block `j` of the inverse layer with `n` blocks), and
/// `.1` the same times `q^-1`.
static INV_ZETAS: ([i32; N], [i32; N]) = {
    let mut t = ([0i32; N], [0i32; N]);
    let mut n = 1;
    while n <= 128 {
        let mut j = 0;
        while j < n {
            let z = -ZETAS[2 * n - 1 - j];
            t.0[256 - 2 * n + j] = z;
            t.1[256 - 2 * n + j] = z.wrapping_mul(QINV);
            j += 1;
        }
        n *= 2;
    }
    t
};

/// One NTT layer: butterflies between `p[start + j]` and `p[start + j + len]`.
fn layer(p: &mut Poly, len: usize, inverse: bool) {
    let nblocks = N / (2 * len);
    let base = p.0.as_mut_ptr();
    if len >= 16 {
        let bfly: unsafe fn(*mut i32, *mut i32, usize, i32, i32) =
            if inverse { gs_vx } else { ct_vx };
        for blk in 0..nblocks {
            let (z, zq) = if inverse {
                let k = 256 - 2 * nblocks + blk;
                (INV_ZETAS.0[k], INV_ZETAS.1[k])
            } else {
                (ZETAS[nblocks + blk], ZETAS_QINV[nblocks + blk])
            };
            let start = 2 * len * blk;
            let a = base.wrapping_add(start);
            let b = base.wrapping_add(start + len);
            // SAFETY: RVV 1.0 is available (Engine invariant); `a` and `b`
            // address the disjoint ranges `[start, start + len)` and
            // `[start + len, start + 2 len)` of the 256-element array.
            unsafe { bfly(a, b, len, z, zq) };
        }
    } else {
        // Block `blk` uses ZETAS[nblocks + blk] (forward) or
        // -ZETAS[2 nblocks - 1 - blk] (inverse, stored in that order in
        // `INV_ZETAS`), so both are unit-stride vectors.
        let (z, zq) = if inverse {
            let k = 256 - 2 * nblocks;
            (&INV_ZETAS.0[k..k + nblocks], &INV_ZETAS.1[k..k + nblocks])
        } else {
            (
                &ZETAS[nblocks..2 * nblocks],
                &ZETAS_QINV[nblocks..2 * nblocks],
            )
        };
        let stride = 2 * len * size_of::<i32>();
        let bfly: unsafe fn(*mut i32, *mut i32, usize, *const i32, *const i32, usize) =
            if inverse { gs_strided } else { ct_strided };
        for o in 0..len {
            let a = base.wrapping_add(o);
            let b = base.wrapping_add(o + len);
            // SAFETY: RVV 1.0 is available (Engine invariant). The accessed
            // elements are `o + 2 len j` and `o + len + 2 len j` for
            // `j < nblocks`; the largest is `o + len + 256 - 2 len < 256`
            // because `o < len`, and the two sets are disjoint. `z` and `zq`
            // hold `nblocks` entries.
            unsafe { bfly(a, b, stride, z.as_ptr(), zq.as_ptr(), nblocks) };
        }
    }
}

pub(super) mod rvv {
    use super::super::poly::{INVNTT_F, N, Poly, QINV};
    use super::rounding::{add_centre_check_rvv, ball_swap_rvv, high_bits_rvv, hint_row_rvv};
    use super::{layer, mul_const, mul_poly, reduce_poly};

    pub(in super::super) fn ntt(p: &mut Poly) {
        for len in [128, 64, 32, 16, 8, 4, 2, 1] {
            layer(p, len, false);
        }
    }

    pub(in super::super) fn invntt_tomont(p: &mut Poly) {
        for len in [1, 2, 4, 8, 16, 32, 64, 128] {
            layer(p, len, true);
        }
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { mul_const(p, INVNTT_F, INVNTT_F.wrapping_mul(QINV)) };
    }

    pub(in super::super) fn pointwise(out: &mut Poly, a: &Poly, b: &Poly) {
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { mul_poly(out, a, b, false) };
    }

    pub(in super::super) fn pointwise_acc(acc: &mut Poly, a: &Poly, b: &Poly) {
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { mul_poly(acc, a, b, true) };
    }

    pub(in super::super) fn reduce(p: &mut Poly) {
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { reduce_poly(p, false) };
    }

    pub(in super::super) fn freeze(p: &mut Poly) {
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { reduce_poly(p, true) };
    }

    pub(in super::super) fn add_centre_check(z: &mut Poly, e: &Poly, bound: i32) -> i32 {
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { add_centre_check_rvv(z, e, bound) }
    }

    pub(in super::super) fn high_bits(w: &Poly, out: &mut Poly, gamma2: i32) {
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { high_bits_rvv(w, out, gamma2) };
    }

    pub(in super::super) fn hint_row(
        w: &Poly,
        cs2: &Poly,
        ct0: &Poly,
        gamma2: i32,
        beta: i32,
        hints: &mut [u8; N],
    ) -> (i32, i32) {
        // SAFETY: RVV 1.0 is available (Engine invariant).
        unsafe { hint_row_rvv(w, cs2, ct0, gamma2, beta, hints) }
    }

    /// Verification works on public data: the portable `UseHint`.
    pub(in super::super) fn use_hint(w: &mut Poly, hints: &[u8; N], gamma2: i32) {
        super::super::rounding::use_hint_poly(w, hints, gamma2);
    }

    pub(in super::super) fn sample_in_ball(ctilde: &[u8], tau: usize, c: &mut Poly) {
        super::super::sample::sample_in_ball_with(ctilde, tau, c, |c, i, j, sign| {
            // SAFETY: RVV 1.0 is available (Engine invariant).
            let cj = unsafe { ball_swap_rvv(c, j, sign) };
            c.0[i] |= cj;
        });
    }

    /// The scalar filter (public data).
    pub(in super::super) fn rej_uniform(out: &mut Poly, ctr: usize, buf: &[u8]) -> usize {
        super::super::sample::rej_uniform(out, ctr, buf)
    }
}
