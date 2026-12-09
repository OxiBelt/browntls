//! X25519 Montgomery ladder with RVV 1.0 on four lanes (riscv64).
//!
//! The layout and arithmetic are those of the AVX2 design: four field
//! elements per vector of 64-bit lanes (`vsetivli 4, e64, m2`, so any VLEN
//! from 128 works), in radix 2^25.5 with ten limbs alternating 26 and 25
//! bits, products in the ref10 schoolbook form (odd-by-odd limb products
//! twice, products past `2^255` through operands premultiplied by 19). The
//! ladder is the shared four-lane one ([`super::ladder4`]).
//!
//! Only the multiplication and the carry chain are vector kernels (inline
//! assembly: RVV intrinsics and the `v` target feature are not available on
//! stable Rust); lane permutations, blends, additions and the conditional
//! swap work on the in-memory limbs with scalar code. Elements live in
//! memory, limb-major (`[4 i + lane]`).
//!
//! This backend has not been measured on RVV hardware, so the acceleration
//! policy never selects it (it is not in the preference list);
//! [`super::x25519::x25519_with_backend`] runs it explicitly. The same
//! design measured slower than the portable code with AVX2 and NEON.
//!
//! # Limb bounds
//!
//! A *carried* element has limbs below `2^26 + 2^15` (even) and
//! `2^25 + 2^15` (odd); premultiplied operands stay below `2^31` and product
//! columns below `2^61`. Sums and biased differences of carried elements are
//! always carried before they are multiplied.
//!
//! Every instruction sequence and memory access is independent of the data;
//! the conditional swap is a masked exchange.
#![allow(unsafe_code)]

use core::arch::asm;

use super::field::{Fe, cswap_u64, opaque_mask};
use crate::ct::Choice;

/// Whether the CPU has RVV 1.0.
#[inline]
pub(crate) fn available() -> bool {
    crate::cpu::features().rv_v()
}

#[derive(Clone, Copy)]
struct F4([u64; 40]);

const M26: u64 = (1 << 26) - 1;
const M25: u64 = (1 << 25) - 1;

/// Carried copy of `a`, whose limbs are below `2^61`.
///
/// Runs vector instructions, so it is reached only through [`x25519`],
/// which asserts [`available`] first; it is private for that reason.
fn carry(a: &F4) -> F4 {
    let mut out = F4([0; 40]);
    // SAFETY: RVV 1.0 is available (this module is only entered after
    // `available`); the kernel reads 40 words from `a` and writes 40 words to
    // `out`, with `vl = 4` and VLEN >= 128 for e64/m2.
    unsafe {
        asm!(
                ".option push",
                ".option arch, +v",
                "vsetivli zero, 4, e64, m2, ta, ma",
                "addi t0, {a}, 0",
                "vle64.v v4, (t0)",
                "addi t0, {a}, 32",
                "vle64.v v6, (t0)",
                "addi t0, {a}, 64",
                "vle64.v v8, (t0)",
                "addi t0, {a}, 96",
                "vle64.v v10, (t0)",
                "addi t0, {a}, 128",
                "vle64.v v12, (t0)",
                "addi t0, {a}, 160",
                "vle64.v v14, (t0)",
                "addi t0, {a}, 192",
                "vle64.v v16, (t0)",
                "addi t0, {a}, 224",
                "vle64.v v18, (t0)",
                "addi t0, {a}, 256",
                "vle64.v v20, (t0)",
                "addi t0, {a}, 288",
                "vle64.v v22, (t0)",
                "vsrl.vi v30, v4, 26",
                "vand.vx v4, v4, {m26}",
                "vadd.vv v6, v6, v30",
                "vsrl.vi v30, v12, 26",
                "vand.vx v12, v12, {m26}",
                "vadd.vv v14, v14, v30",
                "vsrl.vi v30, v6, 25",
                "vand.vx v6, v6, {m25}",
                "vadd.vv v8, v8, v30",
                "vsrl.vi v30, v14, 25",
                "vand.vx v14, v14, {m25}",
                "vadd.vv v16, v16, v30",
                "vsrl.vi v30, v8, 26",
                "vand.vx v8, v8, {m26}",
                "vadd.vv v10, v10, v30",
                "vsrl.vi v30, v16, 26",
                "vand.vx v16, v16, {m26}",
                "vadd.vv v18, v18, v30",
                "vsrl.vi v30, v10, 25",
                "vand.vx v10, v10, {m25}",
                "vadd.vv v12, v12, v30",
                "vsrl.vi v30, v18, 25",
                "vand.vx v18, v18, {m25}",
                "vadd.vv v20, v20, v30",
                "vsrl.vi v30, v12, 26",
                "vand.vx v12, v12, {m26}",
                "vadd.vv v14, v14, v30",
                "vsrl.vi v30, v20, 26",
                "vand.vx v20, v20, {m26}",
                "vadd.vv v22, v22, v30",
                "vsrl.vi v30, v22, 25",
                "vand.vx v22, v22, {m25}",
                "vmacc.vx v4, {n19}, v30",
                "vsrl.vi v30, v4, 26",
                "vand.vx v4, v4, {m26}",
                "vadd.vv v6, v6, v30",
                "addi t0, {o}, 0",
                "vse64.v v4, (t0)",
                "addi t0, {o}, 32",
                "vse64.v v6, (t0)",
                "addi t0, {o}, 64",
                "vse64.v v8, (t0)",
                "addi t0, {o}, 96",
                "vse64.v v10, (t0)",
                "addi t0, {o}, 128",
                "vse64.v v12, (t0)",
                "addi t0, {o}, 160",
                "vse64.v v14, (t0)",
                "addi t0, {o}, 192",
                "vse64.v v16, (t0)",
                "addi t0, {o}, 224",
                "vse64.v v18, (t0)",
                "addi t0, {o}, 256",
                "vse64.v v20, (t0)",
                "addi t0, {o}, 288",
                "vse64.v v22, (t0)",
                ".option pop",
                a = in(reg) a.0.as_ptr(),
                o = in(reg) out.0.as_mut_ptr(),
                m26 = in(reg) M26,
                m25 = in(reg) M25,
                n19 = in(reg) 19u64,
                out("t0") _,
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                out("v28") _, out("v29") _, out("v30") _, out("v31") _,
                options(nostack),
        );
    }
    out
}

/// Lane-wise product of carried elements; the result is carried.
///
/// Runs vector instructions, so it is reached only through [`x25519`],
/// which asserts [`available`] first; it is private for that reason.
fn mul(f: &F4, g: &F4) -> F4 {
    let mut out = F4([0; 40]);
    let mut g19 = [0u64; 40];
    // SAFETY: RVV 1.0 is available (this module is only entered after
    // `available`); the kernel reads 40 words each from `f` and `g`, writes
    // and reads 40 words of `g19`, and writes 40 words to `out`.
    unsafe {
        asm!(
                ".option push",
                ".option arch, +v",
                "vsetivli zero, 4, e64, m2, ta, ma",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 0",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 32",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 64",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 96",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 128",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 128",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 160",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 160",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 192",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 192",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 224",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 224",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 256",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 256",
                "vse64.v v28, (t0)",
                "addi t0, {g}, 288",
                "vle64.v v28, (t0)",
                "vmul.vx v28, v28, {n19}",
                "addi t0, {s}, 288",
                "vse64.v v28, (t0)",
                "vmv.v.i v4, 0",
                "vmv.v.i v6, 0",
                "vmv.v.i v8, 0",
                "vmv.v.i v10, 0",
                "vmv.v.i v12, 0",
                "vmv.v.i v14, 0",
                "vmv.v.i v16, 0",
                "vmv.v.i v18, 0",
                "vmv.v.i v20, 0",
                "vmv.v.i v22, 0",
                "addi t0, {f}, 0",
                "vle64.v v24, (t0)",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v24, v28",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {g}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v24, v28",
                "addi t0, {g}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {g}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v24, v28",
                "addi t0, {g}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v24, v28",
                "addi t0, {g}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {f}, 32",
                "vle64.v v24, (t0)",
                "vadd.vv v26, v24, v24",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v26, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v26, v28",
                "addi t0, {g}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {g}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v26, v28",
                "addi t0, {g}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v26, v28",
                "addi t0, {g}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v26, v28",
                "addi t0, {f}, 64",
                "vle64.v v24, (t0)",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v24, v28",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {g}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v24, v28",
                "addi t0, {g}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v24, v28",
                "addi t0, {g}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {f}, 96",
                "vle64.v v24, (t0)",
                "vadd.vv v26, v24, v24",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v26, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v26, v28",
                "addi t0, {g}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v26, v28",
                "addi t0, {g}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v26, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v26, v28",
                "addi t0, {f}, 128",
                "vle64.v v24, (t0)",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v24, v28",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v24, v28",
                "addi t0, {g}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v24, v28",
                "addi t0, {s}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {f}, 160",
                "vle64.v v24, (t0)",
                "vadd.vv v26, v24, v24",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v26, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v26, v28",
                "addi t0, {g}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v26, v28",
                "addi t0, {s}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {s}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v26, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v26, v28",
                "addi t0, {f}, 192",
                "vle64.v v24, (t0)",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v24, v28",
                "addi t0, {g}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v24, v28",
                "addi t0, {s}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {s}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v24, v28",
                "addi t0, {s}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {f}, 224",
                "vle64.v v24, (t0)",
                "vadd.vv v26, v24, v24",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v26, v28",
                "addi t0, {g}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v26, v28",
                "addi t0, {s}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {s}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v26, v28",
                "addi t0, {s}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {s}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v26, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v26, v28",
                "addi t0, {f}, 256",
                "vle64.v v24, (t0)",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v24, v28",
                "addi t0, {g}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v24, v28",
                "addi t0, {s}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {s}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v24, v28",
                "addi t0, {s}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {s}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v24, v28",
                "addi t0, {s}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {f}, 288",
                "vle64.v v24, (t0)",
                "vadd.vv v26, v24, v24",
                "addi t0, {g}, 0",
                "vle64.v v28, (t0)",
                "vmacc.vv v22, v24, v28",
                "addi t0, {s}, 32",
                "vle64.v v28, (t0)",
                "vmacc.vv v4, v26, v28",
                "addi t0, {s}, 64",
                "vle64.v v28, (t0)",
                "vmacc.vv v6, v24, v28",
                "addi t0, {s}, 96",
                "vle64.v v28, (t0)",
                "vmacc.vv v8, v26, v28",
                "addi t0, {s}, 128",
                "vle64.v v28, (t0)",
                "vmacc.vv v10, v24, v28",
                "addi t0, {s}, 160",
                "vle64.v v28, (t0)",
                "vmacc.vv v12, v26, v28",
                "addi t0, {s}, 192",
                "vle64.v v28, (t0)",
                "vmacc.vv v14, v24, v28",
                "addi t0, {s}, 224",
                "vle64.v v28, (t0)",
                "vmacc.vv v16, v26, v28",
                "addi t0, {s}, 256",
                "vle64.v v28, (t0)",
                "vmacc.vv v18, v24, v28",
                "addi t0, {s}, 288",
                "vle64.v v28, (t0)",
                "vmacc.vv v20, v26, v28",
                "vsrl.vi v30, v4, 26",
                "vand.vx v4, v4, {m26}",
                "vadd.vv v6, v6, v30",
                "vsrl.vi v30, v12, 26",
                "vand.vx v12, v12, {m26}",
                "vadd.vv v14, v14, v30",
                "vsrl.vi v30, v6, 25",
                "vand.vx v6, v6, {m25}",
                "vadd.vv v8, v8, v30",
                "vsrl.vi v30, v14, 25",
                "vand.vx v14, v14, {m25}",
                "vadd.vv v16, v16, v30",
                "vsrl.vi v30, v8, 26",
                "vand.vx v8, v8, {m26}",
                "vadd.vv v10, v10, v30",
                "vsrl.vi v30, v16, 26",
                "vand.vx v16, v16, {m26}",
                "vadd.vv v18, v18, v30",
                "vsrl.vi v30, v10, 25",
                "vand.vx v10, v10, {m25}",
                "vadd.vv v12, v12, v30",
                "vsrl.vi v30, v18, 25",
                "vand.vx v18, v18, {m25}",
                "vadd.vv v20, v20, v30",
                "vsrl.vi v30, v12, 26",
                "vand.vx v12, v12, {m26}",
                "vadd.vv v14, v14, v30",
                "vsrl.vi v30, v20, 26",
                "vand.vx v20, v20, {m26}",
                "vadd.vv v22, v22, v30",
                "vsrl.vi v30, v22, 25",
                "vand.vx v22, v22, {m25}",
                "vmacc.vx v4, {n19}, v30",
                "vsrl.vi v30, v4, 26",
                "vand.vx v4, v4, {m26}",
                "vadd.vv v6, v6, v30",
                "addi t0, {o}, 0",
                "vse64.v v4, (t0)",
                "addi t0, {o}, 32",
                "vse64.v v6, (t0)",
                "addi t0, {o}, 64",
                "vse64.v v8, (t0)",
                "addi t0, {o}, 96",
                "vse64.v v10, (t0)",
                "addi t0, {o}, 128",
                "vse64.v v12, (t0)",
                "addi t0, {o}, 160",
                "vse64.v v14, (t0)",
                "addi t0, {o}, 192",
                "vse64.v v16, (t0)",
                "addi t0, {o}, 224",
                "vse64.v v18, (t0)",
                "addi t0, {o}, 256",
                "vse64.v v20, (t0)",
                "addi t0, {o}, 288",
                "vse64.v v22, (t0)",
                ".option pop",
                f = in(reg) f.0.as_ptr(),
                g = in(reg) g.0.as_ptr(),
                s = in(reg) g19.as_mut_ptr(),
                o = in(reg) out.0.as_mut_ptr(),
                m26 = in(reg) M26,
                m25 = in(reg) M25,
                n19 = in(reg) 19u64,
                out("t0") _,
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                out("v28") _, out("v29") _, out("v30") _, out("v31") _,
                options(nostack),
        );
    }
    out
}

/// Lane-wise `a + b` (not carried).
fn add(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| a.0[i] + b.0[i]))
}

/// Lane-wise `a - b + 4p` (not carried); `b` must be carried.
fn sub(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| {
        let limb = i / 4;
        let bias = match limb {
            0 => (1 << 28) - 76,
            _ if limb % 2 == 0 => (1 << 28) - 4,
            _ => (1 << 27) - 4,
        };
        a.0[i] + bias - b.0[i]
    }))
}

/// Lane `l` of the result is lane `I_l` of `a` (see [`super::ladder4`]).
fn perm<const IMM: i32>(a: &F4) -> F4 {
    F4(core::array::from_fn(|i| {
        let src = ((IMM >> (2 * (i % 4))) & 3) as usize;
        a.0[i - i % 4 + src]
    }))
}

/// Lane `l` from `b` where bit `l` of `MASK` is set, else from `a`.
fn blend<const MASK: i32>(a: &F4, b: &F4) -> F4 {
    F4(core::array::from_fn(|i| {
        if (MASK >> (i % 4)) & 1 == 1 {
            b.0[i]
        } else {
            a.0[i]
        }
    }))
}

/// Swaps lanes `(0, 1)` with `(2, 3)` when `bit` is 1 (masked exchange).
fn cswap(s: &F4, bit: u64) -> F4 {
    let mask = opaque_mask(Choice::from_bit(bit));
    let mut out = *s;
    for limb in out.0.as_chunks_mut::<4>().0 {
        let (lo, hi) = limb.split_at_mut(2);
        cswap_u64(mask, lo, hi);
    }
    out
}

fn from_lanes(f: &[Fe; 4]) -> F4 {
    F4(core::array::from_fn(|i| {
        let (limb, lane) = (i / 4, i % 4);
        let l = f[lane].0[limb / 2];
        if limb % 2 == 0 { l & M26 } else { l >> 26 }
    }))
}

fn lane(a: &F4, l: usize) -> Fe {
    Fe(core::array::from_fn(|i| {
        a.0[4 * (2 * i) + l] + (a.0[4 * (2 * i + 1) + l] << 26)
    }))
}

fn lane0(a: &F4) -> Fe {
    lane(a, 0)
}

fn lane1(a: &F4) -> Fe {
    lane(a, 1)
}

fn wipe(a: &mut F4) {
    crate::zeroize::zeroize_u64(&mut a.0);
}

super::ladder4::ladder4!();

/// X25519 with an already clamped scalar.
///
/// # Panics
///
/// Panics if RVV 1.0 is unavailable (a dispatch bug).
pub(super) fn x25519(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    assert!(available(), "RVV backend without CPU support");
    ladder(k, u)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The largest limbs of a carried element (even, odd).
    const MAX: [u64; 2] = [(1 << 26) + (1 << 15) - 1, (1 << 25) + (1 << 15) - 1];

    fn max_f4() -> F4 {
        F4(core::array::from_fn(|i| MAX[(i / 4) % 2]))
    }

    fn rand_f4(st: &mut u64) -> F4 {
        F4(core::array::from_fn(|i| {
            *st ^= *st << 13;
            *st ^= *st >> 7;
            *st ^= *st << 17;
            *st % (MAX[(i / 4) % 2] + 1)
        }))
    }

    /// Lane `l` as a portable element, accepting the wide carried limbs.
    fn fe(a: &F4, l: usize) -> Fe {
        lane(a, l)
    }

    /// Products, sums and differences at the limb bounds agree with the
    /// portable field arithmetic.
    #[test]
    fn field_ops_match_portable_at_bounds() {
        if !available() {
            return;
        }
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut v = std::vec![max_f4(), F4([0; 40])];
        for _ in 0..6 {
            v.push(rand_f4(&mut st));
        }
        for x in &v {
            for y in &v {
                let m = mul(x, y);
                let s = carry(&add(x, y));
                let d = carry(&sub(x, y));
                let ss = mul(&s, &s);
                for l in 0..4 {
                    let (a, b) = (fe(x, l), fe(y, l));
                    assert_eq!(fe(&m, l).to_bytes(), a.mul(&b).to_bytes());
                    assert_eq!(fe(&s, l).to_bytes(), a.add(&b).to_bytes());
                    assert_eq!(fe(&d, l).to_bytes(), a.sub(&b).to_bytes());
                    assert_eq!(fe(&ss, l).to_bytes(), a.add(&b).square().to_bytes());
                }
            }
        }
    }
}
