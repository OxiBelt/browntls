//! Domain parameters of brainpoolP256r1 and brainpoolP384r1 (RFC 5639,
//! sections 3.4 and 3.6) and their [`Curve`] implementations.
//!
//! Only the standard hexadecimal constants are written down; the Montgomery
//! factors, inversion exponents, `a` and `3 b` in Montgomery form are derived
//! from them at compile time. The base-point tables live in `tables/`
//! (generated, validated by `tests::tables_match_generator`).
//!
//! Field and scalar multiplication is the generic word-by-word CIOS
//! Montgomery multiplication of `nist::mont`: the Brainpool primes have no
//! special form to exploit. Inversion is constant-time Bernstein–Yang
//! safegcd (`nist::safegcd` for the 256-bit moduli, `nist::wide::invert` for
//! the 384-bit ones), whose number of steps depends only on the modulus
//! size.

use super::tables;
use crate::nist::curve::{Affine, Curve, Fe, fe_from_canonical};
use crate::nist::mont;
use crate::nist::params::{wide_invert, wide_scalar_invert};
use crate::nist::safegcd;
use crate::zeroize::zeroize_u64;

const fn two<const N: usize>() -> [u64; N] {
    let mut t = [0u64; N];
    t[0] = 2;
    t
}

/// Implements [`Curve`] for a Brainpool parameter set with the generic
/// Montgomery multiplication; `extra` supplies the inversions.
macro_rules! define_curve {
    (
        $(#[$m:meta])*
        $name:ident, $n:literal, $bits:literal, $field_len:literal, $tables:ident,
        oid = $oid:expr,
        p = $p:literal, a = $a:literal, b = $b:literal, n = $order:literal,
        gx = $gx:literal, gy = $gy:literal,
        extra = { $($extra:item)* }
    ) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug)]
        pub(crate) struct $name;

        impl Curve<$n> for $name {
            const BITS: usize = $bits;
            const FIELD_LEN: usize = $field_len;
            const P: [u64; $n] = mont::from_hex($p);
            const P_INV: u64 = mont::neg_inv(Self::P[0]);
            const ONE: Fe<$n> = mont::r_mod(&Self::P);
            const R2: Fe<$n> = mont::r2_mod(&Self::P);
            const P_MINUS_2: [u64; $n] = mont::sub(&Self::P, &two()).0;
            const ORDER: [u64; $n] = mont::from_hex($order);
            const ORDER_INV: u64 = mont::neg_inv(Self::ORDER[0]);
            const ORDER_ONE: [u64; $n] = mont::r_mod(&Self::ORDER);
            const ORDER_R2: [u64; $n] = mont::r2_mod(&Self::ORDER);
            const ORDER_MINUS_2: [u64; $n] = mont::sub(&Self::ORDER, &two()).0;
            const A: Fe<$n> = fe_from_canonical::<Self, $n>(&mont::from_hex($a));
            const B: Fe<$n> = fe_from_canonical::<Self, $n>(&mont::from_hex($b));
            const G: Affine<$n> = Affine {
                x: fe_from_canonical::<Self, $n>(&mont::from_hex($gx)),
                y: fe_from_canonical::<Self, $n>(&mont::from_hex($gy)),
            };
            const OID: &'static [u8] = $oid;
            const COMB_WIDTH: usize = 4;
            const COMB_INTERLEAVE: usize = 4;
            const BASE_TABLE: &'static [Affine<$n>] = tables::$tables::BASE.as_flattened();
            const G_ODD: &'static [Affine<$n>; 16] = &tables::$tables::ODD;

            #[inline]
            fn mul(a: &Fe<$n>, b: &Fe<$n>) -> Fe<$n> {
                mont::mont_mul(a, b, &Self::P, Self::P_INV)
            }

            $($extra)*
        }
    };
}

define_curve! {
    /// brainpoolP256r1 (RFC 5639 section 3.4).
    BrainpoolP256r1, 4, 256, 32, bp256,
    // 1.3.36.3.3.2.8.1.1.7
    oid = &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
    p = "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
    a = "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
    b = "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
    n = "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
    gx = "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
    gy = "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
    extra = {
        #[inline]
        fn invert(a: &Fe<4>) -> Fe<4> {
            safegcd_mont_invert(a, &BP256_P_MODULUS, &BP256_P_R3, &Self::P, Self::P_INV)
        }

        #[inline]
        fn scalar_invert(a: &[u64; 4]) -> [u64; 4] {
            safegcd_mont_invert(a, &BP256_N_MODULUS, &BP256_N_R3, &Self::ORDER, Self::ORDER_INV)
        }
    }
}

define_curve! {
    /// brainpoolP384r1 (RFC 5639 section 3.6).
    BrainpoolP384r1, 6, 384, 48, bp384,
    // 1.3.36.3.3.2.8.1.1.11
    oid = &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b],
    p = "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
    a = "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
    b = "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
    n = "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
    gx = "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
    gy = "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
    extra = {
        #[inline]
        fn invert(a: &Fe<6>) -> Fe<6> {
            wide_invert::<Self, 6>(a)
        }

        #[inline]
        fn scalar_invert(a: &[u64; 6]) -> [u64; 6] {
            wide_scalar_invert::<Self, 6>(a)
        }
    }
}

/// `p` of brainpoolP256r1 prepared for safegcd inversion.
const BP256_P_MODULUS: safegcd::Modulus = safegcd::Modulus::new(&BrainpoolP256r1::P);
/// `n` of brainpoolP256r1 prepared for safegcd inversion.
const BP256_N_MODULUS: safegcd::Modulus = safegcd::Modulus::new(&BrainpoolP256r1::ORDER);
/// `R^3 mod p`: turns the plain inverse of `a R` into `a^-1 R`.
const BP256_P_R3: [u64; 4] = mont::mont_mul_const(
    &BrainpoolP256r1::R2,
    &BrainpoolP256r1::R2,
    &BrainpoolP256r1::P,
    BrainpoolP256r1::P_INV,
);
/// `R^3 mod n`.
const BP256_N_R3: [u64; 4] = mont::mont_mul_const(
    &BrainpoolP256r1::ORDER_R2,
    &BrainpoolP256r1::ORDER_R2,
    &BrainpoolP256r1::ORDER,
    BrainpoolP256r1::ORDER_INV,
);

/// Inversion in the Montgomery domain of the 256-bit modulus `m`:
/// `safegcd(a R) = a^-1 R^-1`, times `R^3` in Montgomery form, gives
/// `a^-1 R` (`0` maps to `0`). Constant time; the intermediate is wiped.
#[inline]
fn safegcd_mont_invert(
    a: &[u64; 4],
    modulus: &safegcd::Modulus,
    r3: &[u64; 4],
    m: &[u64; 4],
    m_inv: u64,
) -> [u64; 4] {
    let mut t = safegcd::invert(a, modulus);
    let out = mont::mont_mul(&t, r3, m, m_inv);
    zeroize_u64(&mut t);
    out
}
