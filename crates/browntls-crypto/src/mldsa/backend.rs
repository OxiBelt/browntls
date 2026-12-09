//! Run-time selection of the polynomial-arithmetic backend.
//!
//! [`Engine`] is the only way the signing, verification and key-generation
//! code reaches the polynomial arithmetic: the NTT and its inverse,
//! pointwise products, the modular reductions, the rounding steps of
//! signing and verification, the masked swaps of `SampleInBall` and the
//! uniform rejection filter of `ExpandA`.
//! Every backend computes these functions bit for bit like the portable
//! code, for the input ranges the portable functions document.

use super::params::ParameterSet;
use super::poly::{self, N, Poly};
use super::rounding;
use crate::Error;
use crate::accel::load::Stream;

/// A polynomial-arithmetic backend for ML-DSA.
///
/// [`Backend::detect`] picks the best backend for the running CPU; keys use
/// it by default. Selecting a specific backend is intended for testing and
/// benchmarking; every backend computes bit-identical results.
///
/// The generated code of the SIMD backends was inspected once, for rustc
/// 1.100.0 release builds (`codegen-units = 1`) of `x86_64-unknown-linux-gnu`
/// (the AVX2 and AVX-512 functions) and `aarch64-unknown-linux-gnu` (NEON):
/// their only conditional branches were loop control on public counters,
/// bounds checks on public indices, the backend dispatch, the rejection
/// draw of `SampleInBall` and its SHAKE refills, and the CPU-feature cache.
/// The RVV kernels are inline assembly whose only branches are their
/// strip-mining loops and the choice between two variants by a public
/// flag; its Rust glue was compiled for riscv64 but not inspected. This
/// is a manual inspection, not a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Backend {
    /// Portable Rust (32-bit Montgomery arithmetic).
    Portable,
    /// x86-64 AVX2 (8 x i32 lanes; x86-64-v3).
    Avx2,
    /// x86-64 AVX-512 F/BW/DQ/VL (16 x i32 lanes; x86-64-v4).
    Avx512,
    /// aarch64 Advanced SIMD (4 x i32 lanes).
    Neon,
    /// RISC-V vector extension 1.0 (length-agnostic, any VLEN >= 128).
    Rvv,
}

impl Backend {
    /// All backends, best first. AVX2 comes before AVX-512: on the one
    /// AVX-512 machine measured (a 2.1 GHz Xeon), signing and verification
    /// were not consistently faster with 512-bit vectors (within the 10%
    /// noise of that machine) and key generation was slower. AVX-512 stays
    /// selectable and is an alternate for load-aware routing.
    pub const ALL: [Self; 5] = [
        Self::Avx2,
        Self::Avx512,
        Self::Neon,
        Self::Rvv,
        Self::Portable,
    ];

    /// Returns the best backend available on this CPU.
    #[must_use]
    pub fn detect() -> Self {
        crate::accel::select::<Self>()
    }

    /// Returns whether this backend can run on this CPU.
    #[must_use]
    pub fn is_available(self) -> bool {
        let f = crate::cpu::features();
        let x86 = cfg!(all(target_arch = "x86_64", target_feature = "sse2"));
        match self {
            Self::Portable => true,
            Self::Avx2 => x86 && f.x86_avx2(),
            Self::Avx512 => x86 && f.x86_avx2() && f.x86_avx512(),
            Self::Neon => {
                cfg!(all(target_arch = "aarch64", target_feature = "neon")) && f.arm_neon()
            }
            Self::Rvv => cfg!(target_arch = "riscv64") && f.rv_v(),
        }
    }

    /// Returns every backend available on this CPU (best first).
    pub fn available() -> impl Iterator<Item = Self> {
        Self::ALL.into_iter().filter(|b| b.is_available())
    }
}

impl crate::accel::Backends for Backend {
    const ALGORITHM: crate::accel::Algorithm = crate::accel::Algorithm::MlDsa;
    const PREFERENCE: &'static [Self] = &Self::ALL;

    fn available(self) -> bool {
        self.is_available()
    }

    fn uses(self) -> crate::accel::Uses {
        use crate::accel::Uses;
        match self {
            Self::Portable => Uses::PORTABLE,
            Self::Avx2 | Self::Avx512 | Self::Neon | Self::Rvv => Uses::SIMD,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Portable => "portable",
            Self::Avx2 => "AVX2",
            Self::Avx512 => "AVX-512",
            Self::Neon => "NEON",
            Self::Rvv => "RVV",
        }
    }

    fn streams() -> &'static [Stream] {
        &LOAD
    }
}

/// Load-aware routing state ([`crate::accel::load`]): one stream per
/// parameter set and operation, since each combination has its own cost.
/// [`stream`] finds the stream of an operation. A signature costs one
/// rejection-loop iteration or more, so signing costs are per iteration.
static LOAD: [Stream; 9] = [
    Stream::op("keygen (44)"),
    Stream::iterations("sign (44)"),
    Stream::op("verify (44)"),
    Stream::op("keygen (65)"),
    Stream::iterations("sign (65)"),
    Stream::op("verify (65)"),
    Stream::op("keygen (87)"),
    Stream::iterations("sign (87)"),
    Stream::op("verify (87)"),
];

/// A routed operation: its position among the streams of a parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Key generation from a seed, and the check of an expanded key (which
    /// does the same work).
    Keygen = 0,
    /// Signing (the whole rejection loop).
    Sign = 1,
    /// Verification.
    Verify = 2,
}

/// The stream of `op` with parameter set `P`.
pub(crate) fn stream<P: ParameterSet>(op: Op) -> &'static Stream {
    // The parameter sets have k = 4, 6 and 8 (the trait is sealed).
    const { assert!(P::K == 4 || P::K == 6 || P::K == 8) };
    &LOAD[3 * (P::K / 2 - 2) + op as usize]
}

/// Calls `$f` of the engine's backend module, or the portable `$portable`.
macro_rules! dispatch {
    ($e:expr, $f:ident($($arg:expr),*), $portable:expr) => {
        match $e.0 {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx2 => super::x86::avx2::$f($($arg),*),
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx512 => super::x86::avx512::$f($($arg),*),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Backend::Neon => super::aarch64::neon::$f($($arg),*),
            #[cfg(target_arch = "riscv64")]
            Backend::Rvv => super::riscv64::rvv::$f($($arg),*),
            _ => $portable,
        }
    };
}

/// A backend that has been verified to be available on this CPU.
///
/// Invariant: an `Engine` holding a SIMD backend is only constructed by
/// [`Engine::new`] / [`Engine::detect`] after the corresponding CPU feature was
/// detected. The architecture modules rely on this for the safety of calling
/// their `#[target_feature]` functions.
///
/// The type is `pub` only because the sealed parameter-set trait passes it
/// along; it is not reachable from outside the crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Engine(Backend);

#[cfg(test)]
std::thread_local! {
    /// The backend [`Engine::detect`] returns on this thread, if set
    /// ([`with_forced`]).
    static FORCED: core::cell::Cell<Option<Backend>> = const { core::cell::Cell::new(None) };
}

/// Runs `f` with [`Engine::detect`] returning `backend` on this thread, so
/// that tests written against the default constructors run on every
/// backend.
#[cfg(test)]
pub(crate) fn with_forced<R>(backend: Backend, f: impl FnOnce() -> R) -> R {
    assert!(backend.is_available());
    FORCED.set(Some(backend));
    let r = f();
    FORCED.set(None);
    r
}

impl Engine {
    pub(crate) fn detect() -> Self {
        #[cfg(test)]
        if let Some(b) = FORCED.get() {
            return Self(b);
        }
        Self(Backend::detect())
    }

    pub(crate) fn new(b: Backend) -> Result<Self, Error> {
        if b.is_available() {
            Ok(Self(b))
        } else {
            Err(Error::Unsupported)
        }
    }

    pub(crate) fn backend(self) -> Backend {
        self.0
    }

    /// Forward NTT ([`poly::ntt`]).
    pub(crate) fn ntt(self, p: &mut Poly) {
        dispatch!(self, ntt(p), poly::ntt(p))
    }

    /// Inverse NTT with the Montgomery factor ([`poly::invntt_tomont`]).
    pub(crate) fn invntt_tomont(self, p: &mut Poly) {
        dispatch!(self, invntt_tomont(p), poly::invntt_tomont(p))
    }

    /// `out = a * b 2^-32` coefficient-wise ([`poly::pointwise`]).
    pub(crate) fn pointwise(self, out: &mut Poly, a: &Poly, b: &Poly) {
        dispatch!(self, pointwise(out, a, b), poly::pointwise(out, a, b))
    }

    /// `acc += a * b 2^-32` coefficient-wise ([`poly::pointwise_acc`]).
    pub(crate) fn pointwise_acc(self, acc: &mut Poly, a: &Poly, b: &Poly) {
        dispatch!(
            self,
            pointwise_acc(acc, a, b),
            poly::pointwise_acc(acc, a, b)
        )
    }

    /// [`poly::reduce32`] on every coefficient.
    pub(crate) fn reduce(self, p: &mut Poly) {
        dispatch!(self, reduce(p), poly::reduce(p))
    }

    /// [`poly::freeze`] on every coefficient.
    pub(crate) fn freeze(self, p: &mut Poly) {
        dispatch!(self, freeze(p), poly::freeze_poly(p))
    }

    /// `z = centre(z + e)` and the norm check of `z`
    /// ([`rounding::add_centre_check`]).
    pub(crate) fn add_centre_check(self, z: &mut Poly, e: &Poly, bound: i32) -> i32 {
        dispatch!(
            self,
            add_centre_check(z, e, bound),
            rounding::add_centre_check(z, e, bound)
        )
    }

    /// `HighBits` of every coefficient ([`rounding::high_bits_poly`]).
    pub(crate) fn high_bits(self, w: &Poly, out: &mut Poly, gamma2: i32) {
        dispatch!(
            self,
            high_bits(w, out, gamma2),
            rounding::high_bits_poly(w, out, gamma2)
        )
    }

    /// The rejection checks and hints of one row of signing
    /// ([`rounding::hint_row`]).
    pub(crate) fn hint_row(
        self,
        w: &Poly,
        cs2: &Poly,
        ct0: &Poly,
        gamma2: i32,
        beta: i32,
        hints: &mut [u8; N],
    ) -> (i32, i32) {
        dispatch!(
            self,
            hint_row(w, cs2, ct0, gamma2, beta, hints),
            rounding::hint_row(w, cs2, ct0, gamma2, beta, hints)
        )
    }

    /// `UseHint` on every coefficient ([`rounding::use_hint_poly`]).
    pub(crate) fn use_hint(self, w: &mut Poly, hints: &[u8; N], gamma2: i32) {
        dispatch!(
            self,
            use_hint(w, hints, gamma2),
            rounding::use_hint_poly(w, hints, gamma2)
        )
    }

    /// `SampleInBall` ([`super::sample::sample_in_ball`]).
    pub(crate) fn sample_in_ball(self, ctilde: &[u8], tau: usize, c: &mut Poly) {
        dispatch!(
            self,
            sample_in_ball(ctilde, tau, c),
            super::sample::sample_in_ball(ctilde, tau, c)
        )
    }

    /// Uniform rejection filter of `RejNTTPoly` (public data,
    /// [`super::sample::rej_uniform`]).
    pub(crate) fn rej_uniform(self, out: &mut Poly, ctr: usize, buf: &[u8]) -> usize {
        dispatch!(
            self,
            rej_uniform(out, ctr, buf),
            super::sample::rej_uniform(out, ctr, buf)
        )
    }
}
