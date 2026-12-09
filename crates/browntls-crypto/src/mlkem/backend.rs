//! Run-time selection of the polynomial-arithmetic backend.

use super::params::ParameterSet;
use super::poly::{self, N, Poly};
use crate::Error;
use crate::accel::load::Stream;

/// A polynomial-arithmetic backend for ML-KEM.
///
/// [`Backend::detect`] picks the best backend for the running CPU; keys use
/// it by default. Selecting a specific backend is intended for testing and
/// benchmarking; every backend computes bit-identical results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Backend {
    /// Portable Rust (16-bit Montgomery/Barrett arithmetic).
    Portable,
    /// x86-64 AVX2 (16 x i16 lanes).
    Avx2,
    /// aarch64 Advanced SIMD (8 x i16 lanes).
    Neon,
    /// riscv64 RVV 1.0, vector-length agnostic (e16).
    Rvv,
}

impl Backend {
    /// All backends, best first.
    pub const ALL: [Self; 4] = [Self::Avx2, Self::Neon, Self::Rvv, Self::Portable];

    /// Returns the best backend available on this CPU.
    #[must_use]
    pub fn detect() -> Self {
        crate::accel::select::<Self>()
    }

    /// Returns whether this backend can run on this CPU.
    #[must_use]
    pub fn is_available(self) -> bool {
        let f = crate::cpu::features();
        match self {
            Self::Portable => true,
            Self::Avx2 => {
                cfg!(all(target_arch = "x86_64", target_feature = "sse2")) && f.x86_avx2()
            }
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
    const ALGORITHM: crate::accel::Algorithm = crate::accel::Algorithm::MlKem;
    const PREFERENCE: &'static [Self] = &[Self::Avx2, Self::Neon, Self::Rvv, Self::Portable];

    fn available(self) -> bool {
        self.is_available()
    }

    fn uses(self) -> crate::accel::Uses {
        use crate::accel::Uses;
        match self {
            Self::Portable => Uses::PORTABLE,
            Self::Avx2 => Uses::SIMD,
            Self::Neon => Uses::SIMD,
            Self::Rvv => Uses::SIMD,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Portable => "portable",
            Self::Avx2 => "AVX2",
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
/// [`stream`] finds the stream of an operation.
static LOAD: [Stream; 9] = [
    Stream::op("keygen (512)"),
    Stream::op("encaps (512)"),
    Stream::op("decaps (512)"),
    Stream::op("keygen (768)"),
    Stream::op("encaps (768)"),
    Stream::op("decaps (768)"),
    Stream::op("keygen (1024)"),
    Stream::op("encaps (1024)"),
    Stream::op("decaps (1024)"),
];

/// A routed operation: its position among the streams of a parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Key generation from a seed.
    Keygen = 0,
    /// Encapsulation.
    Encaps = 1,
    /// Decapsulation.
    Decaps = 2,
}

/// The stream of `op` with parameter set `P`.
pub(crate) fn stream<P: ParameterSet>(op: Op) -> &'static Stream {
    // The parameter sets have ranks 2, 3 and 4 (the trait is sealed).
    const { assert!(P::K >= 2 && P::K <= 4) };
    &LOAD[3 * (P::K - 2) + op as usize]
}

/// A backend that has been verified to be available on this CPU.
///
/// Invariant: an `Engine` holding a SIMD backend is only constructed by
/// [`Engine::new`] / [`Engine::detect`] after the corresponding CPU feature was
/// detected. The architecture modules rely on this for the safety of calling
/// their `#[target_feature]` functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Engine(Backend);

impl Engine {
    pub(crate) fn detect() -> Self {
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

    /// Forward NTT followed by Barrett reduction (`|a| < q` in).
    pub(crate) fn ntt(self, p: &mut Poly) {
        match self.0 {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx2 => super::x86::ntt(p),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Backend::Neon => super::aarch64::ntt(p),
            #[cfg(target_arch = "riscv64")]
            Backend::Rvv => super::riscv64::ntt(p),
            _ => poly::ntt(p),
        }
    }

    /// Inverse NTT including the `2^16 / 128` scaling.
    pub(crate) fn invntt(self, p: &mut Poly) {
        match self.0 {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx2 => super::x86::invntt(p),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Backend::Neon => super::aarch64::invntt(p),
            #[cfg(target_arch = "riscv64")]
            Backend::Rvv => super::riscv64::invntt(p),
            _ => poly::invntt(p),
        }
    }

    /// `r = reduce(sum a[i] o b[i])`.
    pub(crate) fn basemul_acc(self, r: &mut Poly, a: &[Poly], b: &[Poly]) {
        debug_assert!(a.len() == b.len() && a.len() <= 4);
        match self.0 {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx2 => super::x86::basemul_acc(r, a, b),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Backend::Neon => super::aarch64::basemul_acc(r, a, b),
            #[cfg(target_arch = "riscv64")]
            Backend::Rvv => super::riscv64::basemul_acc(r, a, b),
            _ => poly::basemul_acc(r, a, b),
        }
    }

    /// Barrett-reduces every coefficient.
    pub(crate) fn reduce(self, p: &mut Poly) {
        match self.0 {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx2 => super::x86::reduce(p),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Backend::Neon => super::aarch64::reduce(p),
            #[cfg(target_arch = "riscv64")]
            Backend::Rvv => super::riscv64::reduce(p),
            _ => poly::reduce(p),
        }
    }

    /// Multiplies every coefficient by `2^16` (Montgomery form).
    pub(crate) fn tomont(self, p: &mut Poly) {
        match self.0 {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx2 => super::x86::tomont(p),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Backend::Neon => super::aarch64::tomont(p),
            #[cfg(target_arch = "riscv64")]
            Backend::Rvv => super::riscv64::tomont(p),
            _ => poly::tomont(p),
        }
    }

    /// Uniform rejection sampling (public data).
    pub(crate) fn rej_uniform(self, out: &mut [i16; N], ctr: usize, buf: &[u8]) -> usize {
        match self.0 {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::Avx2 => super::x86::rej_uniform(out, ctr, buf),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Backend::Neon => super::aarch64::rej_uniform(out, ctr, buf),
            #[cfg(target_arch = "riscv64")]
            Backend::Rvv => super::riscv64::rej_uniform(out, ctr, buf),
            _ => poly::rej_uniform(out, ctr, buf),
        }
    }
}
