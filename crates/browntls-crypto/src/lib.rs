//! Cryptographic primitives for browntls.
//!
//! Every algorithm has a portable, constant-time Rust implementation and, where
//! profitable, SIMD and hardware-accelerated backends selected at run time
//! through [`cpu::features`]:
//!
//! | Family | x86-64 (baseline x86-64-v3) | aarch64 | riscv64 |
//! |---|---|---|---|
//! | SHA-1 (HMAC-SHA1 for TLS 1.2 CBC suites only) | SHA-NI | SHA1 | Zbb |
//! | SHA-2 | SHA-NI, AVX2+BMI2 | SHA2, SHA512 | Zvknha/Zvknhb, Zknh |
//! | SHA-3 / SHAKE | BMI; AVX2, AVX-512VL 4-way | SHA3 (EOR3/RAX1/XAR/BCAX), NEON 4-way | Zbb; RVV 4-way |
//! | AES / GHASH (GCM, and [`gcm::Ghash`] on its own; CCM uses the AES backends) | AES-NI+PCLMULQDQ, VAES | AES+PMULL | Zvkned+Zvkg/Zvbc, Zkne+Zbc/Zbkc |
//! | AES decryption (CBC) | AES-NI, VAES | AES | Zvkned, Zknd |
//! | ChaCha20 / Poly1305 | AVX2, AVX-512 | NEON | RVV |
//! | X25519 / Ed25519 | 64-bit, BMI2/ADX | 64-bit | 64-bit |
//! | X448 / Ed448 | 64-bit | 64-bit | 64-bit |
//! | P-256 / P-384 / P-521 | 64-bit Montgomery, BMI2/ADX (P-256) | 64-bit Montgomery | 64-bit Montgomery |
//! | brainpoolP256r1 / brainpoolP384r1 ([`brainpool`]) | 64-bit Montgomery | 64-bit Montgomery | 64-bit Montgomery |
//! | RSA | 64-bit Montgomery, BMI2/ADX | 64-bit Montgomery | 64-bit Montgomery |
//! | FFDHE | 64-bit Montgomery, BMI2/ADX (RSA kernels) | 64-bit Montgomery | 64-bit Montgomery |
//! | SRP-6a ([`srp`], RFC 5054) | 64-bit Montgomery, BMI2/ADX (RSA kernels) | 64-bit Montgomery | 64-bit Montgomery |
//! | ML-KEM | AVX2 NTT | NEON NTT | RVV NTT |
//! | ML-DSA | portable scalar | portable scalar | portable scalar |
//! | SLH-DSA | on SHA-2 above; SHAKE 4-way | on SHA-2 above; SHAKE 4-way | on SHA-2 above; SHAKE 4-way |
//!
//! [`tls_cbc`] implements the TLS 1.2 CBC record transform (MAC-then-encrypt
//! with a Lucky Thirteen-resistant constant-time check, and encrypt-then-MAC)
//! over a caller-supplied block cipher.
//!
//! [`mldsa`] implements ML-DSA signatures (FIPS 204, pure variant) in
//! portable scalar code; it has no SIMD backend yet.
//!
//! [`slhdsa`] implements SLH-DSA signatures (FIPS 205, pure and
//! HashSLH-DSA, all twelve parameter sets) with the RFC 9909 key encodings,
//! on the SHA-2 backends and the four-way Keccak backends.
//!
//! `composite_mldsa` implements the eighteen Composite ML-DSA signature
//! algorithms of RFC 10073 (ML-DSA paired with RSA, ECDSA or EdDSA) from
//! the crate's own components, with their X.509 and PKCS #8 encodings
//! (feature `alloc`).
//!
//! [`hpke`] implements Hybrid Public Key Encryption (RFC 9180, base mode)
//! from the primitives above.
//!
//! [`pwd`] implements the dragonfly password-authenticated key exchange of
//! TLS-PWD (RFC 8492) on P-256, P-384 and P-521, and its username
//! protection with AES-SIV ([`siv`], RFC 5297, on the AES backends).
//!
//! The crate is `no_std`, and allocation-free without its default features;
//! `alloc` adds the allocating APIs (HPKE `seal`/`open`, SLH-DSA `sign`,
//! Composite ML-DSA) and `std` (the default) adds runtime feature detection
//! on aarch64 and load-aware routing, which allocates per-backend key
//! copies. Unsafe code is denied crate-wide and allowed only in
//! architecture backend modules, CPU detection and the system-call
//! trampoline, each with documented safety invariants.
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

// x86-64-v3 is the minimum x86-64 level (docs/Platforms.md); browntls-pki
// carries the same check, so that builds without this crate (the RustCrypto
// provider alone) enforce it too. Keep the two identical.
// Soft-float targets (no SSE2: `x86_64-unknown-none`, `x86_64-unknown-uefi`,
// kernels and firmware) are exempt: their ABI excludes the vector registers,
// and they keep run-time detection. rustdoc's documentation and doctest passes
// are exempt so that it needs no flag; they generate no code of this crate.
// (Passing `--cfg doc` to rustc would also skip the check.)
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse2",
    not(doc),
    not(doctest),
    not(all(
        target_feature = "avx",
        target_feature = "avx2",
        target_feature = "bmi1",
        target_feature = "bmi2",
        target_feature = "cmpxchg16b",
        target_feature = "f16c",
        target_feature = "fma",
        target_feature = "lzcnt",
        target_feature = "movbe",
        target_feature = "popcnt",
        target_feature = "sse3",
        target_feature = "sse4.1",
        target_feature = "sse4.2",
        target_feature = "ssse3",
        target_feature = "xsave"
    ))
))]
compile_error!(
    "browntls requires x86-64-v3 (AVX2, BMI1, BMI2, FMA, MOVBE and the rest \
     of the level) on x86-64: build with RUSTFLAGS=\"-C target-cpu=x86-64-v3\" \
     (or a later level, or `native` on such a machine), or add \
     `[target.'cfg(all(target_arch = \"x86_64\", target_feature = \"sse2\"))'] \
     rustflags = [\"-C\", \"target-cpu=x86-64-v3\"]` to .cargo/config.toml"
);

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

pub mod accel;
pub mod cpu;
pub mod ct;
mod error;
pub mod rand;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
mod sys;
pub mod zeroize;

pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
pub mod tls12_prf;
pub mod tls_cbc;

pub mod der;

pub mod aead;
pub mod aes;
pub mod cbc;
pub mod ccm;
pub mod chacha;
pub mod gcm;

pub mod brainpool;
#[cfg(feature = "alloc")]
pub mod composite_mldsa;
pub mod curve25519;
pub mod curve448;
pub mod ffdhe;
pub mod mldsa;
pub mod mlkem;
pub mod nist;
pub mod pwd;
pub mod rsa;
pub mod siv;
pub mod slhdsa;
pub mod srp;

pub use error::Error;
