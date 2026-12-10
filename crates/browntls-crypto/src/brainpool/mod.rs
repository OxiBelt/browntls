//! The Brainpool curves brainpoolP256r1 and brainpoolP384r1 (RFC 5639):
//! ECDSA (FIPS 186-5, SEC 1) and ECDH.
//!
//! [`bp256`] and [`bp384`] have the API of the NIST curve modules
//! ([`crate::nist::p256`], [`crate::nist::p384`]) with the same names and
//! signatures, so code can be generic over both families: [`bp256::SecretKey`]
//! (generation, raw / RFC 5915 / PKCS#8 loading with the curve's
//! `namedCurve` OID, RFC 5915 encoding with or without the public key, ECDH),
//! [`bp256::PublicKey`] (SEC 1 uncompressed and compressed points,
//! `SubjectPublicKeyInfo`), [`bp256::SigningKey`] / [`bp256::Signature`]
//! (DER and fixed `r || s` forms) and the [`bp256::verify`] family. The
//! curves are named by `id-ecPublicKey` with the OIDs `brainpoolP256r1`
//! (1.3.36.3.3.2.8.1.1.7) and `brainpoolP384r1` (1.3.36.3.3.2.8.1.1.11).
//! The field and point arithmetic types of the NIST modules are not
//! offered.
//!
//! # Security
//!
//! The implementation is the generic code of [`crate::nist`] instantiated
//! with the Brainpool parameters, so the same properties hold:
//!
//! * Key generation, public key derivation, ECDH and signing are constant
//!   time in the private key and the nonce: fixed-window and comb scalar
//!   multiplication with Booth digits and masked table scans, complete
//!   projective formulas, constant-time (safegcd) inversion modulo `p` and
//!   `n`, and Montgomery arithmetic with masked reductions. An `Error`
//!   reveals only whether an input was valid.
//! * The curves' `a` is not `-3`, so the group law uses the general-`a`
//!   complete formulas of Renes, Costello and Batina (algorithms 1–3 of
//!   "Complete addition formulas for prime order elliptic curves",
//!   EUROCRYPT 2016), which have no exceptional cases on these prime-order
//!   curves; runs of doublings between complete additions use branch-free
//!   Jacobian doubling with `alpha = 3 X^2 + a Z^4`.
//! * Verification and point decoding are variable time, as all their inputs
//!   are public: interleaved wNAF double multiplication in Jacobian
//!   coordinates with explicit exceptional cases.
//! * Decoders reject coordinates `>= p`, points off the curve, the identity,
//!   hybrid point forms, scalars outside `[1, n - 1]`, signatures with `r` or
//!   `s` outside `[1, n - 1]`, non-minimal DER and curve OIDs other than the
//!   module's own. Since `n < p`, verification also accepts `x(R) = r + n`
//!   when that is below `p`, as FIPS 186-5 requires.
//! * Private scalars, nonces and their intermediate values are zeroised
//!   ([`crate::zeroize`]) when dropped; [`bp256::SecretKey::to_bytes`]
//!   returns a [`crate::zeroize::Zeroizing`] buffer.
//!
//! Nonces follow RFC 6979, hedged with 32 fresh random bytes by default
//! (RFC 6979 section 3.6); [`bp256::SigningKey::sign_deterministic`] is the
//! plain RFC 6979 derivation.
//!
//! # Performance
//!
//! Field arithmetic is the generic word-by-word CIOS Montgomery
//! multiplication on 64-bit limbs on every architecture: the Brainpool
//! primes are pseudo-random and have no shape a specialised reduction could
//! exploit. Fixed-base multiplication uses committed comb tables (Booth
//! width 4, interleave 4, `tables/`). There is no SIMD or BMI2/ADX backend
//! and the operations do not take part in load-aware routing
//! ([`crate::accel::load`]).

mod params;
mod tables;

pub mod bp256;
pub mod bp384;

#[cfg(test)]
mod tests;
