//! brainpoolP256r1 (RFC 5639): ECDSA and ECDH, with the same API as
//! [`crate::nist::p256`].
//!
//! ECDSA on this curve pairs with SHA-256 ([`TLS_HASH`]), as in the TLS 1.3
//! scheme `ecdsa_brainpoolP256r1tls13_sha256` (RFC 8734) and the composite
//! ML-DSA algorithm `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` (RFC 10073);
//! any supported hash is accepted. Backend: portable 64-bit Montgomery
//! arithmetic on every architecture.

use super::params::BrainpoolP256r1;

crate::nist::api::direct_curve_module! {
    name = "brainpoolP256r1",
    curve = BrainpoolP256r1,
    limbs = 4,
    field_len = 32,
    tls_hash = Sha256
}
