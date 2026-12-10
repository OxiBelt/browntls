//! brainpoolP384r1 (RFC 5639): ECDSA and ECDH, with the same API as
//! [`crate::nist::p384`].
//!
//! ECDSA on this curve pairs with SHA-384 ([`TLS_HASH`]), as in the TLS 1.3
//! scheme `ecdsa_brainpoolP384r1tls13_sha384` (RFC 8734) and the composite
//! ML-DSA algorithm `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (RFC 10073);
//! any supported hash is accepted. Backend: portable 64-bit Montgomery
//! arithmetic on every architecture.

use super::params::BrainpoolP384r1;

crate::nist::api::direct_curve_module! {
    name = "brainpoolP384r1",
    curve = BrainpoolP384r1,
    limbs = 6,
    field_len = 48,
    tls_hash = Sha384
}
