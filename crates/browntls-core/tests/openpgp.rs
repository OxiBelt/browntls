//! OpenPGP certificates in TLS 1.2 (RFC 6091, the `cert_type` extension).
//!
//! This target runs the cases in `cases/openpgp.rs` with the RustCrypto
//! provider; `openpgp_native.rs` runs them with the native provider.

#![cfg(all(feature = "rustcrypto", feature = "openpgp"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
mod prov;

mod common;

include!("cases/openpgp.rs");
