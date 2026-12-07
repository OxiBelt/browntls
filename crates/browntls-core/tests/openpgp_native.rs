//! OpenPGP certificates in TLS 1.2 (RFC 6091, the `cert_type` extension).
//!
//! This target runs the cases in `cases/openpgp.rs` with the native
//! provider; `openpgp.rs` runs them with the RustCrypto provider.

#![cfg(all(feature = "native", feature = "openpgp"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/openpgp.rs");

#[path = "openpgp_native/srp.rs"]
mod srp;

#[path = "openpgp_native/pwd.rs"]
mod pwd;
