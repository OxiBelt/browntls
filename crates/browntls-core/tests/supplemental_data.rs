//! Supplemental data (RFC 4680) in TLS 1.2, and the extensions that use it:
//! `user_mapping` (RFC 4681) and `client_authz` and `server_authz` (RFC
//! 5878).
//!
//! This target runs the cases in `cases/supplemental_data.rs` with the
//! RustCrypto provider; `supplemental_data_native.rs` runs them with the
//! native provider.

#![cfg(all(feature = "rustcrypto", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
mod prov;

mod common;

include!("cases/supplemental_data.rs");
