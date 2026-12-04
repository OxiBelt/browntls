//! Supplemental data (RFC 4680) in TLS 1.2, and the extensions that use it:
//! `user_mapping` (RFC 4681) and `client_authz` and `server_authz` (RFC
//! 5878).
//!
//! This target runs the cases in `cases/supplemental_data.rs` with the
//! native provider; `supplemental_data.rs` runs them with the RustCrypto
//! provider.

#![cfg(all(feature = "native", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/supplemental_data.rs");
