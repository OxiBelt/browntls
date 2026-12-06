//! The TLS 1.2 PSK cipher suites (RFC 4279, RFC 5487, RFC 5489, RFC 6655,
//! RFC 7905, RFC 8442) between a browntls client and server.
//!
//! This target runs the cases in `cases/tls12_psk.rs` with the RustCrypto
//! provider; `tls12_psk_native.rs` runs them with the native provider.

#![cfg(all(feature = "rustcrypto", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
mod prov;

mod common;

include!("cases/tls12_psk.rs");
