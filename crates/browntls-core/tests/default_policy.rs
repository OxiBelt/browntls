//! The library defaults: TLS 1.3 and DTLS 1.3 alone, the three TLS 1.3
//! AEAD suites and X25519MLKEM768 alone, with and without client
//! certificates, what they refuse, and the opt-ins.
//!
//! This target runs the cases in `cases/default_policy.rs` with the
//! RustCrypto provider; `default_policy_native.rs` runs them with the native
//! provider.

#![cfg(all(feature = "rustcrypto", feature = "std"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
mod prov;

mod common;

include!("cases/default_policy.rs");
