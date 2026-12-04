//! The library defaults: TLS 1.3 and DTLS 1.3 alone, the three TLS 1.3
//! AEAD suites and X25519MLKEM768 alone, with and without client
//! certificates, what they refuse, and the opt-ins.
//!
//! This target runs the cases in `cases/default_policy.rs` with the native
//! provider; `default_policy.rs` runs them with the RustCrypto provider.

#![cfg(all(feature = "native", feature = "std"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/default_policy.rs");
