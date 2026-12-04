//! Stream TLS is unaffected by DTLS-SRTP (RFC 5764).
//!
//! This target runs the cases in `cases/srtp_stream.rs` with the RustCrypto
//! provider.

#![cfg(feature = "rustcrypto")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
mod prov;

mod common;

include!("cases/srtp_stream.rs");
