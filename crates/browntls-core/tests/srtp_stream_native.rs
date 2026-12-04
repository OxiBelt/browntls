//! Stream TLS is unaffected by DTLS-SRTP (RFC 5764).
//!
//! This target runs the cases in `cases/srtp_stream.rs` with the native
//! provider.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/srtp_stream.rs");
