//! The Heartbeat extension (RFC 6520) over TLS 1.2 and TLS 1.3 (buffered,
//! unbuffered and kernel offload) and over DTLS 1.2 and DTLS 1.3.
//!
//! This target runs the cases in `cases/heartbeat.rs` and
//! `cases/heartbeat_dtls.rs` with the RustCrypto provider; `heartbeat_native.rs`
//! runs them with the native provider.

#![cfg(feature = "rustcrypto")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
mod prov;

mod common;

include!("cases/heartbeat.rs");
include!("cases/heartbeat_dtls.rs");
