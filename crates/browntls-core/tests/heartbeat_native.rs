//! The Heartbeat extension (RFC 6520) over TLS 1.2 and TLS 1.3 (buffered,
//! unbuffered and kernel offload) and over DTLS 1.2 and DTLS 1.3.
//!
//! This target runs the cases in `cases/heartbeat.rs` and
//! `cases/heartbeat_dtls.rs` with the native provider; `heartbeat.rs`
//! runs them with the RustCrypto provider.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/heartbeat.rs");
include!("cases/heartbeat_dtls.rs");
