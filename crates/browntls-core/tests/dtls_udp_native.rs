//! The blocking DTLS 1.3 API over loopback UDP sockets.
//!
//! This target runs the cases in `cases/dtls_udp.rs`,
//! `cases/dtls_udp_pha.rs`, `cases/dtls_udp_early.rs`,
//! `cases/dtls_udp_key_update.rs`, `cases/dtls_udp_idle.rs`,
//! `cases/dtls_udp_restart.rs`, `cases/dtls_udp_config_resolver.rs`,
//! `cases/dtls_udp_exported_authenticators.rs` and `cases/dtls_udp_srtp.rs`
//! with the native provider;
//! `dtls_udp.rs` runs them with the RustCrypto provider. The
//! Encrypted Client Hello cases in `cases/dtls_udp_ech.rs` and
//! `cases/dtls_udp_ech_split.rs` need the native HPKE and run here only.

#![cfg(all(feature = "native", feature = "std"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/dtls_udp.rs");
include!("cases/dtls_udp_new_path_cid.rs");
include!("cases/dtls_udp_pha.rs");
include!("cases/dtls_udp_early.rs");
include!("cases/dtls_udp_key_update.rs");
include!("cases/dtls_udp_idle.rs");
include!("cases/dtls_udp_resumption_data.rs");
include!("cases/dtls_udp_restart.rs");
include!("cases/dtls_udp_config_resolver.rs");
include!("cases/dtls_udp_revocation.rs");
include!("cases/dtls_udp_exported_authenticators.rs");
include!("cases/dtls_udp_srtp.rs");
include!("cases/dtls_udp_ech.rs");
include!("cases/dtls_udp_ech_split.rs");
include!("cases/dtls_udp_ech_split_migration.rs");
