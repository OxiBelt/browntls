//! DTLS 1.3 (RFC 9147) between browntls endpoints over a simulated
//! datagram network.
//!
//! This target runs the cases in `cases/dtls.rs` with the native provider;
//! `dtls.rs` runs them with the RustCrypto provider.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/dtls.rs");
include!("cases/dtls_pmtu.rs");
include!("cases/dtls_early_data.rs");
include!("cases/dtls_early_exporter.rs");
include!("cases/dtls_scope.rs");
include!("cases/dtls_post_handshake_auth.rs");
include!("cases/dtls_ech.rs");
include!("cases/dtls_pha_combos.rs");
include!("cases/dtls_ech_combos.rs");
include!("cases/dtls_config_resolver_ech.rs");
include!("cases/dtls_ech_key_log.rs");
include!("cases/dtls_ech_split.rs");
include!("cases/dtls_ech_srtp.rs");

include!("cases/dtls_attacks.rs");
include!("cases/dtls_cookie.rs");
include!("cases/dtls_config_resolver.rs");

include!("cases/dtls12.rs");
include!("cases/dtls12_psk.rs");
include!("cases/dtls_resumption_data.rs");
include!("cases/dtls_exported_authenticators.rs");
include!("cases/dtls_cid.rs");

include!("cases/dtls_rrc.rs");
include!("cases/dtls_rrc_new_path.rs");
include!("cases/dtls_srtp.rs");
