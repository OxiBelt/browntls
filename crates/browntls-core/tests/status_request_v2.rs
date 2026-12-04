//! Multiple certificate status requests (RFC 6961, `status_request_v2`
//! and `ocsp_multi`), TLS 1.2 and DTLS 1.2 only.
//!
//! This target runs the cases in `cases/status_request_v2.rs` with the
//! RustCrypto provider; `status_request_v2_native.rs` runs them with the
//! native provider.

#![cfg(all(feature = "rustcrypto", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
mod prov;

mod common;

#[path = "../../browntls-pki/tests/common/ocsp_wire.rs"]
mod ocsp_wire;

fn digests() -> browntls_core::revocation::RevocationDigests {
    browntls_core::revocation::RevocationDigests::rustcrypto()
}

include!("cases/status_request_v2.rs");
