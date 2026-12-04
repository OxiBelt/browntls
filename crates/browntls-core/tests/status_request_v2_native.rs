//! Multiple certificate status requests (RFC 6961, `status_request_v2`
//! and `ocsp_multi`), TLS 1.2 and DTLS 1.2 only.
//!
//! This target runs the cases in `cases/status_request_v2.rs` with the
//! native provider; `status_request_v2.rs` runs them with the RustCrypto
//! provider.

#![cfg(all(feature = "native", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

#[path = "../../browntls-pki/tests/common/ocsp_wire.rs"]
mod ocsp_wire;

fn digests() -> browntls_core::revocation::RevocationDigests {
    browntls_core::revocation::RevocationDigests::native()
}

include!("cases/status_request_v2.rs");
