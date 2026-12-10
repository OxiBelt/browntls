//! SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073) signatures on
//! certificates, CRLs and OCSP responses, verified through the native
//! provider's defaults (`native::default_provider()`, whose certificate
//! path list is `native::DEFAULT_VERIFICATION_ALGS`), and refused by the
//! classical table `native::SUPPORTED_SIG_ALGS` and by the X.509-only
//! ML-DSA table `native::SUPPORTED_SIG_ALGS_WITH_ML_DSA`.
//!
//! Signatures come from three sources: the RFC 10073 Appendix E vectors
//! and the RFC 9909 Appendix C.3 certificate (made by neither this
//! library nor its dependencies), and certificates, CRLs and OCSP
//! responses signed here with `browntls_crypto::{slhdsa, composite_mldsa}`.
//! The `browntls-pki` tests verify the same encodings with independent
//! oracles (RustCrypto `slh-dsa` and the component crates). Certificates
//! are built with `browntls-pki/tests/common/x509_builder.rs`; SLH-DSA keys
//! are derived from fixed labels, composite keys are generated per test,
//! and nothing secret is committed.

#![cfg(all(feature = "native", feature = "std"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

#[path = "../../browntls-pki/tests/common/ml_dsa.rs"]
mod ml_dsa;
#[path = "../../browntls-pki/tests/common/ocsp_wire.rs"]
mod ocsp_wire;
#[path = "../../browntls-pki/tests/common/x509_builder.rs"]
mod x509;

#[path = "native_mldsa/support.rs"]
mod support;

#[path = "native_slhdsa_composite/handshake.rs"]
mod handshake;
#[path = "native_slhdsa_composite/keys.rs"]
mod keys;
#[path = "native_slhdsa_composite/paths.rs"]
mod paths;
#[path = "native_slhdsa_composite/revocation.rs"]
mod revocation;
#[path = "native_slhdsa_composite/vectors.rs"]
mod vectors;

use std::sync::Arc;

use browntls_core::crypto::{CryptoProvider, native};

pub use crate::keys::*;
pub use crate::support::*;

/// The native provider as it comes.
pub fn default_provider() -> Arc<CryptoProvider> {
    Arc::new(native::default_provider())
}

/// The native provider with the classical verification table (the off
/// switch).
pub fn classical_provider() -> Arc<CryptoProvider> {
    let mut provider = native::default_provider();
    provider.signature_verification_algorithms = native::SUPPORTED_SIG_ALGS;
    Arc::new(provider)
}

/// The native provider with the X.509-only ML-DSA table, which verifies
/// ML-DSA certificate paths and no composite or SLH-DSA ones.
pub fn ml_dsa_x509_provider() -> Arc<CryptoProvider> {
    let mut provider = native::default_provider();
    provider.signature_verification_algorithms = native::SUPPORTED_SIG_ALGS_WITH_ML_DSA;
    Arc::new(provider)
}
