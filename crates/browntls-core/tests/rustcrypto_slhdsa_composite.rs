//! SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073) signatures on
//! certificates, CRLs and OCSP responses, verified through the RustCrypto
//! provider's defaults (`rustcrypto::default_provider()`, whose certificate
//! path list is `rustcrypto::DEFAULT_VERIFICATION_ALGS`), and refused by
//! its classical table `rustcrypto::SUPPORTED_SIG_ALGS` and its X.509-only
//! ML-DSA table `rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA`.
//!
//! The provider verifies seventeen of the eighteen composites: it has no
//! Ed448, so `id-MLDSA87-Ed448-SHAKE256` is refused as an unsupported
//! algorithm wherever the native provider accepts it.
//!
//! Signatures come from the RFC 10073 Appendix E vectors and the RFC 9909
//! Appendix C.3 certificate (made by neither this library nor its
//! dependencies), from `browntls_crypto::{slhdsa, composite_mldsa}` (the
//! native provider's implementations) and from the RustCrypto crates
//! themselves (`slh-dsa`, `ml-dsa`, `rsa`, the ECDSA crates and
//! `ed25519-dalek`, signing with the Appendix E private keys), and every
//! one is checked against both providers (`differential.rs`), as are
//! composites whose traditional key the RFC rules out under a valid
//! ML-DSA component and a traditional signature that verifies on its own
//! (`forgeries.rs`). The CRL and OCSP cases are those of
//! `native_slhdsa_composite.rs` (`native_slhdsa_composite/revocation.rs`),
//! run here through this provider. SLH-DSA keys are derived from fixed
//! labels, composite keys are generated per test or are the published
//! Appendix E examples, and nothing secret is committed.

#![cfg(all(feature = "native", feature = "rustcrypto", feature = "std"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/rustcrypto.rs"]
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

#[path = "native_slhdsa_composite/keys.rs"]
mod keys;
#[path = "native_slhdsa_composite/revocation.rs"]
mod revocation;

#[path = "rustcrypto_slhdsa_composite/differential.rs"]
mod differential;
#[path = "rustcrypto_slhdsa_composite/forgeries.rs"]
mod forgeries;
#[path = "rustcrypto_slhdsa_composite/handshake.rs"]
mod handshake;
#[path = "rustcrypto_slhdsa_composite/paths.rs"]
mod paths;
#[path = "rustcrypto_slhdsa_composite/vectors.rs"]
mod vectors;

use std::sync::Arc;

use browntls_core::crypto::{CryptoProvider, native, rustcrypto};
use browntls_pki::{AlgorithmIdentifier, SignatureVerificationAlgorithm};

pub use crate::keys::*;
pub use crate::support::*;

/// The RustCrypto provider as it comes.
pub fn default_provider() -> Arc<CryptoProvider> {
    Arc::new(rustcrypto::default_provider())
}

/// The RustCrypto provider with the classical verification table (the off
/// switch).
pub fn classical_provider() -> Arc<CryptoProvider> {
    let mut provider = rustcrypto::default_provider();
    provider.signature_verification_algorithms = rustcrypto::SUPPORTED_SIG_ALGS;
    Arc::new(provider)
}

/// The RustCrypto provider with the X.509-only ML-DSA table, which verifies
/// ML-DSA certificate paths and no composite or SLH-DSA ones.
pub fn ml_dsa_x509_provider() -> Arc<CryptoProvider> {
    let mut provider = rustcrypto::default_provider();
    provider.signature_verification_algorithms = rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA;
    Arc::new(provider)
}

/// The native provider as it comes.
pub fn native_provider() -> Arc<CryptoProvider> {
    Arc::new(native::default_provider())
}

/// The one algorithm of `list` with `id` as both identifiers, if any.
fn find(
    list: &'static [&'static dyn SignatureVerificationAlgorithm],
    id: AlgorithmIdentifier,
) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    let found: Vec<_> = list
        .iter()
        .filter(|a| a.public_key_alg_id() == id && a.signature_alg_id() == id)
        .collect();
    assert!(found.len() <= 1, "{id:?}");
    found.first().map(|a| **a)
}

/// The RustCrypto default list's algorithm for `id` (`None` for the Ed448
/// composite).
pub fn rc_alg(id: AlgorithmIdentifier) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    find(rustcrypto::DEFAULT_VERIFICATION_ALGS, id)
}

/// The native default list's algorithm for `id`.
pub fn native_alg(id: AlgorithmIdentifier) -> &'static dyn SignatureVerificationAlgorithm {
    find(native::DEFAULT_VERIFICATION_ALGS, id).unwrap()
}

/// Whether `id` is the composite the provider does not support.
pub fn is_ed448(id: AlgorithmIdentifier) -> bool {
    id == browntls_pki::alg_id::MLDSA87_ED448_SHAKE256
}
