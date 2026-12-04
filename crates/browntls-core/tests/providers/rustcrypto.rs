//! The provider under test: `browntls_core::crypto::rustcrypto`.
//!
//! Included as `mod prov` by the RustCrypto handshake targets; the shared
//! cases in `tests/cases/` and the helpers in `tests/common/` reach provider
//! items only through this module.
#![allow(dead_code, unreachable_pub, unused_imports)]

pub use browntls_core::crypto::rustcrypto::*;

/// The provider's own `default_provider`, which [`default_provider`] below
/// shadows: the library defaults that `tests/cases/default_policy.rs`
/// checks.
pub use browntls_core::crypto::rustcrypto::default_provider as library_default_provider;

/// The provider the shared cases run on: [`ALL_CIPHER_SUITES`] and
/// [`COMPAT_KX_GROUPS`], the lists of the defaults before they became TLS
/// 1.3 suites and X25519MLKEM768 alone, so that the cases keep exercising
/// TLS 1.2 and the classical groups. It shadows the provider's own
/// `default_provider`, [`library_default_provider`].
pub fn default_provider() -> browntls_core::crypto::CryptoProvider {
    browntls_core::crypto::CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: COMPAT_KX_GROUPS.to_vec(),
        ..browntls_core::crypto::rustcrypto::default_provider()
    }
}

/// The provider's name, for messages.
pub const NAME: &str = "rustcrypto";

/// Whether the provider's key loader signs with RSA keys. RustCrypto's does
/// not (`KeyProvider::load_private_key` rejects RSA keys).
pub const SIGNS_RSA: bool = false;
