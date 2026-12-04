//! The provider under test: `browntls_core::crypto::native`.
//!
//! Included as `mod prov` by the native handshake targets; the shared cases
//! in `tests/cases/` and the helpers in `tests/common/` reach provider items
//! only through this module. The native provider mirrors the RustCrypto item
//! names; the one difference the cases rely on is bridged here rather than
//! in the provider: RustCrypto exports a rotating `Ticketer`, the native
//! provider only the AES-256-GCM `ticketer::AeadTicketProducer`, so
//! [`Ticketer`] wraps that in the crate's `TicketRotator` the same way.
#![allow(dead_code, unreachable_pub, unused_imports)]

use std::sync::Arc;

pub use browntls_core::crypto::native::*;

/// The provider's own `default_provider`, which [`default_provider`] below
/// shadows: the library defaults that `tests/cases/default_policy.rs`
/// checks.
pub use browntls_core::crypto::native::default_provider as library_default_provider;

/// The provider the shared cases run on: [`ALL_CIPHER_SUITES`] and
/// [`COMPAT_KX_GROUPS`], the lists of the defaults before they became TLS
/// 1.3 suites and X25519MLKEM768 alone, so that the cases keep exercising
/// TLS 1.2 and the classical groups. It shadows the provider's own
/// `default_provider`, [`library_default_provider`].
pub fn default_provider() -> browntls_core::crypto::CryptoProvider {
    browntls_core::crypto::CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: COMPAT_KX_GROUPS.to_vec(),
        ..browntls_core::crypto::native::default_provider()
    }
}

/// The provider's name, for messages.
pub const NAME: &str = "native";

/// Whether the provider's key loader signs with RSA keys.
pub const SIGNS_RSA: bool = true;

/// A rotating AES-256-GCM ticketer, built as `rustcrypto::Ticketer` is.
#[derive(Debug)]
pub struct Ticketer;

impl Ticketer {
    /// Ticket lifetime in seconds (as `rustcrypto::Ticketer`).
    const LIFETIME: u32 = 6 * 60 * 60;

    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Result<Arc<dyn browntls_core::server::ProducesTickets>, browntls_core::Error> {
        Ok(Arc::new(browntls_core::ticketer::TicketRotator::new(
            Self::LIFETIME,
            || Ok(Box::new(ticketer::AeadTicketProducer::new()?)),
        )?))
    }
}
