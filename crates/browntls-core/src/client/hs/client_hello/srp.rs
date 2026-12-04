//! The SRP part of the ClientHello (RFC 5054 §2.5.1, §2.8.1): SRP suites
//! are offered only with credentials, and then with the `srp` extension.

use super::super::super::ClientConfig;
use crate::enums::CipherSuite;
#[cfg(all(feature = "tls12", feature = "native"))]
use crate::msgs::base::{Payload, PayloadU8};
#[cfg(all(feature = "tls12", feature = "native"))]
use crate::msgs::codec::Codec;
use crate::msgs::handshake::ClientExtensions;
use crate::suites::SupportedCipherSuite;

/// Whether `suite` may be offered: an SRP suite only with credentials (and
/// never in a build without SRP support).
pub(super) fn permits(config: &ClientConfig, suite: &SupportedCipherSuite) -> bool {
    #[cfg(all(feature = "tls12", feature = "native"))]
    {
        crate::srp::client_offers(config.srp.as_ref(), suite)
    }
    #[cfg(not(all(feature = "tls12", feature = "native")))]
    {
        let _ = config;
        !is_srp(suite)
    }
}

#[cfg(not(all(feature = "tls12", feature = "native")))]
fn is_srp(suite: &SupportedCipherSuite) -> bool {
    #[cfg(feature = "tls12")]
    if let SupportedCipherSuite::Tls12(suite) = suite {
        return suite.kx == crate::crypto::KeyExchangeAlgorithm::SRP;
    }
    let _ = suite;
    false
}

/// Adds the `srp` extension when an offered suite is an SRP one, which
/// [`permits`] allows with credentials only.
pub(super) fn offer(config: &ClientConfig, offered: &[CipherSuite], exts: &mut ClientExtensions) {
    #[cfg(all(feature = "tls12", feature = "native"))]
    if let Some(credentials) = &config.srp
        && offered.iter().any(|cs| {
            config.find_cipher_suite(*cs).is_some_and(|suite| {
                matches!(suite, SupportedCipherSuite::Tls12(s)
                    if s.kx == crate::crypto::KeyExchangeAlgorithm::SRP)
            })
        })
    {
        let name = PayloadU8::new(credentials.username().as_bytes().to_vec());
        exts.srp = Some(Payload::new(name.get_encoding()));
    }
    #[cfg(not(all(feature = "tls12", feature = "native")))]
    let _ = (config, offered, exts);
}
