//! Server configurations chosen from the ClientHello
//! (`dtls::Settings::with_config_resolver`) in the handshake programs.

use std::sync::Arc;

use browntls_core::server::ClientHello;
use browntls_core::{ServerConfig, dtls};

/// How the server gets its configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Choosing {
    /// It is created with it.
    Fixed,
    /// A resolver returns it for every ClientHello: nothing else changes.
    Resolved,
    /// A resolver refuses every ClientHello: no handshake completes.
    Refused,
}

impl Choosing {
    /// Bit 7 of the handshake `flags` sets a resolver. It refuses when the
    /// server `group` byte is odd and below 128, all of which mean every
    /// group.
    pub(super) fn read(flags: u8, group: u8) -> Self {
        match (flags & 128 != 0, group < 128 && group & 1 != 0) {
            (false, _) => Self::Fixed,
            (true, false) => Self::Resolved,
            (true, true) => Self::Refused,
        }
    }

    /// `settings` for a server created with `config`.
    pub(super) fn settings(
        self,
        settings: dtls::Settings,
        config: &Arc<ServerConfig>,
    ) -> dtls::Settings {
        let config = match self {
            Self::Fixed => return settings,
            Self::Resolved => Some(config.clone()),
            Self::Refused => None,
        };
        settings.with_config_resolver(Arc::new(Resolver(config)))
    }
}

#[derive(Debug)]
struct Resolver(Option<Arc<ServerConfig>>);

impl dtls::ResolvesServerConfig for Resolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<ServerConfig>> {
        assert!(!client_hello.cipher_suites().is_empty());
        self.0.clone()
    }
}
