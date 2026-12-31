//! Choosing a DTLS server's configuration from the client's ClientHello.

use core::fmt;

use super::state::{Dtls, Settings};
use crate::server::{ClientHello, ServerConfig};
use crate::sync::Arc;

/// Chooses a DTLS server's [`ServerConfig`] from the ClientHello: the DTLS
/// counterpart of [`server::Acceptor`], [`server::UnbufferedAcceptor`] and
/// [`quic::Acceptor`]. Set it with [`Settings::with_config_resolver`].
///
/// It is a callback because one DTLS handshake shows the server several
/// ClientHellos. A server that requires cookies (the default) keeps nothing
/// of the first one and may see the next one on another connection, so
/// [`Self::resolve`] is called for each: once for the ClientHello answered
/// with a HelloRetryRequest or HelloVerifyRequest, and again for the one
/// that returns the cookie, as well as for retransmissions of the former.
/// Only a DTLS 1.3 connection that is itself kept across its
/// HelloRetryRequest (a [`ServerConnection`](super::ServerConnection) used
/// without an acceptor, or [`Accepted::EchRetry`](super::Accepted::EchRetry))
/// keeps the choice too. An [`Acceptor`](super::Acceptor) sends some
/// HelloVerifyRequests, which commit to nothing, without asking: for a
/// cookie that is not valid, and, when DTLS 1.2 is the only version allowed,
/// for a first ClientHello in fragments.
/// Return a configuration that continues the handshake each time, which a
/// choice by server name does (a client repeats its name): the
/// HelloRetryRequest commits to a cipher suite and a group, and a second
/// configuration without them fails the handshake with `illegal_parameter`.
///
/// [`server::Acceptor`]: crate::server::Acceptor
/// [`server::UnbufferedAcceptor`]: crate::server::UnbufferedAcceptor
/// [`quic::Acceptor`]: crate::quic::Acceptor
pub trait ResolvesServerConfig: fmt::Debug + Send + Sync {
    /// Picks the configuration that answers `client_hello`, or `None` to
    /// refuse the client.
    ///
    /// Nothing in `client_hello` is authenticated, and before the cookie
    /// exchange its sender's address is not verified either: do little
    /// work, and keep nothing per call. With Encrypted Client Hello it is
    /// the outer ClientHello (its server name is the public name): the
    /// inner one is decrypted afterwards, with the keys of the
    /// configuration returned.
    ///
    /// A refusal ends the connection with `unrecognized_name`, or
    /// `access_denied` when the client named no server. An
    /// [`Acceptor`](super::Acceptor) sends that alert only to a client whose
    /// address its cookie verified, and otherwise ignores the ClientHello,
    /// as it does every first ClientHello that fails.
    ///
    /// This must not block: it runs within the call that reads the
    /// datagram. With an [`Acceptor`](super::Acceptor), as in the UDP
    /// servers, a choice that takes time (loading a certificate, say) can
    /// be put off by refusing the first ClientHello, which the client
    /// retransmits, and must then be ready for the one that returns the
    /// cookie: refusing that one is final.
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<ServerConfig>>;
}

impl Settings {
    /// Has `resolver` choose the configuration of each server connection
    /// from its ClientHello, for example by server name or ALPN offer.
    ///
    /// The configuration given to the server's constructor stays its default
    /// one: its random source makes the connection IDs, its
    /// `hello_retry_cookies` and clock check the cookies of an
    /// [`Acceptor`](super::Acceptor), and it is what the constructor checks.
    /// Nothing else of it is used for a connection unless the resolver
    /// returns it too.
    ///
    /// Each configuration the resolver returns is checked as the
    /// constructor checks the default one. Where the server requires
    /// cookies it must also hold the same `hello_retry_cookies` object
    /// (a clone of the [`Arc`]), since the cookie it issues comes back
    /// before it is chosen again. A configuration that fails these checks
    /// fails the connection with `internal_error`;
    /// [`Acceptor::accept`](super::Acceptor::accept) returns the error for a
    /// first ClientHello. The error is also logged as a warning (with the
    /// `logging` feature), which is all the UDP servers make of it.
    ///
    /// Two things are not checked. The clocks (`time_provider`) of all the
    /// configurations must agree, or cookies are refused as expired. And as
    /// for any servers that share a `ticketer` or `session_storage` (which a
    /// cloned [`ServerConfig`] does), a DTLS 1.3 session of one configuration
    /// resumes under another for the same server name: give configurations
    /// that differ in whom they admit, by client authentication for example,
    /// their own ones.
    ///
    /// A ClientHello that breaks a rule no configuration changes is refused
    /// before the resolver is called. With Encrypted Client Hello this
    /// includes the outer one, whose defects a connection that decrypts the
    /// inner one would otherwise not look at.
    ///
    /// This setting has no effect on clients.
    pub fn with_config_resolver(mut self, resolver: Arc<dyn ResolvesServerConfig>) -> Self {
        self.config_resolver = Some(resolver);
        self
    }
}

impl Dtls {
    /// A server only: what chooses its configuration, if not fixed.
    pub(crate) fn config_resolver(&self) -> Option<Arc<dyn ResolvesServerConfig>> {
        self.settings.config_resolver.clone()
    }
}
