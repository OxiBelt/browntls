//! Starting client and server sessions over a caller's carrier.

use std::fmt;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::{Context, Poll};

use browntls_core::pki_types::ServerName;
use browntls_core::quic::{
    Accepted, Acceptor as CoreAcceptor, ClientConnection, Driver, Level, ServerConnection, Version,
};
use browntls_core::svcb::PreparedAttempt;
use browntls_core::{ClientConfig, ClientServerIdentity, Error as CoreError, ServerConfig};

use super::{CryptoIo, Error, Input, MAX_STEPS, Session};
use crate::common::{RevocationSource, coop};
#[cfg(feature = "ocsp")]
use crate::revocation::RevocationFetcher;

/// Shared client configuration for QUIC-TLS.
#[derive(Clone, Debug)]
pub struct Connector {
    config: Arc<ClientConfig>,
    source: RevocationSource,
}

impl Connector {
    /// Check local packet protection support before constructing transport
    /// parameters. The carrier still negotiates and authorizes paths.
    pub fn supports_quic_multipath(&self) -> bool {
        self.config.supports_quic_multipath()
    }

    /// Use this TLS configuration for each connection.
    pub fn new(config: Arc<ClientConfig>) -> Self {
        Self {
            config,
            source: RevocationSource::default(),
        }
    }

    /// Fetch certificate status when requested by the verifier.
    #[cfg(feature = "ocsp")]
    #[must_use]
    pub fn revocation_fetcher(mut self, fetcher: Arc<RevocationFetcher>) -> Self {
        self.source.set_fetcher(fetcher);
        self
    }

    /// Start a session with the original version and encoded local
    /// parameters. Drive [`Session::handshake`] to completion.
    pub fn connect<I: CryptoIo>(
        &self,
        name: ServerName<'static>,
        original: Version,
        params: Vec<u8>,
        io: I,
    ) -> Result<Session<I>, Error> {
        self.start(
            ClientConnection::new(self.config.clone(), original, name, params),
            io,
        )
    }

    /// Like [`Self::connect`], using RFC 9525 service identity matching.
    /// `identity` supplies the routing name sent as SNI and the reference
    /// identifiers checked against the server certificate.
    pub fn connect_with_identity<I: CryptoIo>(
        &self,
        identity: ClientServerIdentity,
        original: Version,
        params: Vec<u8>,
        io: I,
    ) -> Result<Session<I>, Error> {
        self.start(
            ClientConnection::new_with_identity(self.config.clone(), original, identity, params),
            io,
        )
    }

    /// Like [`Self::connect`], using a DNS service binding attempt that
    /// the caller prepared and validated. Refused unless the attempt's
    /// transport is QUIC.
    ///
    /// The TLS configuration and the identity are the attempt's own, from
    /// its `Resolution`. This connector's `ClientConfig` is not consulted.
    /// Its revocation fetcher applies.
    pub fn connect_prepared<I: CryptoIo>(
        &self,
        attempt: &PreparedAttempt,
        original: Version,
        params: Vec<u8>,
        io: I,
    ) -> Result<Session<I>, Error> {
        self.start(attempt.quic_connection(original, params), io)
    }

    /// Override the configuration's ALPN protocols for one connection.
    pub fn with_alpn(&self, alpn_protocols: Vec<Vec<u8>>) -> ConnectorWithAlpn<'_> {
        ConnectorWithAlpn {
            inner: self,
            alpn_protocols,
        }
    }

    fn start<I: CryptoIo>(
        &self,
        conn: Result<ClientConnection, CoreError>,
        io: I,
    ) -> Result<Session<I>, Error> {
        let driver = conn.and_then(Driver::client).map_err(Error::Core)?;
        let mut session = Session::new(driver, io);
        session.revocation = self.source.for_stream();
        Ok(session)
    }
}

/// A [`Connector`] with per-connection ALPN protocols. See
/// [`Connector::with_alpn`].
#[derive(Debug)]
pub struct ConnectorWithAlpn<'c> {
    inner: &'c Connector,
    alpn_protocols: Vec<Vec<u8>>,
}

impl ConnectorWithAlpn<'_> {
    /// [`Connector::connect`] with these ALPN protocols.
    pub fn connect<I: CryptoIo>(
        self,
        name: ServerName<'static>,
        original: Version,
        params: Vec<u8>,
        io: I,
    ) -> Result<Session<I>, Error> {
        let conn = ClientConnection::new_with_alpn(
            self.inner.config.clone(),
            original,
            name,
            params,
            self.alpn_protocols,
        );
        self.inner.start(conn, io)
    }

    /// [`Connector::connect_with_identity`] with these ALPN protocols.
    pub fn connect_with_identity<I: CryptoIo>(
        self,
        identity: ClientServerIdentity,
        original: Version,
        params: Vec<u8>,
        io: I,
    ) -> Result<Session<I>, Error> {
        let conn = ClientConnection::new_with_identity_and_alpn(
            self.inner.config.clone(),
            original,
            identity,
            params,
            self.alpn_protocols,
        );
        self.inner.start(conn, io)
    }
}

/// Shared server configuration for QUIC-TLS.
#[derive(Clone, Debug)]
pub struct Acceptor {
    config: Arc<ServerConfig>,
    source: RevocationSource,
}

impl Acceptor {
    /// Check local packet protection support before constructing transport
    /// parameters. The carrier still negotiates and authorizes paths.
    pub fn supports_quic_multipath(&self) -> bool {
        self.config.supports_quic_multipath()
    }

    /// Use this TLS configuration for each connection.
    pub fn new(config: Arc<ServerConfig>) -> Self {
        Self {
            config,
            source: RevocationSource::default(),
        }
    }

    /// Fetch certificate status when requested by the verifier.
    #[cfg(feature = "ocsp")]
    #[must_use]
    pub fn revocation_fetcher(mut self, fetcher: Arc<RevocationFetcher>) -> Self {
        self.source.set_fetcher(fetcher);
        self
    }

    /// Start a fixed-configuration session with 0-RTT rejected by default.
    /// Supply local parameters for the selected version, even if the
    /// client's `original` version differs. Drive [`Session::handshake`].
    pub fn accept<I: CryptoIo>(
        &self,
        original: Version,
        params: Vec<u8>,
        io: I,
    ) -> Result<Session<I>, Error> {
        let conn =
            ServerConnection::new(self.config.clone(), original, params).map_err(Error::Core)?;
        let driver = Driver::server(conn).map_err(Error::Core)?;
        let mut session = Session::new(driver, io);
        session.revocation = self.source.for_stream();
        Ok(session)
    }
}

/// A server waiting for a ClientHello or for a configuration decision.
/// The carrier and progress survive cancellation of [`Self::accept`].
#[must_use = "drive acceptance before choosing a configuration"]
pub struct PendingAcceptance<I> {
    io: I,
    original: Version,
    acceptor: CoreAcceptor,
    input: Input,
    accepted: Option<Accepted>,
    failed: bool,
    source: RevocationSource,
}

impl<I> fmt::Debug for PendingAcceptance<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAcceptance")
            .field("accepted", &self.accepted.is_some())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<I: CryptoIo> PendingAcceptance<I> {
    /// Begin reading Initial CRYPTO under the client's original version.
    pub fn new(original: Version, io: I) -> Self {
        Self {
            io,
            original,
            acceptor: CoreAcceptor::new(original),
            input: Input::default(),
            accepted: None,
            failed: false,
            source: RevocationSource::default(),
        }
    }

    /// Supply a fetcher for the session created by [`Self::into_session`].
    #[cfg(feature = "ocsp")]
    #[must_use = "attach the returned acceptance to use the fetcher"]
    pub fn revocation_fetcher(mut self, fetcher: Arc<RevocationFetcher>) -> Self {
        self.source.set_fetcher(fetcher);
        self
    }

    /// Inspect the carrier.
    pub fn io(&self) -> &I {
        &self.io
    }

    /// Drive the transport, preserving its queues and pending registrations.
    pub fn io_mut(&mut self) -> &mut I {
        &mut self.io
    }

    /// The unauthenticated hello, if complete. With ECH this is the outer
    /// hello. Install a 0-RTT check here before [`Self::into_session`].
    pub fn accepted_mut(&mut self) -> Option<&mut Accepted> {
        self.accepted.as_mut()
    }

    /// Poll until the first ClientHello is available. Repeated calls
    /// after success consume nothing. Errors are terminal.
    pub fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if self.failed {
            return Poll::Ready(Err(Error::Misuse("acceptance already failed")));
        }
        if self.accepted.is_some() {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..MAX_STEPS {
            let result = ready!(coop::budgeted(cx, |cx| self.poll_read(cx)));
            match result {
                Ok(Some(hello)) => {
                    self.accepted = Some(hello);
                    return Poll::Ready(Ok(()));
                }
                Ok(None) => (),
                Err(err) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Accepted>, Error>> {
        ready!(self.input.poll_fill(cx, &mut self.io, Level::Initial))?;
        let bytes = self.input.remaining();
        let hello = self.acceptor.read_hs(bytes).map_err(Error::from_core)?;
        self.input.consume(bytes.len())?;
        Poll::Ready(Ok(hello))
    }

    /// Wait for the first ClientHello. Safe to cancel and resume.
    pub async fn accept(&mut self) -> Result<(), Error> {
        poll_fn(|cx| self.poll_accept(cx)).await
    }

    /// Finish configuration with local parameters for the carrier's
    /// selected version. Consumes the pending acceptance, including its
    /// carrier on failure. Validate effective parameters through the
    /// carrier when driving the returned session.
    pub fn into_session(
        self,
        config: Arc<ServerConfig>,
        params: Vec<u8>,
    ) -> Result<Session<I>, Error> {
        let hello = self
            .accepted
            .ok_or(Error::Misuse("no accepted ClientHello"))?;
        let driver =
            Driver::accepted(hello, config, self.original, params).map_err(Error::from_core)?;
        let mut session = Session::new(driver, self.io);
        session.revocation = self.source.for_stream();
        Ok(session)
    }
}
