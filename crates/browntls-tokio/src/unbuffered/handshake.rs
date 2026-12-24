//! Starting unbuffered streams: [`TlsConnector`], [`TlsAcceptor`] and the
//! futures that drive their handshakes.

use std::fmt;
use std::future::Future;
use std::io;
use std::mem;
use std::ops::DerefMut;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::crypto::hpke::Hpke;
use browntls_core::ech::pem::{EchPem, EchPemError};
use browntls_core::ech::{EchConfig, EchMode, EchServerConfig};
use browntls_core::pki_types::ServerName;
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::svcb::PreparedAttempt;
use browntls_core::unbuffered::UnbufferedConnectionCommon;
use browntls_core::{ClientConfig, ClientServerIdentity, ServerConfig, SideData};
use tokio::io::{AsyncRead, AsyncWrite};

use super::buffers::{Incoming, Outgoing};
use super::driver::{ClientEarly, ServerEarly};
use super::lazy::poll_send_alert;
use super::{ClientTlsStream, ServerTlsStream, TlsStream};
use crate::client_early::{EarlyResult, RejectedEarlyDataPolicy};
use crate::common::{RevocationSource, coop};
use crate::pool::turn::QueryTurn;
use crate::pool::{SmartContextPool, SmartQueryPool};

/// A handshake in progress, or how it ended.
#[allow(clippy::large_enum_variant)]
pub(super) enum MidHandshake<IO, C> {
    // Keep the stream inline to avoid allocating a box on every handshake.
    Handshaking(TlsStream<IO, C>),
    /// Continuing a handshake failed before any I/O, with an alert to send
    /// before reporting `error`.
    SendAlert {
        io: IO,
        alert: Outgoing,
        error: io::Error,
    },
    /// Setting up the connection failed before any I/O.
    Error {
        io: IO,
        error: io::Error,
    },
    /// The future already returned.
    End,
}

impl<IO, C> MidHandshake<IO, C> {
    fn io(&self) -> Option<&IO> {
        match self {
            Self::Handshaking(stream) => Some(&stream.io),
            Self::SendAlert { io, .. } | Self::Error { io, .. } => Some(io),
            Self::End => None,
        }
    }

    fn io_mut(&mut self) -> Option<&mut IO> {
        match self {
            Self::Handshaking(stream) => Some(&mut stream.io),
            Self::SendAlert { io, .. } | Self::Error { io, .. } => Some(io),
            Self::End => None,
        }
    }
}

impl<IO, C, D> Future for MidHandshake<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>> + Unpin,
    D: SideData,
{
    type Output = Result<TlsStream<IO, C>, (io::Error, IO)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        coop::budgeted(cx, |cx| this.poll_handshake(cx))
    }
}

impl<IO, C, D> MidHandshake<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>> + Unpin,
    D: SideData,
{
    /// [`Future::poll`] within the task's budget.
    fn poll_handshake(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<TlsStream<IO, C>, (io::Error, IO)>> {
        let this = self;
        let mut stream = match mem::replace(this, Self::End) {
            Self::Handshaking(stream) => stream,
            Self::SendAlert {
                mut io,
                mut alert,
                error,
            } => {
                if poll_send_alert(&mut io, &mut alert, cx).is_pending() {
                    *this = Self::SendAlert { io, alert, error };
                    return Poll::Pending;
                }
                return Poll::Ready(Err((error, io)));
            }
            Self::Error { io, error } => return Poll::Ready(Err((error, io))),
            // Like any future, this one must not be polled after it returned
            // `Ready`; by then the transport has been handed back.
            #[allow(clippy::panic)]
            Self::End => panic!("TLS handshake future polled after completion"),
        };
        if stream.client_early.is_some() {
            return Poll::Ready(Ok(stream));
        }
        stream.begin_poll();
        match stream.poll_accept(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(stream)),
            Poll::Ready(Err(error)) => Poll::Ready(Err((error, stream.io))),
            Poll::Pending => {
                *this = Self::Handshaking(stream);
                Poll::Pending
            }
        }
    }
}

/// Starts client handshakes with a shared [`ClientConfig`], over the
/// unbuffered connection API; see the [module documentation](super).
///
/// Cheap to clone; create one per configuration and reuse it.
#[derive(Clone)]
pub struct TlsConnector {
    inner: Arc<ClientConfig>,
    early_data: bool,
    rejected_early_data: RejectedEarlyDataPolicy,
    revocation: RevocationSource,
    query: Option<(SmartQueryPool, i64)>,
    contexts: Option<SmartContextPool>,
}

impl TlsConnector {
    /// Connects using a prepared and validated DNS service binding attempt.
    ///
    /// The TLS configuration is the attempt's own: the `ClientConfig` given
    /// to the `Resolution`, with the ECH mode, resumption, 0-RTT and ALPN
    /// adjusted for the attempt. This connector's `ClientConfig` is not
    /// consulted. This connector's early-data, rejected-early-data and
    /// revocation settings and the normal unbuffered handshake and
    /// cancellation behavior apply.
    pub fn connect_prepared<IO>(&self, attempt: &PreparedAttempt, stream: IO) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.finish_connect(stream, attempt.unbuffered_client_connection(), |_| ())
    }

    /// Puts the reads and writes of this connector's streams in `pool`,
    /// with `priority`: the records they decrypt and encrypt wait for their
    /// turn. See [`crate::pool`].
    ///
    /// A read or write that waits for its turn and is given up while the
    /// stream lives on (a timeout around a read, say) keeps its permit from
    /// the whole pool until the stream is polled again or dropped.
    pub fn query_pool(mut self, pool: SmartQueryPool, priority: i64) -> Self {
        self.query = Some((pool, priority));
        self
    }

    /// Borrows the record buffers of this connector's streams from `pool`:
    /// a stream holds a buffer for received records, and one for records
    /// on their way out, only while it has bytes there, and gives it back
    /// wiped. Otherwise a stream keeps its buffers until it is dropped.
    /// See [`SmartContextPool`].
    pub fn context_pool(mut self, pool: SmartContextPool) -> Self {
        self.contexts = Some(pool);
        self
    }

    /// Enables returning before the handshake to write eligible 0-RTT
    /// data. Also enable it in [`ClientConfig`]. Off by default.
    ///
    /// Early data is replayable. Send only requests that are safe to repeat.
    pub fn early_data(mut self, enabled: bool) -> Self {
        self.early_data = enabled;
        self
    }

    /// Sets how the client handles early data the server declines.
    /// This does not enable early writes.
    pub fn rejected_early_data_policy(mut self, policy: RejectedEarlyDataPolicy) -> Self {
        self.rejected_early_data = policy;
        self
    }

    /// Replaces the ECH mode in `config` with the first usable configuration
    /// from `pem`, using the caller's HPKE `suites`.
    ///
    /// All other client settings are preserved. Real ECH requires TLS 1.3.
    pub fn from_ech_pem(
        mut config: ClientConfig,
        pem: &EchPem,
        suites: &[&'static dyn Hpke],
    ) -> Result<Self, EchPemError> {
        config.ech_mode = Some(EchMode::Enable(EchConfig::from_pem(pem, suites)?));
        Ok(Self::from(Arc::new(config)))
    }

    /// Answers the certificate status (OCSP) queries of this connector's
    /// connections with `fetcher`: during the handshake, and in the
    /// operations after it. Without one, such a query is answered as
    /// unavailable at once. See [`crate::revocation`].
    #[cfg(feature = "ocsp")]
    pub fn revocation_fetcher(
        mut self,
        fetcher: Arc<crate::revocation::RevocationFetcher>,
    ) -> Self {
        self.revocation.set_fetcher(fetcher);
        self
    }

    /// Connects over `stream` to the server named `domain`.
    ///
    /// `domain` is checked against the server's certificate and sent as SNI
    /// when it is a DNS name. The returned future resolves once the
    /// handshake completes, or earlier when [`Self::early_data`] is
    /// enabled and the selected PSK allows early writes.
    pub fn connect<IO>(&self, domain: ServerName<'static>, stream: IO) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_impl(domain, stream, None, |_| ())
    }

    /// Like [`connect`](Self::connect), letting `f` adjust the
    /// [`UnbufferedClientConnection`] before the first flight is sent.
    pub fn connect_with<IO, F>(&self, domain: ServerName<'static>, stream: IO, f: F) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedClientConnection),
    {
        self.connect_impl(domain, stream, None, f)
    }

    /// Connects using RFC 9525 service identity matching. `identity` supplies
    /// the routing name sent as SNI and the reference identifiers checked
    /// against the server certificate.
    pub fn connect_with_identity<IO>(
        &self,
        identity: ClientServerIdentity,
        stream: IO,
    ) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_identity_impl(identity, stream, None, |_| ())
    }

    /// Like [`connect_with_identity`](Self::connect_with_identity), adjusting
    /// the connection before its first flight is sent.
    pub fn connect_with_identity_and_callback<IO, F>(
        &self,
        identity: ClientServerIdentity,
        stream: IO,
        f: F,
    ) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedClientConnection),
    {
        self.connect_identity_impl(identity, stream, None, f)
    }

    /// Overrides the configuration's ALPN protocols for one connection.
    pub fn with_alpn(&self, alpn_protocols: Vec<Vec<u8>>) -> TlsConnectorWithAlpn<'_> {
        TlsConnectorWithAlpn {
            inner: self,
            alpn_protocols,
        }
    }

    /// The configuration new connections use.
    pub fn config(&self) -> &Arc<ClientConfig> {
        &self.inner
    }

    fn connect_impl<IO, F>(
        &self,
        domain: ServerName<'static>,
        stream: IO,
        alpn_protocols: Option<Vec<Vec<u8>>>,
        f: F,
    ) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedClientConnection),
    {
        let alpn = alpn_protocols.unwrap_or_else(|| self.inner.alpn_protocols.clone());
        self.finish_connect(
            stream,
            UnbufferedClientConnection::new_with_alpn(self.inner.clone(), domain, alpn),
            f,
        )
    }

    fn connect_identity_impl<IO, F>(
        &self,
        identity: ClientServerIdentity,
        stream: IO,
        alpn_protocols: Option<Vec<Vec<u8>>>,
        f: F,
    ) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedClientConnection),
    {
        let alpn = alpn_protocols.unwrap_or_else(|| self.inner.alpn_protocols.clone());
        self.finish_connect(
            stream,
            UnbufferedClientConnection::new_with_identity_and_alpn(
                self.inner.clone(),
                identity,
                alpn,
            ),
            f,
        )
    }

    fn finish_connect<IO, F>(
        &self,
        stream: IO,
        result: Result<UnbufferedClientConnection, browntls_core::Error>,
        f: F,
    ) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedClientConnection),
    {
        match result {
            Ok(mut conn) => {
                f(&mut conn);
                let has_early = self.early_data && conn.early_data_bytes_left() > 0;
                let mut stream =
                    TlsStream::new(stream, conn, Incoming::new(), self.revocation.for_stream());
                stream.query = QueryTurn::new(self.query.as_ref());
                stream.lend_from(self.contexts.as_ref());
                if has_early {
                    stream.client_early = Some(ClientEarly::new(self.rejected_early_data));
                    stream.client_early_result = EarlyResult::pending();
                }
                Connect(MidHandshake::Handshaking(stream))
            }
            Err(error) => Connect(MidHandshake::Error {
                io: stream,
                error: io::Error::other(error),
            }),
        }
    }
}

impl From<Arc<ClientConfig>> for TlsConnector {
    fn from(inner: Arc<ClientConfig>) -> Self {
        Self {
            inner,
            early_data: false,
            rejected_early_data: RejectedEarlyDataPolicy::default(),
            revocation: RevocationSource::default(),
            query: None,
            contexts: None,
        }
    }
}

impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnector")
            .field("early_data", &self.early_data)
            .field("rejected_early_data", &self.rejected_early_data)
            .field("revocation", &self.revocation)
            .field("query_priority", &self.query.as_ref().map(|query| query.1))
            .field("context_pool", &self.contexts)
            .finish_non_exhaustive()
    }
}

/// A [`TlsConnector`] with per-connection ALPN protocols; see
/// [`TlsConnector::with_alpn`].
pub struct TlsConnectorWithAlpn<'c> {
    inner: &'c TlsConnector,
    alpn_protocols: Vec<Vec<u8>>,
}

impl TlsConnectorWithAlpn<'_> {
    /// [`TlsConnector::connect`] with these ALPN protocols.
    pub fn connect<IO>(self, domain: ServerName<'static>, stream: IO) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.inner
            .connect_impl(domain, stream, Some(self.alpn_protocols), |_| ())
    }

    /// [`TlsConnector::connect_with`] with these ALPN protocols.
    pub fn connect_with<IO, F>(self, domain: ServerName<'static>, stream: IO, f: F) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedClientConnection),
    {
        self.inner
            .connect_impl(domain, stream, Some(self.alpn_protocols), f)
    }

    /// [`TlsConnector::connect_with_identity`] with these ALPN protocols.
    pub fn connect_with_identity<IO>(
        self,
        identity: ClientServerIdentity,
        stream: IO,
    ) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.inner
            .connect_identity_impl(identity, stream, Some(self.alpn_protocols), |_| ())
    }

    /// [`TlsConnector::connect_with_identity_and_callback`] with these ALPN
    /// protocols.
    pub fn connect_with_identity_and_callback<IO, F>(
        self,
        identity: ClientServerIdentity,
        stream: IO,
        f: F,
    ) -> Connect<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedClientConnection),
    {
        self.inner
            .connect_identity_impl(identity, stream, Some(self.alpn_protocols), f)
    }
}

impl fmt::Debug for TlsConnectorWithAlpn<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnectorWithAlpn")
            .field("alpn_protocols", &self.alpn_protocols)
            .finish_non_exhaustive()
    }
}

/// Accepts server handshakes with a shared [`ServerConfig`], over the
/// unbuffered connection API; see the [module documentation](super).
///
/// Cheap to clone; create one per configuration and reuse it.
#[derive(Clone)]
pub struct TlsAcceptor {
    inner: Arc<ServerConfig>,
    early_data: bool,
    revocation: RevocationSource,
    query: Option<(SmartQueryPool, i64)>,
    contexts: Option<SmartContextPool>,
}

impl TlsAcceptor {
    /// Replaces the shared-mode ECH configuration in `config` with
    /// `decryption` keys and `retry` configurations, using the caller's
    /// HPKE `suites`.
    ///
    /// All other server settings are preserved. Shared mode requires
    /// `config.ech_backend` to be false.
    pub fn from_ech_pem(
        mut config: ServerConfig,
        decryption: &[EchPem],
        retry: &[EchPem],
        suites: &[&'static dyn Hpke],
    ) -> Result<Self, EchPemError> {
        config.ech = Some(Arc::new(EchServerConfig::from_pems(
            decryption, retry, suites,
        )?));
        Ok(Self::from(Arc::new(config)))
    }

    /// Answers the certificate status (OCSP) queries of this acceptor's
    /// connections (about client certificates) with `fetcher`: during the
    /// handshake, and in the operations after it (post-handshake
    /// authentication). Without one, such a query is answered as
    /// unavailable at once. See [`crate::revocation`].
    #[cfg(feature = "ocsp")]
    pub fn revocation_fetcher(
        mut self,
        fetcher: Arc<crate::revocation::RevocationFetcher>,
    ) -> Self {
        self.revocation.set_fetcher(fetcher);
        self
    }

    /// Fetches, with `fetcher`, the client certificates that TLS 1.2
    /// clients of this acceptor name by URL (RFC 6066 §5, with
    /// [`ServerConfig::client_certificate_url`](browntls_core::ServerConfig::client_certificate_url)
    /// set). Without one, such a handshake fails with
    /// `certificate_unobtainable`.
    ///
    /// Neither this crate nor `browntls-core` opens a connection to a URL:
    /// `fetcher` must authorize every destination the client names. See
    /// [`crate::certificate_url`].
    pub fn client_certificate_url_fetcher(
        mut self,
        fetcher: Arc<dyn crate::certificate_url::FetchClientCertificateUrl>,
    ) -> Self {
        self.revocation.set_certificate_url_fetcher(fetcher);
        self
    }

    /// Whether [`accept`](Self::accept) may return before the handshake
    /// completes, so the server can read the client's 0-RTT ("early") data
    /// and answer it without waiting for the client's Finished. Off by
    /// default.
    ///
    /// It does when the connection accepted early data, which `browntls-core`
    /// does in two cases: for a TLS 1.3 session resumed from the server's
    /// [session storage](ServerConfig::session_storage) (never from a
    /// stateless ticket) with a non-zero
    /// [`ServerConfig::max_early_data_size`], and for an external PSK
    /// configured to allow early data whose use the configuration's
    /// [`external_psk_replay_policy`](ServerConfig::external_psk_replay_policy)
    /// authorizes. `accept` then resolves once the server's flight is
    /// written and flushed, and on the returned stream:
    ///
    /// - [`TlsStream::early_data_reader`] reads the early data as it
    ///   arrives, and [`TlsStream::early_data`] shows what has arrived;
    /// - an ordinary read, a flush or a shutdown completes the handshake
    ///   first, and ordinary reads never return early data;
    /// - a write waits for the handshake too, unless
    ///   [`ServerConfig::send_half_rtt_data`] is set: it is then encrypted
    ///   and sent at once, ahead of the client's Finished (0.5-RTT data).
    ///
    /// A handshake that fails in this phase fails every later operation
    /// with its error. Every other connection is accepted as without this
    /// option, after its handshake.
    ///
    /// A timeout around `accept` no longer bounds the handshake of such a
    /// stream: the rest of it runs inside the operations above, which a
    /// client that stops sending holds for as long as the transport stays
    /// open. Bound them too.
    ///
    /// # Replay
    ///
    /// Early data is **replayable**: until the handshake completes
    /// ([`is_handshaking`](browntls_core::CommonState::is_handshaking) on the
    /// connection is `false`), nothing shows that the client is taking part
    /// in this connection now, rather than an attacker sending again a
    /// ClientHello and early data it recorded. The same holds for what the
    /// connection reports from the resumed session in this phase (the
    /// client's certificates, the resumption data).
    ///
    /// What `browntls-core` does against replay: a resumed session is taken
    /// out of the session storage, which makes each ticket good for one
    /// attempt (RFC 9846 §8.1) as long as every server that honours the
    /// ticket shares that storage and its `take` is atomic; early data under
    /// an external PSK is accepted only when the configuration's
    /// `external_psk_replay_policy` authorizes it, and is as safe as that
    /// policy. The library records no ClientHellos and keeps no other
    /// anti-replay store. Without this option, `accept` hands the early
    /// data over only after the client's Finished, which a replay cannot
    /// produce. With it, act before the handshake completes only on
    /// requests that are safe to repeat (RFC 9846 §2.3 and §8; for HTTP,
    /// RFC 8470), and remember that a 0.5-RTT answer goes to a client that
    /// has not proved it holds the session's keys now. Early data also
    /// lacks forward secrecy with respect to the resumption secret or the
    /// external PSK.
    pub fn early_data(mut self, enabled: bool) -> Self {
        self.early_data = enabled;
        self
    }

    /// Puts the reads and writes of this acceptor's streams in `pool`, with
    /// `priority`: the records they decrypt and encrypt wait for their turn.
    /// See [`crate::pool`].
    ///
    /// A read or write that waits for its turn and is given up while the
    /// stream lives on (a timeout around a read, say) keeps its permit from
    /// the whole pool until the stream is polled again or dropped.
    pub fn query_pool(mut self, pool: SmartQueryPool, priority: i64) -> Self {
        self.query = Some((pool, priority));
        self
    }

    /// Borrows the record buffers of this acceptor's streams from `pool`;
    /// see [`TlsConnector::context_pool`].
    pub fn context_pool(mut self, pool: SmartContextPool) -> Self {
        self.contexts = Some(pool);
        self
    }

    /// Accepts a TLS connection over `stream`. The returned future resolves
    /// once the handshake completes, or sooner for a connection with early
    /// data when [`early_data`](Self::early_data) is on.
    ///
    /// It does not wait for the session tickets a TLS 1.3 server sends
    /// after the handshake to be written: those the transport does not take
    /// at once go out with the stream's next read (as answers to the peer),
    /// write, flush or shutdown. A client that writes its request before it
    /// reads anything would otherwise keep a transport smaller than the
    /// tickets full, and both peers would wait to write. Reads stop taking
    /// input, as for any answers they owe, while more than 16 KiB of
    /// records wait (a few hundred tickets): such a client still waits
    /// then. Unwritten tickets are TLS bytes the stream holds: flush it
    /// before [`TlsStream::into_inner`], or use [`TlsStream::into_parts`].
    ///
    /// Bound the handshake's duration (with [`tokio::time::timeout`], say):
    /// a client that stops sending holds the future, and the transport, for
    /// as long as the transport stays open.
    ///
    /// [`tokio::time::timeout`]: https://docs.rs/tokio/1/tokio/time/fn.timeout.html
    pub fn accept<IO>(&self, stream: IO) -> Accept<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.accept_with(stream, |_| ())
    }

    /// Like [`accept`](Self::accept), letting `f` adjust the
    /// [`UnbufferedServerConnection`] before the handshake starts.
    pub fn accept_with<IO, F>(&self, stream: IO, f: F) -> Accept<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedServerConnection),
    {
        let conn = UnbufferedServerConnection::new(self.inner.clone());
        self.accept_received(stream, conn.map(|conn| (conn, Vec::new())), f)
    }

    /// Goes on with the handshake of `conn` over `stream`, as
    /// [`accept`](Self::accept) would, with `received` (bytes `conn` has not
    /// processed yet) at the start of the receive buffer: `conn` was made
    /// for this acceptor's configuration (for a local connection of the ECH
    /// client-facing server, say).
    pub(crate) fn accept_received<IO, F>(
        &self,
        stream: IO,
        parts: Result<(UnbufferedServerConnection, Vec<u8>), browntls_core::Error>,
        f: F,
    ) -> Accept<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&mut UnbufferedServerConnection),
    {
        match parts {
            Ok((mut conn, received)) => {
                f(&mut conn);
                let mut stream = TlsStream::new_server(
                    stream,
                    conn,
                    Incoming::with_received(received),
                    self.revocation.for_stream(),
                );
                stream.query = QueryTurn::new(self.query.as_ref());
                stream.lend_from(self.contexts.as_ref());
                if self.early_data {
                    stream.server_early = Some(ServerEarly::new());
                }
                Accept(MidHandshake::Handshaking(stream))
            }
            Err(error) => Accept(MidHandshake::Error {
                io: stream,
                error: io::Error::other(error),
            }),
        }
    }

    /// The configuration new connections use.
    pub fn config(&self) -> &Arc<ServerConfig> {
        &self.inner
    }
}

impl From<Arc<ServerConfig>> for TlsAcceptor {
    fn from(inner: Arc<ServerConfig>) -> Self {
        Self {
            inner,
            early_data: false,
            revocation: RevocationSource::default(),
            query: None,
            contexts: None,
        }
    }
}

impl fmt::Debug for TlsAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsAcceptor")
            .field("early_data", &self.early_data)
            .field("revocation", &self.revocation)
            .field("query_priority", &self.query.as_ref().map(|query| query.1))
            .field("context_pool", &self.contexts)
            .finish_non_exhaustive()
    }
}

/// A client handshake in progress; resolves to the [`ClientTlsStream`].
///
/// Errors are `io::Error`s. A TLS failure has kind `InvalidData`, wraps the
/// [`browntls_core::Error`] (which `get_ref` and `downcast_ref` recover), and
/// is reported once the alert describing it was written or the transport
/// refused it. Creating the connection can fail too, before any I/O: that
/// error has kind `Other` and wraps the [`browntls_core::Error`] the same way.
#[must_use = "futures do nothing unless polled"]
pub struct Connect<IO>(pub(super) MidHandshake<IO, UnbufferedClientConnection>);

impl<IO> Connect<IO> {
    /// Turns this into a future that also hands the transport back on
    /// error.
    pub fn into_fallible(self) -> FallibleConnect<IO> {
        FallibleConnect(self.0)
    }

    /// The transport, unless the future already returned.
    pub fn get_ref(&self) -> Option<&IO> {
        self.0.io()
    }

    /// The transport, unless the future already returned.
    pub fn get_mut(&mut self) -> Option<&mut IO> {
        self.0.io_mut()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for Connect<IO> {
    type Output = io::Result<ClientTlsStream<IO>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map_err(|(err, _)| err)
    }
}

impl<IO> fmt::Debug for Connect<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connect").finish_non_exhaustive()
    }
}

/// Like [`Connect`], but an error comes with the transport.
#[must_use = "futures do nothing unless polled"]
pub struct FallibleConnect<IO>(MidHandshake<IO, UnbufferedClientConnection>);

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for FallibleConnect<IO> {
    type Output = Result<ClientTlsStream<IO>, (io::Error, IO)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl<IO> fmt::Debug for FallibleConnect<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallibleConnect").finish_non_exhaustive()
    }
}

/// A server handshake in progress; resolves to the [`ServerTlsStream`].
/// With [`TlsAcceptor::early_data`] or
/// [`StartHandshake::early_data`](super::StartHandshake::early_data) on, it
/// resolves before the handshake completes for a connection that accepted
/// early data.
///
/// Errors are `io::Error`s. A TLS failure has kind `InvalidData`, wraps the
/// [`browntls_core::Error`] (which `get_ref` and `downcast_ref` recover), and
/// is reported once the alert describing it was written or the transport
/// refused it. Creating the connection can fail too, before any I/O: that
/// error has kind `Other` and wraps the [`browntls_core::Error`] the same way.
#[must_use = "futures do nothing unless polled"]
pub struct Accept<IO>(pub(super) MidHandshake<IO, UnbufferedServerConnection>);

impl<IO> Accept<IO> {
    /// Turns this into a future that also hands the transport back on
    /// error.
    pub fn into_fallible(self) -> FallibleAccept<IO> {
        FallibleAccept(self.0)
    }

    /// The transport, unless the future already returned.
    pub fn get_ref(&self) -> Option<&IO> {
        self.0.io()
    }

    /// The transport, unless the future already returned.
    pub fn get_mut(&mut self) -> Option<&mut IO> {
        self.0.io_mut()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for Accept<IO> {
    type Output = io::Result<ServerTlsStream<IO>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map_err(|(err, _)| err)
    }
}

impl<IO> fmt::Debug for Accept<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accept").finish_non_exhaustive()
    }
}

/// Like [`Accept`], but an error comes with the transport.
#[must_use = "futures do nothing unless polled"]
pub struct FallibleAccept<IO>(MidHandshake<IO, UnbufferedServerConnection>);

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for FallibleAccept<IO> {
    type Output = Result<ServerTlsStream<IO>, (io::Error, IO)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl<IO> fmt::Debug for FallibleAccept<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallibleAccept").finish_non_exhaustive()
    }
}
