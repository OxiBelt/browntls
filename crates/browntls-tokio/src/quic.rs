//! Asynchronous QUIC-TLS over a caller's [`CryptoIo`].
//!
//! Start a [`Session`] with a [`Connector`] or [`Acceptor`]. To inspect
//! the first ClientHello before choosing a server configuration, use
//! [`PendingAcceptance`]. A [`Connector`] also takes a service identity, an
//! ALPN override or a prepared DNS service binding attempt. For other
//! setup, such as a fixed server's 0-RTT check, wrap a fresh core
//! [`Driver`] in [`Session::new`]. With the `ocsp` feature, each of them
//! takes a `revocation_fetcher`.
//! Servers reject early data by default. Install a replay and compatibility
//! check before constructing the driver or converting an accepted hello.
//!
//! The carrier handles packets, Initial protection, version negotiation,
//! transport parameters, loss recovery, pacing, key retention and limits,
//! application data and connection closure. Bound its queues and apply an
//! absolute deadline to the whole handshake, including any asynchronous
//! configuration selection. Keep the session to resume a cancelled wait. Do
//! not drive it after a terminal error. Handshake completion alone does not
//! imply QUIC handshake confirmation. Keep driving [`Session::step`] to
//! process tickets and other post-handshake messages.
//! [`Session::into_parts`] gives the driver and the carrier back at any
//! point.
//!
//! The `coop` feature charges completed steps to Tokio's task budget.
//! Regardless of the runtime, a poll of a handshake or pending acceptance
//! also yields after a bounded number of steps, even on a busy transport.

use std::fmt;
use std::future::poll_fn;
use std::io;
#[cfg(feature = "ocsp")]
use std::sync::Arc;
use std::task::{Context, Poll};

use browntls_core::quic::{Connection, Driver, Event, Install, Level, Version};
use browntls_core::{AlertDescription, Error as CoreError, PeerMisbehaved};

use crate::common::{PeerRevocation, RevocationSource, coop};
#[cfg(feature = "ocsp")]
use crate::revocation::RevocationFetcher;

mod parts;
mod setup;
pub use parts::SessionParts;
pub use setup::{Acceptor, Connector, ConnectorWithAlpn, PendingAcceptance};

/// An ordered CRYPTO stream per encryption level and the QUIC operations
/// the TLS engine needs. A pending poll must register the latest waker and
/// leave all bytes, decisions and handoffs uncommitted. A ready operation
/// commits exactly the indicated progress. No method may block.
///
/// The carrier verifies packet levels and offsets, handles retransmission
/// and discards duplicates. It must make accepted writes available for
/// transmission without a separate flush. It must keep making transport
/// progress while the session waits for the peer or for backpressure.
/// A server can install sending keys before client Finished. Defer
/// incoming 1-RTT processing until TLS completion (RFC 9001 §5.7).
/// Accept outgoing tickets before waiting for handshake completion.
pub trait CryptoIo {
    /// Read a nonempty prefix at exactly `level` into `out`. Zero signals
    /// unexpected EOF. Return `Pending` while waiting for more bytes.
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>>;

    /// Enqueue a nonempty prefix of `data` at exactly `level`. Zero is a
    /// write failure. Retain the level across later key installations.
    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        data: &[u8],
    ) -> Poll<io::Result<usize>>;

    /// Selected packet version, available on receipt of the first server
    /// Initial CRYPTO bytes on clients, and before producing server
    /// CRYPTO on servers. A server may select while validating effective
    /// parameters. Keep it stable after selection, even across a
    /// retry or reordered packet. It must match local transport parameters.
    fn selected_version(&self) -> Version;

    /// Validate fresh, effective peer parameters, including the negotiated
    /// version. They are unauthenticated until handshake completion.
    /// Return `Ok(false)` to reject them at the transport layer.
    fn poll_validate_parameters(
        &mut self,
        cx: &mut Context<'_>,
        params: &[u8],
    ) -> Poll<io::Result<bool>>;

    /// Reserve capacity for a handoff. Do not use the keys yet. On success
    /// [`Self::install_keys`] follows immediately within the same poll.
    fn poll_ready_keys(&mut self, cx: &mut Context<'_>, keys: &Install) -> Poll<io::Result<()>>;

    /// Take the reserved keys exactly once, respecting the directions,
    /// key phase and retirement rules of [`Install`]. In particular, do
    /// not infer peer authentication or 0-RTT acceptance from this event.
    /// Retain the handoff to borrow [`Install::one_rtt_packet_keys`] with the
    /// mode chosen by the transport after validating effective parameters.
    fn install_keys(&mut self, keys: Install);
}

/// A failed operation. The carrier chooses how to close the connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A TLS failure with an alert to map using
    /// [`crypto_error_code`](browntls_core::quic::crypto_error_code).
    Tls {
        /// Underlying error.
        source: CoreError,
        /// The alert to report as a QUIC CRYPTO_ERROR.
        alert: AlertDescription,
    },
    /// A QUIC protocol violation without a TLS alert.
    Protocol(CoreError),
    /// A local core error, for example a rejected configuration.
    Core(CoreError),
    /// The carrier rejected the peer's transport parameters.
    ParametersRejected,
    /// A carrier failure, including unexpected EOF or a zero write.
    Io(io::Error),
    /// An invalid local operation or carrier contract violation.
    Misuse(&'static str),
}

impl Error {
    fn from_core((source, alert): (CoreError, Option<AlertDescription>)) -> Self {
        match (source, alert) {
            (source, Some(alert)) => Self::Tls { source, alert },
            (source @ CoreError::PeerMisbehaved(_), None) => Self::Protocol(source),
            (source, None) => Self::Core(source),
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls { source, alert } => write!(f, "TLS alert {alert:?}: {source}"),
            Self::Protocol(err) => write!(f, "QUIC protocol violation: {err}"),
            Self::Core(err) => fmt::Display::fmt(err, f),
            Self::ParametersRejected => f.write_str("QUIC transport parameters rejected"),
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::Misuse(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls { source, .. } | Self::Protocol(source) | Self::Core(source) => Some(source),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Progress made by one [`Session::poll_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Consumed input, advanced a write, installed keys or resolved a
    /// decision. Poll again for further work.
    Progress,
    /// The TLS handshake and its required handoffs are complete.
    HandshakeComplete,
}

const CHUNK: usize = 8192;
const MAX_STEPS: usize = 64;

/// Retain partial input across a verifier pause or a key transition.
#[derive(Default)]
struct Input {
    bytes: Vec<u8>,
    level: Option<Level>,
    offset: usize,
}

impl Input {
    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut impl CryptoIo,
        level: Level,
    ) -> Poll<Result<(), Error>> {
        if let Some(pending) = self.level {
            if level != pending {
                return Poll::Ready(Err(Error::Protocol(
                    PeerMisbehaved::KeyEpochWithPendingFragment.into(),
                )));
            }
        } else {
            self.bytes.resize(CHUNK, 0);
            let len = ready!(io.poll_read(cx, level, &mut self.bytes))?;
            if len == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()));
            }
            if len > self.bytes.len() {
                return Poll::Ready(Err(Error::Misuse("carrier reported excess CRYPTO input")));
            }
            self.bytes.truncate(len);
            self.level = Some(level);
            self.offset = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn remaining(&self) -> &[u8] {
        &self.bytes[self.offset..]
    }

    fn consume(&mut self, n: usize) -> Result<(), Error> {
        if n == 0 || n > self.remaining().len() {
            return Err(Error::Misuse("invalid CRYPTO consumption"));
        }
        self.offset += n;
        if self.offset == self.bytes.len() {
            self.level = None;
        }
        Ok(())
    }
}

/// A single owner for the TLS driver, its carrier and outstanding work.
/// Dropping a wait on this object preserves partial writes, unread input,
/// pending keys, parameter checks and certificate status lookups.
#[must_use = "the QUIC session must be driven"]
pub struct Session<I> {
    driver: Driver,
    io: I,
    event: Option<Event>,
    written: usize,
    input: Input,
    revocation: PeerRevocation,
    complete: bool,
    failed: bool,
}

impl<I> fmt::Debug for Session<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("quic::Session")
            .field("complete", &self.complete)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<I: CryptoIo> Session<I> {
    /// Pair an unpolled driver with its carrier. Without a fetcher (the
    /// `revocation_fetcher` method of the `ocsp` feature), revocation
    /// queries get `Unavailable` under the verifier's policy.
    pub fn new(driver: Driver, io: I) -> Self {
        Self {
            driver,
            io,
            event: None,
            written: 0,
            input: Input::default(),
            revocation: RevocationSource::default().for_stream(),
            complete: false,
            failed: false,
        }
    }

    /// Fetch certificate status when requested by the verifier. Attach
    /// the fetcher before driving the session: a query answered earlier
    /// keeps its answer. A lookup still running is asked again of
    /// `fetcher`, which also replaces the one a [`Connector`],
    /// [`Acceptor`] or [`PendingAcceptance`] gave this session.
    #[cfg(feature = "ocsp")]
    #[must_use = "drive the returned session to use the fetcher"]
    pub fn revocation_fetcher(mut self, fetcher: Arc<RevocationFetcher>) -> Self {
        let mut source = RevocationSource::default();
        source.set_fetcher(fetcher);
        self.revocation = source.for_stream();
        self
    }

    /// The carrier, for example to inspect packet state.
    pub fn io(&self) -> &I {
        &self.io
    }

    /// Drive the transport. Preserve the session's CRYPTO queues, version,
    /// pending registrations and handoffs.
    pub fn io_mut(&mut self) -> &mut I {
        &mut self.io
    }

    /// The TLS connection for inspecting parameters and using exporters.
    /// Wait for [`Step::HandshakeComplete`] before relying on authentication.
    pub fn connection(&self) -> &Connection {
        self.driver.connection()
    }

    /// The selected suite's multipath capability, or `None` before selection.
    /// The transport must separately validate fresh peer parameters and wait
    /// for handshake completion before using additional paths.
    pub fn selected_suite_supports_multipath(&self) -> Option<bool> {
        self.driver.selected_suite_supports_multipath()
    }

    /// Whether the session has signalled completion and is still usable.
    pub fn is_complete(&self) -> bool {
        self.complete && !self.failed
    }

    /// Set the server's opaque data for new tickets before they are issued.
    pub fn set_resumption_data(&mut self, data: &[u8]) -> Result<(), Error> {
        self.ensure_live()?;
        self.driver.set_resumption_data(data).map_err(Error::Core)
    }

    fn ensure_live(&self) -> Result<(), Error> {
        if self.failed {
            Err(Error::Misuse("QUIC session already failed"))
        } else {
            Ok(())
        }
    }

    fn core_error(&self, source: CoreError) -> Error {
        Error::from_core((source, self.connection().alert()))
    }

    /// Poll one bounded step, including after the handshake. `Pending`
    /// registers the current task. An error is terminal for this session.
    pub fn poll_step(&mut self, cx: &mut Context<'_>) -> Poll<Result<Step, Error>> {
        self.ensure_live()?;
        let result = coop::budgeted(cx, |cx| self.poll_one(cx));
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
            self.event = None;
        }
        result
    }

    /// Wait for one step. Safe to cancel and resume on this session.
    pub async fn step(&mut self) -> Result<Step, Error> {
        poll_fn(|cx| self.poll_step(cx)).await
    }

    /// Poll until handshake completion, leaving later input to
    /// [`Self::poll_step`]. Repeating after success is a no-op.
    pub fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.ensure_live()?;
        for _ in 0..MAX_STEPS {
            if self.complete || ready!(self.poll_step(cx))? == Step::HandshakeComplete {
                return Poll::Ready(Ok(()));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Wait for TLS handshake completion. Safe to cancel and resume.
    pub async fn handshake(&mut self) -> Result<(), Error> {
        poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn poll_one(&mut self, cx: &mut Context<'_>) -> Poll<Result<Step, Error>> {
        if self.event.is_none() {
            self.event = Some(self.driver.next_event().map_err(|e| self.core_error(e))?);
        }
        match &self.event {
            Some(Event::Read(level)) => {
                let level = *level;
                // An idle read is a request, not a committed event. A
                // local update may queue a write before the next poll.
                self.event = None;
                ready!(self.input.poll_fill(cx, &mut self.io, level))?;
                if level == Level::Initial && matches!(self.connection(), Connection::Client(_)) {
                    self.driver
                        .set_version(self.io.selected_version())
                        .map_err(Error::Core)?;
                }
                let n = self
                    .driver
                    .read(level, self.input.remaining())
                    .map_err(|e| self.core_error(e))?;
                self.input.consume(n)?;
            }
            Some(Event::Write { level, bytes }) => {
                let data = &bytes[self.written..];
                let n = ready!(self.io.poll_write(cx, *level, data))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()));
                }
                if n > data.len() {
                    return Poll::Ready(Err(Error::Misuse(
                        "carrier reported excess CRYPTO output",
                    )));
                }
                self.written += n;
                if self.written < bytes.len() {
                    return Poll::Ready(Ok(Step::Progress));
                }
                self.written = 0;
            }
            Some(Event::Keys(keys)) => {
                // Another dependency can enable core EKU without enabling
                // the corresponding transport confirmation methods here.
                #[cfg(not(feature = "quic-extended-key-update"))]
                if matches!(keys, Install::OneRtt { next: None, .. }) {
                    return Poll::Ready(Err(Error::Misuse(
                        "enable Tokio QUIC extended key update",
                    )));
                }
                ready!(self.io.poll_ready_keys(cx, keys))?;
                if let Some(Event::Keys(keys)) = self.event.take() {
                    self.io.install_keys(keys);
                }
            }
            Some(Event::ValidateParameters(params)) => {
                let accepted = ready!(self.io.poll_validate_parameters(cx, params))?;
                // A server may select a compatible version based on the
                // effective ClientHello, including after ECH decryption.
                if accepted {
                    let version = self.io.selected_version();
                    if version != self.connection().version() {
                        self.driver.set_version(version).map_err(Error::Core)?;
                    }
                }
                let result = self.driver.validate_parameters(accepted);
                if !accepted {
                    return Poll::Ready(Err(Error::ParametersRejected));
                }
                result.map_err(|e| self.core_error(e))?;
            }
            Some(Event::Revocation(query)) => {
                let response = ready!(self.revocation.poll_response(cx, query));
                let result = self.driver.resolve_peer_revocation(query.id(), response);
                self.revocation.settled(result.is_ok());
                result.map_err(|e| self.core_error(e))?;
            }
            Some(Event::HandshakeComplete) => {
                self.event = None;
                self.complete = true;
                return Poll::Ready(Ok(Step::HandshakeComplete));
            }
            None => return Poll::Ready(Err(Error::Misuse("missing driver event"))),
        }
        self.event = None;
        Poll::Ready(Ok(Step::Progress))
    }
}

#[cfg(feature = "quic-extended-key-update")]
impl<I: CryptoIo> Session<I> {
    fn check_update(&self) -> Result<(), Error> {
        self.ensure_live()?;
        if !self.complete || self.event.is_some() || self.input.level.is_some() {
            return Err(Error::Misuse("finish outstanding QUIC work first"));
        }
        Ok(())
    }

    /// Record handshake confirmation by the transport for negotiated EKU.
    pub fn confirm_handshake(&mut self) -> Result<(), Error> {
        self.check_update()?;
        self.driver.confirm_handshake().map_err(Error::Core)
    }

    /// Queue a request. Continue driving [`Self::step`] to transmit it.
    pub fn start_extended_key_update(&mut self) -> Result<(), Error> {
        self.check_update()?;
        self.driver.start_extended_key_update().map_err(Error::Core)
    }

    /// Confirm an authenticated peer key phase after installing its keys
    /// and before submitting its CRYPTO data.
    pub fn confirm_extended_key_update(&mut self, generation: u64) -> Result<(), Error> {
        self.check_update()?;
        self.driver
            .confirm_extended_key_update(generation)
            .map_err(Error::Core)
    }

    /// Discard an exporter, independently of packet key retirement.
    pub fn discard_exporter(&mut self, generation: u64) -> bool {
        self.driver.discard_exporter(generation)
    }
}
