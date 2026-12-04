//! The client-facing server of ECH split mode (RFC 9849 §3.1, §7.1) over
//! Tokio transports, built on `browntls-core`'s sans-I/O
//! [`ClientFacing`].
//!
//! In split mode the server that holds the ECH keys does not terminate TLS
//! for the names it hides: it decrypts the client's ClientHelloInner,
//! forwards it to the back-end server that terminates TLS (configured with
//! [`ServerConfig::ech_backend`](browntls_core::ServerConfig::ech_backend)),
//! and relays everything else between the two unmodified, so it never sees
//! the connection's plaintext. A ClientHello without ECH, with GREASE, or
//! with an offer that does not decrypt is completed by the client-facing
//! server itself, as the public name, with the retry configurations.
//!
//! [`ClientFacingAcceptor::accept`] reads the client's first ClientHello
//! and resolves to the [`Decided`] connection:
//!
//! - [`Decided::Forward`]: connect to the back-end server for
//!   [`Forward::server_name`] (the inner ClientHello's name; choosing the
//!   server and the transport is the application's), then
//!   [`Forward::relay`] forwards the inner ClientHello, inspects the
//!   handshake for as long as RFC 9849 §7.1.1 requires (a second
//!   ClientHello after a HelloRetryRequest), and copies the bytes both ways
//!   until both directions end.
//! - [`Decided::Local`]: [`Local::into_stream`] completes the handshake
//!   with a [`TlsAcceptor`](crate::TlsAcceptor), and
//!   [`Local::into_unbuffered_stream`] with an
//!   [`unbuffered::TlsAcceptor`], over the
//!   same transport and from the bytes the client sent so far. The
//!   acceptor's [`ServerConfig::ech`](browntls_core::ServerConfig::ech)
//!   should hold the same keys, so that it sends the retry configurations.
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use browntls_tokio::browntls::ech::EchServerConfig;
//! use browntls_tokio::ech_split::{ClientFacingAcceptor, Decided};
//! use browntls_tokio::TlsAcceptor;
//! use tokio::net::{TcpListener, TcpStream};
//!
//! # async fn run(
//! #     listener: TcpListener,
//! #     keys: Arc<EchServerConfig>,
//! #     public: TlsAcceptor,
//! # ) -> std::io::Result<()> {
//! let front = ClientFacingAcceptor::new(keys);
//! let (tcp, _) = listener.accept().await?;
//! match front.accept(tcp).await? {
//!     Decided::Forward(forward) => {
//!         // The application maps the inner name to a back-end server.
//!         let backend = match forward.server_name() {
//!             Some("hidden.example") => TcpStream::connect("10.0.0.2:443").await?,
//!             _ => return Ok(()),
//!         };
//!         let (to_backend, to_client) = forward.relay(backend).await?;
//!         # let _ = (to_backend, to_client);
//!     }
//!     Decided::Local(local) => {
//!         let tls = local.into_stream(&public).await?;
//!         // Serve the public name over `tls`.
//!         # drop(tls);
//!     }
//!     _ => {}
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Errors are `io::Error`s, as everywhere in this crate. What the
//! client-facing server refuses (an ECH extension of type `inner` from the
//! client, a second ClientHello that changes its ECH parameters or does not
//! decrypt, a malformed ClientHello) has kind `InvalidData` and wraps the
//! [`browntls_core::Error`]; the plaintext fatal alert reporting it is
//! written to the client first, as far as the client's transport takes it.
//! A client that closes before its ClientHello is complete is
//! `UnexpectedEof`.
//!
//! Bound [`ClientFacingAcceptor::accept`] and [`Forward::relay`] in time
//! (with `tokio::time::timeout`, say): a peer that stops sending holds them,
//! and their transports, for as long as the transports stay open.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use browntls_core::ech::EchServerConfig;
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::{ClientFacing, ClientFacingDecision};
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::{KeyLog, ServerConnection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::common::coop;
use crate::unbuffered;

#[cfg(feature = "dtls")]
pub mod dtls;
mod relay;
pub use relay::Relay;

/// How much of the client's first flight one read takes.
const READ_SIZE: usize = 16 * 1024;

/// Makes the client-facing server of each new client connection, with one
/// shared [`EchServerConfig`].
///
/// Cheap to clone; create one per configuration and reuse it.
#[derive(Clone)]
pub struct ClientFacingAcceptor {
    config: Arc<EchServerConfig>,
    key_log: Option<Arc<dyn KeyLog>>,
}

impl ClientFacingAcceptor {
    /// Decrypts with `config`'s keys, as [`ClientFacing::new`] does.
    pub fn new(config: Arc<EchServerConfig>) -> Self {
        Self {
            config,
            key_log: None,
        }
    }

    /// Sends the ECH records of the key log for the connections this
    /// acceptor forwards to `key_log`, for diagnosing test traffic only;
    /// see [`ClientFacing::with_key_log`].
    #[must_use]
    pub fn with_key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.key_log = Some(key_log);
        self
    }

    /// The ECH keys.
    pub fn config(&self) -> &Arc<EchServerConfig> {
        &self.config
    }

    /// Reads the client's first ClientHello from `stream` and decides
    /// whether to forward the connection or complete it locally.
    ///
    /// Bytes the client sends behind its ClientHello in the same reads
    /// are kept for the back-end or the local server; nothing is written to
    /// `stream` unless the ClientHello is refused.
    pub fn accept<IO>(&self, stream: IO) -> Decide<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let front = ClientFacing::new(self.config.clone());
        let front = match &self.key_log {
            Some(key_log) => front.with_key_log(key_log.clone()),
            None => front,
        };
        Decide::new(front, stream)
    }
}

impl fmt::Debug for ClientFacingAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientFacingAcceptor")
            .field("key_log", &self.key_log.is_some())
            .finish_non_exhaustive()
    }
}

/// Reads a client's first ClientHello; resolves to the [`Decided`]
/// connection. See [`ClientFacingAcceptor::accept`].
#[must_use = "futures do nothing unless polled"]
pub struct Decide<IO> {
    state: Option<DecideState<IO>>,
}

struct DecideState<IO> {
    front: ClientFacing,
    io: IO,
    buf: Vec<u8>,
    /// A refused ClientHello: the alert, how much of it was written, and
    /// the error to report once it was.
    refused: Option<(Vec<u8>, usize, io::Error)>,
}

impl<IO> Decide<IO> {
    /// Reads the ClientHello of `stream` with `front`, a client-facing
    /// server made by the application (with options of its own). A `front`
    /// that already decided resolves at once.
    pub fn new(front: ClientFacing, stream: IO) -> Self {
        Self {
            state: Some(DecideState {
                front,
                io: stream,
                buf: Vec::new(),
                refused: None,
            }),
        }
    }

    /// The client's transport, unless the future already returned.
    pub fn get_ref(&self) -> Option<&IO> {
        self.state.as_ref().map(|s| &s.io)
    }

    /// The client's transport, unless the future already returned.
    pub fn get_mut(&mut self) -> Option<&mut IO> {
        self.state.as_mut().map(|s| &mut s.io)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for Decide<IO> {
    type Output = io::Result<Decided<IO>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        coop::budgeted(cx, |cx| this.poll_decide(cx))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Decide<IO> {
    fn poll_decide(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Decided<IO>>> {
        // Like any future, this one must not be polled after it returned
        // `Ready`; by then the transport has been handed on.
        #[allow(clippy::expect_used)]
        let st = self
            .state
            .as_mut()
            .expect("client-facing future polled after completion");
        loop {
            if let Some((alert, written, _)) = &mut st.refused {
                // A failed write ends the attempt: the error to report is
                // the refusal.
                while *written < alert.len() {
                    match Pin::new(&mut st.io).poll_write(cx, &alert[*written..]) {
                        Poll::Ready(Ok(n)) if n > 0 => *written += n,
                        Poll::Ready(_) => *written = alert.len(),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if Pin::new(&mut st.io).poll_flush(cx).is_pending() {
                    return Poll::Pending;
                }
                let Some(DecideState {
                    refused: Some((_, _, error)),
                    ..
                }) = self.state.take()
                else {
                    unreachable!()
                };
                return Poll::Ready(Err(error));
            }
            match st.front.decision() {
                Some(ClientFacingDecision::Forward) => {
                    let Some(st) = self.state.take() else {
                        unreachable!()
                    };
                    return Poll::Ready(Ok(Decided::Forward(Forward {
                        front: st.front,
                        io: st.io,
                    })));
                }
                Some(_) => {
                    let Some(st) = self.state.take() else {
                        unreachable!()
                    };
                    return Poll::Ready(Ok(Decided::Local(Local {
                        front: st.front,
                        io: st.io,
                    })));
                }
                None => {}
            }
            if st.buf.is_empty() {
                st.buf = vec![0; READ_SIZE];
            }
            let mut read = ReadBuf::new(&mut st.buf);
            match Pin::new(&mut st.io).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => {
                    self.state = None;
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => return Poll::Pending,
            }
            let received = read.filled();
            if received.is_empty() {
                self.state = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the client closed before its ClientHello",
                )));
            }
            if let Err(error) = st.front.read_client(received) {
                let alert = st.front.take_for_client();
                st.refused = Some((alert, 0, io::Error::new(io::ErrorKind::InvalidData, error)));
            }
        }
    }
}

impl<IO> fmt::Debug for Decide<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decide")
            .field("front", &self.state.as_ref().map(|s| &s.front))
            .finish_non_exhaustive()
    }
}

/// A client connection whose first ClientHello was read, and what to do
/// with it.
#[non_exhaustive]
#[derive(Debug)]
pub enum Decided<IO> {
    /// ECH was accepted: relay to the back-end server.
    Forward(Forward<IO>),
    /// No ECH, GREASE, or an offer that did not decrypt: complete the
    /// handshake here, as the public name.
    Local(Local<IO>),
}

/// A connection to forward to a back-end server; see [`Decided::Forward`].
#[derive(Debug)]
pub struct Forward<IO> {
    front: ClientFacing,
    io: IO,
}

impl<IO> Forward<IO> {
    /// The inner ClientHello's server name: the back-end server to choose.
    pub fn server_name(&self) -> Option<&str> {
        self.front.server_name()
    }

    /// [`EchStatus::Accepted`].
    pub fn ech_status(&self) -> EchStatus {
        self.front.ech_status()
    }

    /// The client-facing server, holding the inner ClientHello to forward.
    pub fn client_facing(&self) -> &ClientFacing {
        &self.front
    }

    /// The client's transport.
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// The client's transport.
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.io
    }

    /// The client-facing server and the client's transport, to relay by
    /// hand: start by sending [`ClientFacing::take_for_backend`] to the
    /// back-end server.
    pub fn into_parts(self) -> (ClientFacing, IO) {
        (self.front, self.io)
    }

    /// Relays the connection to `backend`, a transport connected to the
    /// back-end server; see [`Relay`].
    pub fn relay<B>(self, backend: B) -> Relay<IO, B>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        Relay::new(self.front, self.io, backend)
    }
}

/// A connection the client-facing server completes itself; see
/// [`Decided::Local`].
#[derive(Debug)]
pub struct Local<IO> {
    front: ClientFacing,
    io: IO,
}

impl<IO> Local<IO> {
    /// The server name of the outer ClientHello.
    pub fn server_name(&self) -> Option<&str> {
        self.front.server_name()
    }

    /// [`EchStatus::Rejected`] for an ECH extension that did not decrypt
    /// (GREASE included), otherwise [`EchStatus::NotOffered`].
    pub fn ech_status(&self) -> EchStatus {
        self.front.ech_status()
    }

    /// The client-facing server, holding every byte the client sent.
    pub fn client_facing(&self) -> &ClientFacing {
        &self.front
    }

    /// The client's transport.
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// The client's transport.
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.io
    }

    /// The client-facing server and the client's transport, to complete
    /// the handshake by hand ([`ClientFacing::into_received`]).
    pub fn into_parts(self) -> (ClientFacing, IO) {
        (self.front, self.io)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Local<IO> {
    /// Completes the handshake with `acceptor`, as its
    /// [`accept`](crate::TlsAcceptor::accept) would, from the bytes the
    /// client sent so far (see
    /// [`ClientFacing::into_server_connection`]). The acceptor's
    /// options (early data, fetchers) apply.
    pub fn into_stream(self, acceptor: &crate::TlsAcceptor) -> crate::Accept<IO> {
        self.into_stream_with(acceptor, |_| ())
    }

    /// Like [`into_stream`](Self::into_stream), letting `f` adjust the
    /// [`ServerConnection`] before it reads the client's bytes.
    pub fn into_stream_with<F>(self, acceptor: &crate::TlsAcceptor, f: F) -> crate::Accept<IO>
    where
        F: FnOnce(&mut ServerConnection),
    {
        let session = self
            .front
            .into_server_connection_with(acceptor.config().clone(), f);
        acceptor.accept_session(self.io, session)
    }

    /// Completes the handshake with the unbuffered `acceptor`, as its
    /// [`accept`](unbuffered::TlsAcceptor::accept) would, with the bytes the
    /// client sent so far at the start of the stream's receive buffer (see
    /// [`ClientFacing::into_unbuffered_server_connection`]).
    pub fn into_unbuffered_stream(
        self,
        acceptor: &unbuffered::TlsAcceptor,
    ) -> unbuffered::Accept<IO> {
        self.into_unbuffered_stream_with(acceptor, |_| ())
    }

    /// Like [`into_unbuffered_stream`](Self::into_unbuffered_stream),
    /// letting `f` adjust the [`UnbufferedServerConnection`] first.
    pub fn into_unbuffered_stream_with<F>(
        self,
        acceptor: &unbuffered::TlsAcceptor,
        f: F,
    ) -> unbuffered::Accept<IO>
    where
        F: FnOnce(&mut UnbufferedServerConnection),
    {
        let parts = self
            .front
            .into_unbuffered_server_connection(acceptor.config().clone());
        acceptor.accept_received(self.io, parts, f)
    }
}
