//! Exported authenticators (RFC 9261) on a session: the connection lives in
//! the event server that the driver owns, so each call travels the command
//! queue and its result comes back on a channel of its own.

use std::io;
use std::sync::Arc;

use browntls_core::dtls::ServerConnection;
use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::pki_types::CertificateDer;
use browntls_core::sign::CertifiedKey;
use tokio::sync::oneshot;

use super::super::{MAX_DATAGRAM, io_error};
use super::{Request, UdpSession, driver_gone};

type Chain = Vec<CertificateDer<'static>>;

/// One call on the session's connection, with where its result goes.
pub(super) enum Call {
    Request {
        context: Vec<u8>,
        extensions: AuthenticatorRequestExtensions,
        result: oneshot::Sender<io::Result<Vec<u8>>>,
    },
    Answer {
        request: Option<Vec<u8>>,
        key: Option<Arc<CertifiedKey>>,
        result: oneshot::Sender<io::Result<Vec<u8>>>,
    },
    Validate {
        request: Vec<u8>,
        authenticator: Vec<u8>,
        result: oneshot::Sender<io::Result<Option<Chain>>>,
    },
}

impl Call {
    /// Runs the call on `conn` and sends its result. Nothing is sent to
    /// the peer: the messages travel in the application protocol.
    pub(super) fn run(self, conn: &mut ServerConnection) {
        match self {
            Self::Request {
                context,
                extensions,
                result,
            } => {
                let _ = result.send(
                    conn.request_authenticator(&context, &extensions)
                        .map_err(io_error),
                );
            }
            Self::Answer {
                request,
                key,
                result,
            } => {
                let _ = result.send(
                    conn.authenticator(request.as_deref(), key.as_deref())
                        .map_err(io_error),
                );
            }
            Self::Validate {
                request,
                authenticator,
                result,
            } => {
                let _ = result.send(
                    conn.validate_authenticator(&request, &authenticator)
                        .map_err(io_error),
                );
            }
        }
    }
}

/// Roughly the encoded size of `extensions`: two bytes per signature
/// scheme, and each distinguished name with its length.
fn extensions_len(extensions: &AuthenticatorRequestExtensions) -> usize {
    let schemes = extensions.signature_schemes.as_ref().map_or(0, Vec::len);
    let names = extensions
        .certificate_authorities
        .as_ref()
        .map_or(0, |names| {
            names.iter().fold(0usize, |len, name| {
                len.saturating_add(name.as_ref().len() + 2)
            })
        });
    schemes.saturating_mul(2).saturating_add(names)
}

/// Refuses inputs larger than the one datagram a command is charged for.
fn check_size(len: usize) -> io::Result<()> {
    if len > MAX_DATAGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exported authenticator input exceeds the session command byte cap",
        ));
    }
    Ok(())
}

impl UdpSession {
    /// Builds an authenticator request (a TLS 1.3 `CertificateRequest`,
    /// RFC 9261 §4) asking the client to prove possession of another
    /// certificate; see the connection's `request_authenticator`.
    ///
    /// The connection is the event server's, so the call travels the
    /// command queue like [`Self::send`], but nothing is sent to the
    /// client: the application carries the request, in a datagram of this
    /// session or otherwise. A refusal of the connection (a context of the
    /// wrong length or already used, too many requests, no TLS 1.3
    /// signature scheme to ask for) is an `InvalidData` error wrapping its
    /// `Error` and leaves the session open. A context and extensions over
    /// 65,535 bytes together (each call is charged as one datagram of the
    /// command budget, see [`SessionLimits`](super::SessionLimits)) are
    /// `InvalidInput`. Cancellation before execution submits nothing; a
    /// call that ran records its request even if its result is dropped.
    pub async fn request_authenticator(
        &self,
        context: &[u8],
        extensions: &AuthenticatorRequestExtensions,
    ) -> io::Result<Vec<u8>> {
        check_size(context.len().saturating_add(extensions_len(extensions)))?;
        let (result, response) = oneshot::channel();
        self.submit(|| {
            Request::Authenticator(Call::Request {
                context: context.to_vec(),
                extensions: extensions.clone(),
                result,
            })
        })
        .await?;
        response.await.map_err(|_| driver_gone())?
    }

    /// Answers the client's authenticator `request` with `certified_key`,
    /// or with the empty authenticator declining it when `certified_key`
    /// is `None`; with no `request`, builds a spontaneous server
    /// authenticator (RFC 9261 §5). See the connection's `authenticator`.
    ///
    /// Travels the command queue like [`Self::request_authenticator`] and
    /// fails the same ways; a request over 65,535 bytes is `InvalidInput`.
    /// The certificate is shared with the call, which runs in the driver,
    /// hence the `Arc` where the connection takes a reference.
    pub async fn authenticator(
        &self,
        request: Option<&[u8]>,
        certified_key: Option<Arc<CertifiedKey>>,
    ) -> io::Result<Vec<u8>> {
        check_size(request.map_or(0, <[u8]>::len))?;
        let (result, response) = oneshot::channel();
        self.submit(|| {
            Request::Authenticator(Call::Answer {
                request: request.map(<[u8]>::to_vec),
                key: certified_key,
                result,
            })
        })
        .await?;
        response.await.map_err(|_| driver_gone())?
    }

    /// Validates the client's `authenticator` answering our `request` (RFC
    /// 9261 §5) through the server's client certificate verifier, and
    /// returns the client's certificates (`None` when it declined). See the
    /// connection's `validate_authenticator`.
    ///
    /// Travels the command queue like [`Self::request_authenticator`]. A
    /// rejected authenticator is an `InvalidData` error wrapping the
    /// connection's `Error`; it records nothing and leaves the session
    /// open. A request and authenticator over 65,535 bytes together are
    /// `InvalidInput`; validate an authenticator with a chain that large
    /// through the event server's `connection_mut` instead.
    pub async fn validate_authenticator(
        &self,
        request: &[u8],
        authenticator: &[u8],
    ) -> io::Result<Option<Chain>> {
        check_size(request.len().saturating_add(authenticator.len()))?;
        let (result, response) = oneshot::channel();
        self.submit(|| {
            Request::Authenticator(Call::Validate {
                request: request.to_vec(),
                authenticator: authenticator.to_vec(),
                result,
            })
        })
        .await?;
        response.await.map_err(|_| driver_gone())?
    }
}
