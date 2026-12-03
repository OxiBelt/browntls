//! Exported authenticators (RFC 9261) on the client: the connection's
//! methods, with the handshake completed first where they need it.

use std::io;

use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::pki_types::CertificateDer;
use browntls_core::sign::CertifiedKey;

use super::super::io_error;
use super::UdpClient;

impl UdpClient {
    /// Builds an authenticator request (a `ClientCertificateRequest`, RFC
    /// 9261 §4) asking the server to prove possession of another
    /// certificate; see the connection's `request_authenticator`. It needs
    /// no exporter, so it does no I/O and may come before the handshake
    /// completes. The application carries the request to the server, in a
    /// datagram of this connection or otherwise.
    ///
    /// The connection's refusals (a context of the wrong length or already
    /// used, too many requests, no TLS 1.3 signature scheme to ask for)
    /// are `InvalidData` errors wrapping its `Error`.
    pub fn request_authenticator(
        &mut self,
        context: &[u8],
        extensions: &AuthenticatorRequestExtensions,
    ) -> io::Result<Vec<u8>> {
        self.conn
            .request_authenticator(context, extensions)
            .map_err(io_error)
    }

    /// Answers the server's authenticator `request` with `certified_key`,
    /// or with the empty authenticator declining it when `certified_key`
    /// is `None` (RFC 9261 §5); see the connection's `authenticator`.
    ///
    /// The authenticator comes from the connection's exporter, so this
    /// completes the handshake first, as [`Self::send`] does (a client
    /// created without I/O, say to send 0-RTT data, may not have yet).
    /// Fails as that would, and with an `InvalidData` error wrapping the
    /// connection's `Error` when it refuses the request.
    pub async fn authenticator(
        &mut self,
        request: &[u8],
        certified_key: Option<&CertifiedKey>,
    ) -> io::Result<Vec<u8>> {
        self.complete_handshake().await?;
        self.conn
            .authenticator(request, certified_key)
            .map_err(io_error)
    }

    /// Validates the server's `authenticator` answering our `request`, or
    /// a spontaneous one when `request` is `None` (RFC 9261 §5), and
    /// returns the server's certificates (`None` when it declined); see the
    /// connection's `validate_authenticator`, whose server certificate
    /// verifier and server name it uses.
    ///
    /// Completes the handshake first, as [`Self::authenticator`] does. A
    /// rejected authenticator is an `InvalidData` error wrapping the
    /// connection's `Error`; it records nothing and leaves the client
    /// open.
    pub async fn validate_authenticator(
        &mut self,
        request: Option<&[u8]>,
        authenticator: &[u8],
    ) -> io::Result<Option<Vec<CertificateDer<'static>>>> {
        self.complete_handshake().await?;
        self.conn
            .validate_authenticator(request, authenticator)
            .map_err(io_error)
    }
}
