//! What an application asks of a connection after the handover that needs
//! the connection mutably: post-handshake client authentication, exported
//! authenticators (RFC 9261) and the answer to a heartbeat.
//!
//! The streams lend their
//! [`KernelConnection`](browntls_core::kernel::KernelConnection) read only,
//! since a caller that took its outputs, or reported records to it, would
//! part it from the socket. The methods are written once, in a macro each
//! stream module calls (the fields it needs are private there), so both
//! streams have the same signatures and documentation.

use std::io;
use std::os::fd::BorrowedFd;

use browntls_core::client::ClientConnectionData;
use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::kernel::KernelConnection;
use browntls_core::pki_types::CertificateDer;
use browntls_core::server::ServerConnectionData;
use browntls_core::sign::CertifiedKey;
use browntls_core::{Error, SideData};

use crate::engine::{Engine, invalid_data};

impl<Data: SideData> Engine<Data> {
    pub(crate) fn take_heartbeat_response(&mut self) -> Option<Vec<u8>> {
        self.conn_mut().take_heartbeat_response()
    }

    /// The connection, unless the stream has failed. A failure of the
    /// socket (a truncated stream, keys the kernel refused) is known to the
    /// engine alone.
    fn live(&mut self) -> Result<&mut KernelConnection<Data>, Error> {
        match self.failure() {
            Some(err) => Err(err.clone()),
            None => Ok(self.conn_mut()),
        }
    }
}

impl Engine<ServerConnectionData> {
    /// A refusal leaves the connection as it was.
    pub(crate) fn request_client_auth(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
        self.check()?;
        self.conn_mut()
            .request_client_auth()
            .map_err(invalid_data)?;
        self.flush_outputs_if_room(fd)
    }

    pub(crate) fn request_authenticator(
        &mut self,
        context: &[u8],
        extensions: &AuthenticatorRequestExtensions,
    ) -> Result<Vec<u8>, Error> {
        self.live()?.request_authenticator(context, extensions)
    }

    pub(crate) fn authenticator(
        &mut self,
        request: Option<&[u8]>,
        certified_key: Option<&CertifiedKey>,
    ) -> Result<Vec<u8>, Error> {
        self.live()?.authenticator(request, certified_key)
    }

    pub(crate) fn validate_authenticator(
        &mut self,
        request: &[u8],
        authenticator: &[u8],
    ) -> Result<Option<Vec<CertificateDer<'static>>>, Error> {
        self.live()?.validate_authenticator(request, authenticator)
    }
}

impl Engine<ClientConnectionData> {
    pub(crate) fn request_authenticator(
        &mut self,
        context: &[u8],
        extensions: &AuthenticatorRequestExtensions,
    ) -> Result<Vec<u8>, Error> {
        self.live()?.request_authenticator(context, extensions)
    }

    pub(crate) fn authenticator(
        &mut self,
        request: &[u8],
        certified_key: Option<&CertifiedKey>,
    ) -> Result<Vec<u8>, Error> {
        self.live()?.authenticator(request, certified_key)
    }

    pub(crate) fn validate_authenticator(
        &mut self,
        request: Option<&[u8]>,
        authenticator: &[u8],
    ) -> Result<Option<Vec<CertificateDer<'static>>>, Error> {
        self.live()?.validate_authenticator(request, authenticator)
    }
}

/// Defines the methods on `$stream`, whose fields `engine` and `socket` are
/// an [`Engine`] and the socket it drives. `$bounds` are the bounds of the
/// socket's type parameter, for a stream that has one.
macro_rules! post_handshake_methods {
    ($stream:ident $(, $socket:ident: $bounds:path)?) => {
        impl<$($socket: $bounds,)? Data: browntls_core::SideData> $stream<$($socket,)? Data> {
            /// The payload of the response to the heartbeat request (RFC
            /// 6520) that was in flight at the handover, once a read of
            /// this stream has taken the response in. `None` before that,
            /// and after it was taken. The stream answers the peer's
            /// requests by itself and sends none of its own.
            pub fn take_heartbeat_response(&mut self) -> Option<Vec<u8>> {
                self.engine.take_heartbeat_response()
            }
        }

        impl<$($socket: $bounds)?>
            $stream<$($socket,)? browntls_core::server::ServerConnectionData>
        {
            /// Asks the client for a certificate after the handshake (RFC
            /// 9846 §4.7.2, TLS 1.3 only), as
            /// [`ServerConnection::request_client_auth`][method]
            /// does before the handover.
            ///
            /// The answer arrives among the client's records and is
            /// processed by the reads of this stream, which return for
            /// application data only: look at
            /// `kernel_connection().post_handshake_auth_status()` after a
            /// read, and at `kernel_connection().common_state()` for the
            /// certificates. Data read before the status is
            /// `Authenticated` is not from an authenticated client. After
            /// a request made before the handover, plaintext taken over
            /// from userspace may be older than the status too. A
            /// certificate the verifier refuses ends the connection, and
            /// the read reports it.
            ///
            /// The client certificate verifier must settle the
            /// certificate's revocation status itself: a verifier that
            /// asks for a revocation query here ends the connection.
            ///
            /// A refusal (the client did not offer post-handshake
            /// authentication, the server verifies no clients, another
            /// request is waiting) is an [`InvalidData`] error that leaves
            /// the connection as it was. An error of a stream that had
            /// already failed may have the same kind; the stream's other
            /// calls then report it too. A request the socket has no room
            /// for is sent by the next write or flush.
            ///
            /// [`InvalidData`]: std::io::ErrorKind::InvalidData
            /// [method]: browntls_core::ServerConnection::request_client_auth
            pub fn request_client_auth(&mut self) -> std::io::Result<()> {
                self.engine
                    .request_client_auth(std::os::fd::AsFd::as_fd(&self.socket))
            }

            /// Builds an authenticator request (RFC 9261) for the client;
            /// see [`ServerConnection::request_authenticator`][method].
            /// Like the other two methods it does no I/O: the application
            /// protocol carries the messages. All three fail once the
            /// stream has failed.
            ///
            /// [method]: browntls_core::ServerConnection::request_authenticator
            pub fn request_authenticator(
                &mut self,
                context: &[u8],
                extensions: &browntls_core::exported_authenticator::AuthenticatorRequestExtensions,
            ) -> Result<Vec<u8>, browntls_core::Error> {
                self.engine.request_authenticator(context, extensions)
            }

            /// Answers the client's authenticator request, or
            /// authenticates spontaneously without one (RFC 9261); see
            /// [`ServerConnection::authenticator`](browntls_core::ServerConnection::authenticator).
            pub fn authenticator(
                &mut self,
                request: Option<&[u8]>,
                certified_key: Option<&browntls_core::sign::CertifiedKey>,
            ) -> Result<Vec<u8>, browntls_core::Error> {
                self.engine.authenticator(request, certified_key)
            }

            /// Validates the client's authenticator (RFC 9261); see
            /// [`ServerConnection::validate_authenticator`](browntls_core::ServerConnection::validate_authenticator).
            pub fn validate_authenticator(
                &mut self,
                request: &[u8],
                authenticator: &[u8],
            ) -> Result<
                Option<Vec<browntls_core::pki_types::CertificateDer<'static>>>,
                browntls_core::Error,
            > {
                self.engine.validate_authenticator(request, authenticator)
            }
        }

        impl<$($socket: $bounds)?>
            $stream<$($socket,)? browntls_core::client::ClientConnectionData>
        {
            /// Builds an authenticator request (RFC 9261) for the server;
            /// see [`ClientConnection::request_authenticator`][method].
            /// Like the other two methods it does no I/O: the application
            /// protocol carries the messages. All three fail once the
            /// stream has failed.
            ///
            /// [method]: browntls_core::ClientConnection::request_authenticator
            pub fn request_authenticator(
                &mut self,
                context: &[u8],
                extensions: &browntls_core::exported_authenticator::AuthenticatorRequestExtensions,
            ) -> Result<Vec<u8>, browntls_core::Error> {
                self.engine.request_authenticator(context, extensions)
            }

            /// Answers the server's authenticator request (RFC 9261); see
            /// [`ClientConnection::authenticator`](browntls_core::ClientConnection::authenticator).
            pub fn authenticator(
                &mut self,
                request: &[u8],
                certified_key: Option<&browntls_core::sign::CertifiedKey>,
            ) -> Result<Vec<u8>, browntls_core::Error> {
                self.engine.authenticator(request, certified_key)
            }

            /// Validates the server's authenticator, an answer or a
            /// spontaneous one (RFC 9261); see
            /// [`ClientConnection::validate_authenticator`](browntls_core::ClientConnection::validate_authenticator).
            pub fn validate_authenticator(
                &mut self,
                request: Option<&[u8]>,
                authenticator: &[u8],
            ) -> Result<
                Option<Vec<browntls_core::pki_types::CertificateDer<'static>>>,
                browntls_core::Error,
            > {
                self.engine.validate_authenticator(request, authenticator)
            }
        }
    };
}

pub(crate) use post_handshake_methods;
