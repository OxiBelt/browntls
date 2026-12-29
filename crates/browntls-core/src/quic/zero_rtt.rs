//! The QUIC layer's say in accepting 0-RTT (RFC 9001 §4.6.2, §4.6.3).

use alloc::boxed::Box;
use core::fmt;

/// A 0-RTT attempt that TLS would accept, as a QUIC server's
/// [`set_zero_rtt_check`](super::ServerConnection::set_zero_rtt_check)
/// sees it.
///
/// RFC 9001 §4.6.3: even when TLS has no reason to refuse early data, the
/// QUIC implementation or the application protocol may have to, because
/// what it remembered with the session (transport parameters such as the
/// flow control limits, application settings such as those of HTTP/3) is
/// not compatible with its current configuration. That state travels as
/// the resumption data set with
/// [`ServerConnection::set_resumption_data`](super::ServerConnection::set_resumption_data)
/// on the connection that issued the ticket.
#[derive(Debug)]
pub struct ZeroRttAttempt<'a> {
    pub(crate) resumption_data: &'a [u8],
    pub(crate) transport_parameters: &'a [u8],
    pub(crate) alpn_protocol: Option<&'a [u8]>,
    pub(crate) server_name: Option<&'a str>,
}

impl ZeroRttAttempt<'_> {
    /// The resumption data stored with the session the client resumes.
    pub fn resumption_data(&self) -> &[u8] {
        self.resumption_data
    }

    /// The transport parameters of the client's ClientHello: those the
    /// client uses now, not the ones it remembered from the server.
    pub fn transport_parameters(&self) -> &[u8] {
        self.transport_parameters
    }

    /// The application protocol: the one the session was established with,
    /// which RFC 9846 §4.3.10 requires 0-RTT to keep.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_protocol
    }

    /// The server name the client indicated, if any.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name
    }
}

/// The boxed decision a QUIC server connection holds until its ClientHello.
type CheckFn = dyn FnOnce(&ZeroRttAttempt<'_>) -> bool + Send + Sync;

/// The QUIC layer's 0-RTT check of one server connection, if it set one.
#[derive(Default)]
pub(crate) struct ZeroRttCheck(Option<Box<CheckFn>>);

impl ZeroRttCheck {
    pub(super) fn configured(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn set(&mut self, check: Box<CheckFn>) {
        self.0 = Some(check);
    }

    /// Runs the check, once: true when there is none.
    pub(crate) fn allows(&mut self, attempt: &ZeroRttAttempt<'_>) -> bool {
        self.0.take().is_none_or(|check| check(attempt))
    }
}

impl fmt::Debug for ZeroRttCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ZeroRttCheck")
            .field(&self.0.is_some())
            .finish()
    }
}
