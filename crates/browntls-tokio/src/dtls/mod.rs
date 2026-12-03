//! DTLS 1.3 over caller-created Tokio UDP sockets.
//!
//! [`UdpClient`] drives a single connected socket. [`UdpServer`] drives
//! multiple peers through an unconnected socket and reports peer events.
//! Both use explicit calls and the runtime's I/O and time drivers.
//!
//! Transport state-machine invariants:
//!
//! - A ciphertext datagram removed from core stays owned by the adapter
//!   until the socket accepts its entire contents. Pending, cancellation
//!   and I/O errors must never cause it to be resealed or overwritten.
//! - A receive uses a buffer large enough for a whole ordinary UDP payload.
//!   All plaintext ranges from that datagram are consumed before another
//!   socket read can overwrite the buffer, including empty records.
//! - Core's clock is elapsed Tokio time from one fixed origin. Operation
//!   deadlines cover elapsed time, rather than restarting after each input.
//! - Each poll has a finite work budget, even for continuously ready I/O.
//!   Timers and protocol replies run only while an operation is polled.

use std::io;
use std::task::Poll;

pub mod client;
mod server;
mod session;

pub use client::UdpClient;
pub use server::{ServerEvent, UdpServer};
pub use session::{SessionDriver, SessionLimits, UdpListener, UdpSession};

/// The result of receiving one application record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recv {
    /// One complete application datagram, possibly empty.
    Data(usize),
    /// The peer sent an authenticated `close_notify`.
    Closed,
}

// Covers ordinary IPv4 and IPv6 UDP payloads without truncation. IPv6
// jumbograms are outside this adapter's contract.
const MAX_DATAGRAM: usize = 65_535;
const IO_BURST: usize = 32;

/// Refuses a KeyUpdate where the version has none (DTLS 1.2).
fn check_key_update(conn: &browntls_core::CommonState) -> io::Result<()> {
    match conn.protocol_version() {
        Some(browntls_core::ProtocolVersion::DTLSv1_3) => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "KeyUpdate needs DTLS 1.3",
        )),
    }
}

fn io_error(error: browntls_core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Only a complete successful send releases the pending datagram. In
/// particular, a short send is an error, never a request to send a suffix.
fn poll_send_datagram(
    out: &mut Vec<u8>,
    send: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
) -> Poll<io::Result<()>> {
    match send(out) {
        Poll::Ready(Ok(len)) if len == out.len() => {
            out.clear();
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Ok(_)) => Poll::Ready(Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "UDP socket did not send the whole DTLS datagram",
        ))),
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

/// Sends `out` like [`poll_send_datagram`]. A datagram the socket refuses
/// as too big (`EMSGSIZE`) is never sent and is dropped. When it is the
/// connection's own output (`protocol`, from `write_datagram`) and
/// `too_big`, the connection's `datagram_too_big`, backs that output off
/// to a smaller size and writes it again (RFC 9147 §4.4), the send counts
/// as done; otherwise (application data, or nothing smaller left) the
/// error is returned.
fn poll_send_output(
    out: &mut Vec<u8>,
    protocol: bool,
    too_big: impl FnOnce(usize) -> bool,
    send: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
) -> Poll<io::Result<()>> {
    match poll_send_datagram(out, send) {
        Poll::Ready(Err(err)) if browntls_core::dtls::is_datagram_too_big(&err) => {
            let len = out.len();
            out.clear();
            if protocol && too_big(len) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(err))
            }
        }
        other => other,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    const EMSGSIZE: i32 = 90;

    #[test]
    fn a_datagram_too_big_is_handed_to_the_connection() {
        let refused = || Poll::Ready(Err(io::Error::from_raw_os_error(EMSGSIZE)));
        let mut out = vec![0; 1200];
        let mut size = None;
        let too_big = |len| {
            size = Some(len);
            true
        };
        let result = poll_send_output(&mut out, true, too_big, |_| refused());
        assert!(matches!(result, Poll::Ready(Ok(()))));
        assert_eq!(size, Some(1200));
        assert!(out.is_empty());

        // Nothing smaller left: the error stands, and the datagram, which
        // can never go, is dropped.
        let mut out = vec![0; 256];
        let result = poll_send_output(&mut out, true, |_| false, |_| refused());
        assert!(matches!(result, Poll::Ready(Err(_))));
        assert!(out.is_empty());

        // Other errors do not concern the datagram size.
        let mut out = vec![0; 256];
        let result = poll_send_output(
            &mut out,
            true,
            |_| panic!("not too big"),
            |_| Poll::Ready(Err(io::ErrorKind::PermissionDenied.into())),
        );
        assert!(matches!(result, Poll::Ready(Err(_))));
        assert_eq!(out.len(), 256);
    }

    #[test]
    fn application_data_too_big_fails_without_touching_the_connection() {
        let mut out = vec![0; 1200];
        let result = poll_send_output(
            &mut out,
            false,
            |_| panic!("application data is not handshake output"),
            |_| Poll::Ready(Err(io::Error::from_raw_os_error(EMSGSIZE))),
        );
        match result {
            Poll::Ready(Err(err)) => assert_eq!(err.raw_os_error(), Some(EMSGSIZE)),
            other => panic!("{other:?}"),
        }
        assert!(out.is_empty());
    }
}
