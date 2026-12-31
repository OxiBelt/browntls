//! DTLS 1.3 over caller-created Tokio UDP sockets.
//!
//! [`UdpClient`] drives a single connected socket. [`UdpServer`] drives
//! multiple peers through an unconnected socket and reports peer events.
//! Both use explicit calls and the runtime's I/O and time drivers.
//! [`low_level`] drives one connection over a datagram transport the
//! caller supplies, with the same invariants, and leaves demultiplexing,
//! admission and path validation to the caller.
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
pub mod low_level;
mod revocation;
mod server;
mod session;
mod wait;

pub use client::UdpClient;
pub(crate) use server::address_bytes;
pub use server::{ServerEvent, UdpServer};
pub use session::{SessionDriver, SessionLimits, SessionParameters, UdpListener, UdpSession};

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
/// Datagrams read after a retransmission timer expired, before acting on
/// it, while more are waiting: one may be the ACK that ends the
/// retransmission. Bounded, across operations, so that a flood cannot hold
/// an expired timer back.
const READS_AHEAD: usize = IO_BURST / 2;

/// Whether the task spent its Tokio budget: Tokio's sockets and channels
/// then return `Pending` even with datagrams waiting. A read ahead of an
/// expired timer yields instead of taking `Pending` for an empty transport
/// (the next poll has a fresh budget), whatever the `coop` feature says:
/// Tokio's resources always take part.
fn budget_spent() -> bool {
    !tokio::task::coop::has_budget_remaining()
}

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

/// What the socket answers to a send, in tests that cannot make a real
/// socket refuse a datagram or hold it back.
#[cfg(test)]
#[cfg_attr(
    not(any(feature = "native", feature = "rustcrypto")),
    allow(dead_code, reason = "only the tests with a provider use the hook")
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SendHook {
    /// The socket answers.
    #[default]
    Off,
    /// The socket is not ready (no wakeup follows).
    Pending,
    /// The socket refuses every datagram as too big.
    TooBig,
}

#[cfg(test)]
impl SendHook {
    fn answer(self) -> Option<Poll<io::Result<usize>>> {
        match self {
            Self::Off => None,
            Self::Pending => Some(Poll::Pending),
            Self::TooBig => Some(Poll::Ready(Err(too_big_tests::too_big_error()?))),
        }
    }
}

#[cfg(test)]
mod too_big_tests;
