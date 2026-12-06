//! The kernel handoff of an unbuffered stream (`into_kernel_handoff`), as
//! one operation of the `tls_tokio_unbuffered` harness.
//!
//! Checked properties:
//! * the plaintext the handoff sets aside continues what that side read
//!   before (the harness's prefix check), on success, on failure and when
//!   the future is given up; the 0-RTT data counted lies within it, and a
//!   client has none;
//! * a stream reported ready has no handoff blocker, and its connection's
//!   `dangerous_into_kernel_connection` succeeds (`flags` bit 2);
//! * otherwise a ready connection is driven by hand from there, as after
//!   `into_parts`, starting with nothing buffered: on a connection the
//!   input did not disturb, it still reads everything the peer writes, so
//!   the handoff read nothing past a record boundary and lost nothing;
//! * whatever comes back (a ready stream turned back, a refused one, an
//!   abandoned one) goes on working under the harness's other checks.

use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::task::Poll;

use super::world::{CLIENT, Manual, ManualConnection, Side, Stream, World, cx};

/// `flags` bit 0: a ready stream goes on in userspace instead of being
/// taken apart.
pub(super) const BACK_TO_USERSPACE: u8 = 1;
/// `flags` bit 1: a refused stream is dropped (`into_io_error`).
pub(super) const DROP_REFUSED: u8 = 2;
/// `flags` bit 2: a ready connection goes to `dangerous_into_kernel_connection`
/// instead of being driven by hand.
pub(super) const TO_KERNEL: u8 = 4;

impl World {
    /// Hands `side`'s unbuffered stream to `into_kernel_handoff`, polling
    /// the future `flags >> 4` times before giving it up.
    pub(super) fn handoff(&mut self, side: usize, flags: u8) {
        if !matches!(&self.sides[side], Side::Ready(stream) if stream.unbuffered()) {
            return;
        }
        let Side::Ready(stream) = std::mem::replace(&mut self.sides[side], Side::Gone) else {
            return;
        };

        /// Evaluates to what the side becomes, the plaintext taken out of
        /// the stream, and how much of that is 0-RTT data.
        macro_rules! drive {
            ($stream:expr, $wrap:expr, $manual:expr, $inspect:expr) => {{
                let mut future = $stream.into_kernel_handoff();
                let mut outcome = None;
                for _ in 0..flags >> 4 {
                    if let Poll::Ready(result) = Pin::new(&mut future).poll(&mut cx()) {
                        outcome = Some(result);
                        break;
                    }
                }
                match outcome {
                    None => {
                        let _ = format!("{future:?}");
                        let early = future.early_data_len();
                        let (stream, received) =
                            future.into_stream().expect("the future did not return");
                        (Side::Ready($wrap(Box::new(stream))), received, early, None)
                    }
                    Some(Ok(handoff)) => {
                        ($inspect)(&handoff);
                        let _ = format!("{handoff:?}");
                        assert_eq!(
                            handoff.get_ref().1.kernel_handoff_blocker(),
                            None,
                            "a ready stream has a handoff blocker"
                        );
                        let received = handoff.received().to_vec();
                        let early = handoff.early_data_len();
                        if flags & BACK_TO_USERSPACE != 0 {
                            let (stream, taken) = handoff.into_stream();
                            assert_eq!(taken, received);
                            (Side::Ready($wrap(Box::new(stream))), received, early, None)
                        } else if flags & TO_KERNEL != 0 {
                            let (_io, conn, taken) = handoff.into_parts();
                            assert_eq!(taken, received);
                            assert!(
                                conn.dangerous_into_kernel_connection().is_ok(),
                                "the kernel handover of a ready connection failed"
                            );
                            (Side::Gone, received, early, None)
                        } else {
                            let (_io, conn, taken) = handoff.into_parts();
                            assert_eq!(taken, received);
                            self.stats.manual += 1;
                            let manual = Manual {
                                connection: $manual(conn),
                                incoming: Vec::new(),
                                done: self.notes[side].eof,
                            };
                            (Side::Manual(Box::new(manual)), received, early, None)
                        }
                    }
                    Some(Err(err)) => {
                        let _ = format!("{err} {err:?}");
                        let early = err.early_data_len;
                        let error = io::Error::new(err.error.kind(), err.error.to_string());
                        if flags & DROP_REFUSED != 0 {
                            let received = err.received.clone();
                            let _ = err.into_io_error();
                            (Side::Gone, received, early, Some(error))
                        } else {
                            let side = Side::Ready($wrap(Box::new(err.stream)));
                            (side, err.received, early, Some(error))
                        }
                    }
                }
            }};
        }
        let (next, received, early, error) = match stream {
            Stream::Client(stream) => drive!(
                *stream,
                Stream::Client,
                ManualConnection::Client,
                |handoff: &browntls_tokio::kernel::KernelHandoff<
                    browntls_tokio::unbuffered::ClientTlsStream<_>,
                >| {
                    assert_ne!(
                        handoff.early_data_outcome(),
                        browntls_tokio::EarlyDataOutcome::Pending
                    );
                }
            ),
            Stream::Server(stream) => {
                drive!(*stream, Stream::Server, ManualConnection::Server, |_| {})
            }
            Stream::BufferedClient(_) | Stream::BufferedServer(_) => unreachable!(),
        };
        assert!(early <= received.len(), "0-RTT data beyond the data taken");
        if side == CLIENT {
            assert_eq!(early, 0, "0-RTT data received by a client");
        }
        let (early, rest) = received.split_at(early);
        self.early.extend_from_slice(early);
        self.received[side].extend_from_slice(rest);
        self.sides[side] = next;
        if let Some(error) = error {
            // A refusal that driving would not clear leaves the stream as it
            // was; any other error is the stream's failure.
            if error.kind() != io::ErrorKind::Unsupported {
                self.notes[side].errored = true;
            }
        }
        self.check();
    }
}
