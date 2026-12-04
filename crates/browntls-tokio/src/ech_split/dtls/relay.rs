//! [`Forward::relay`]: the datagrams between a client and the back-end
//! server it was forwarded to.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::task::Poll;

use browntls_core::Error;
use browntls_core::ech::split::DtlsClientFacing;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

use super::{Forward, Link};

/// The largest UDP payload.
const MAX_DATAGRAM: usize = 65_535;

/// What woke the relay.
enum Input {
    /// A datagram from the client, or `None` once the driver forgot it.
    Client(Option<Vec<u8>>),
    /// A datagram from the back-end server, of this length.
    Backend(io::Result<usize>),
    Timeout,
}

impl Forward {
    /// Relays this client's datagrams to the back-end server over
    /// `backend`, and the back-end server's to the client, until the
    /// forward ends; dropping the future ends it too.
    ///
    /// `backend` must be connected to the back-end server and serve this
    /// forward only: what arrives on it goes to this client, and the
    /// back-end server's cookie validates the client's address only
    /// through that tie. It sends the inner ClientHello first.
    ///
    /// Resolves to `Ok(())` when the forward relayed and then went without
    /// a datagram from either side for the idle timeout of its
    /// [`SplitLimits`](browntls_core::ech::split::SplitLimits): the
    /// client-facing server cannot see the protected `close_notify`. Fails
    /// with `TimedOut` when the client's address was not validated, or the
    /// forward did not reach relaying, within their timeouts; with
    /// `InvalidData`, wrapping the [`browntls_core::Error`], on a protocol
    /// error or an unprotected fatal alert of either side during the
    /// hello exchange (the alerts that report it are sent to both sides
    /// first), or when the back-end server answered without its cookie
    /// exchange; with `ConnectionAborted` when the driver dropped the
    /// forward (a newer forward replaced it, it stayed unvalidated too
    /// long, or the driver is gone); with `InvalidInput`, before anything
    /// is sent, when `backend` is not connected; and with a socket error
    /// of `backend`. ICMP reports are ignored.
    pub async fn relay(self, backend: UdpSocket) -> io::Result<()> {
        if backend.peer_addr().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an ECH split forward needs a connected back-end socket",
            ));
        }
        let Self {
            mut engine,
            mut link,
            shared,
            limits,
            created,
        } = self;
        let mut buf = vec![0; MAX_DATAGRAM];
        let mut last = Instant::now();
        let mut client_first = true;
        loop {
            // Before the client sees the answer: the driver evicts no
            // validated forward.
            if engine.is_address_validated() {
                shared.validated.store(true, Ordering::Release);
            }
            flush(&mut engine, &backend, &link).await?;
            let (due, timeout) = if !engine.is_address_validated() {
                (
                    created + limits.unvalidated_timeout,
                    "the address was not validated",
                )
            } else if !engine.is_relaying() {
                (
                    created + limits.handshake_timeout,
                    "the handshake did not complete",
                )
            } else {
                (last + limits.idle_timeout, "")
            };
            client_first = !client_first;
            let input = {
                let mut sleep = pin!(sleep_until(due));
                let (rx, buf) = (&mut link.rx, &mut buf);
                poll_fn(|cx| {
                    for client in [client_first, !client_first] {
                        if client {
                            if let Poll::Ready(queued) = rx.poll_recv(cx) {
                                return Poll::Ready(Input::Client(queued.map(|q| q.data)));
                            }
                        } else {
                            let mut read = ReadBuf::new(buf);
                            if let Poll::Ready(result) = backend.poll_recv(cx, &mut read) {
                                let len = read.filled().len();
                                return Poll::Ready(Input::Backend(result.map(|()| len)));
                            }
                        }
                    }
                    match sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => Poll::Ready(Input::Timeout),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await
            };
            let result = match input {
                Input::Client(None) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "the ECH split driver dropped this forward",
                    ));
                }
                Input::Client(Some(datagram)) => {
                    last = Instant::now();
                    engine.read_client(&datagram)
                }
                Input::Backend(Ok(len)) => {
                    last = Instant::now();
                    engine.read_backend(&buf[..len])
                }
                Input::Backend(Err(error)) if transient(&error) => Ok(()),
                Input::Backend(Err(error)) => return Err(error),
                Input::Timeout if timeout.is_empty() => return Ok(()),
                Input::Timeout => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("ECH split: {timeout} in time"),
                    ));
                }
            };
            if let Err(error) = result {
                // The alerts reporting it.
                flush(&mut engine, &backend, &link).await?;
                return Err(invalid_data(error));
            }
        }
    }
}

/// Sends what `engine` queued for either side.
async fn flush(engine: &mut DtlsClientFacing, backend: &UdpSocket, link: &Link) -> io::Result<()> {
    while let Some(datagram) = engine.take_for_backend() {
        match backend.send(&datagram).await {
            Err(error) if !transient(&error) => return Err(error),
            _ => {}
        }
    }
    while let Some(datagram) = engine.take_for_client() {
        // A datagram the public socket cannot send is as good as lost.
        let _ = link.socket.send_to(&datagram, link.peer).await;
    }
    Ok(())
}

/// Errors that leave a socket usable: ICMP reports, which anyone can
/// forge, and interruptions.
fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
    )
}

fn invalid_data(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
