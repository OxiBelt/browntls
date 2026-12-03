//! The socket a client replaced, read for a while to answer the server's
//! challenges there with `path_drop` (RFC 9853 §5.2).

use std::io;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use super::UdpClient;

/// How long a client still reads the socket it replaced: the old-path stage
/// of a server's enhanced validation takes a second, and a server gives up
/// a candidate path after three.
pub(super) const TIME: Duration = Duration::from_secs(3);

/// A duplicate of the replaced socket, until `until`. It is registered with
/// the runtime the first time an operation polls it, so that
/// `replace_socket` itself needs no runtime.
pub(super) struct OldPath {
    unregistered: Option<std::net::UdpSocket>,
    socket: Option<UdpSocket>,
    pub(super) until: Duration,
}

impl OldPath {
    /// A non-blocking duplicate of `socket`, or `None` where the platform
    /// cannot make one.
    pub(super) fn new(socket: &UdpSocket, until: Duration) -> Option<Self> {
        let copy = clone_std(socket).ok()?;
        copy.set_nonblocking(true).ok()?;
        Some(Self {
            unregistered: Some(copy),
            socket: None,
            until,
        })
    }

    /// Sends `data` on the old path without waiting: a datagram the socket
    /// cannot take now is lost, as on any path.
    pub(super) fn try_send(&self, data: &[u8]) {
        let _ = match (&self.socket, &self.unregistered) {
            (Some(socket), _) => socket.try_send(data),
            (None, Some(socket)) => socket.send(data),
            (None, None) => return,
        };
    }
}

#[cfg(unix)]
fn clone_std(socket: &UdpSocket) -> io::Result<std::net::UdpSocket> {
    use std::os::fd::AsFd;
    Ok(socket.as_fd().try_clone_to_owned()?.into())
}

#[cfg(windows)]
fn clone_std(socket: &UdpSocket) -> io::Result<std::net::UdpSocket> {
    use std::os::windows::io::AsSocket;
    Ok(socket.as_socket().try_clone_to_owned()?.into())
}

#[cfg(not(any(unix, windows)))]
fn clone_std(_: &UdpSocket) -> io::Result<std::net::UdpSocket> {
    Err(io::ErrorKind::Unsupported.into())
}

impl UdpClient {
    /// Takes one datagram waiting on the replaced socket into the input
    /// buffer, if its time is not up; returns its length. The duplicate is
    /// closed once its time is up.
    pub(super) fn poll_old_socket(&mut self, cx: &mut Context<'_>) -> Option<usize> {
        let now = self.now();
        let old = self.old.as_mut()?;
        if old.until <= now {
            self.old = None;
            return None;
        }
        if let Some(copy) = old.unregistered.take() {
            // Polled by an operation: within the runtime that drives the
            // current socket.
            match UdpSocket::from_std(copy) {
                Ok(socket) => old.socket = Some(socket),
                Err(_) => {
                    self.old = None;
                    return None;
                }
            }
        }
        let socket = old.socket.as_ref()?;
        let mut input = ReadBuf::new(&mut self.input);
        match socket.poll_recv(cx, &mut input) {
            Poll::Ready(Ok(())) => Some(input.filled().len()),
            Poll::Ready(Err(error)) if super::transient(&error) => None,
            Poll::Ready(Err(_)) => {
                self.old = None;
                None
            }
            Poll::Pending => None,
        }
    }
}
