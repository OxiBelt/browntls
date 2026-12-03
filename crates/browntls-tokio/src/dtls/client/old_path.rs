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

/// A second handle on `socket`, registered with the current runtime, or
/// `None` outside one or where the platform cannot duplicate it.
pub(super) fn duplicate(socket: &UdpSocket) -> Option<UdpSocket> {
    tokio::runtime::Handle::try_current().ok()?;
    let copy = clone_std(socket).ok()?;
    copy.set_nonblocking(true).ok()?;
    UdpSocket::from_std(copy).ok()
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
    /// buffer, if its time is not up; returns its length.
    pub(super) fn poll_old_socket(&mut self, cx: &mut Context<'_>) -> Option<usize> {
        let (old, until) = self.old.as_ref()?;
        if *until <= self.now() {
            self.old = None;
            return None;
        }
        let mut input = ReadBuf::new(&mut self.input);
        match old.poll_recv(cx, &mut input) {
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
