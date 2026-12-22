//! Receiving one datagram within a wait.
//!
//! Elsewhere this is a receive under a read timeout (`SO_RCVTIMEO`). On
//! Windows, a blocking receive that times out leaves the socket "in an
//! indeterminate state" and it "should be closed" (Microsoft's `SOL_SOCKET`
//! option reference), while the adapters would receive under short timeouts
//! again and again. With such receives their tests on Windows CI runners
//! intermittently timed out waiting for a datagram, and receives now and then
//! failed with `ERROR_IO_PENDING` (os error 997), which is consistent with
//! that. On Windows the adapters wait with `WSAPoll` instead and then receive
//! without blocking, so no receive ever times out.

use core::time::Duration;
use std::io;
use std::net::{SocketAddr, UdpSocket};

use super::MIN_WAIT;

/// Receives one datagram from the connected `socket`, waiting at most
/// `wait` (`None`: without a limit; a wait shorter than [`MIN_WAIT`] waits
/// [`MIN_WAIT`]). If nothing arrives within the wait, fails with
/// [`io::ErrorKind::TimedOut`] or [`io::ErrorKind::WouldBlock`].
pub(crate) fn recv(
    socket: &UdpSocket,
    buf: &mut [u8],
    wait: Option<Duration>,
) -> io::Result<usize> {
    let wait = wait.map(|wait| wait.max(MIN_WAIT));
    #[cfg(windows)]
    {
        readable(socket, wait)?;
        without_blocking(socket, |socket| socket.recv(buf))
    }
    #[cfg(not(windows))]
    {
        socket.set_read_timeout(wait)?;
        socket.recv(buf)
    }
}

/// Receives on a socket with exactly one reader, within `wait`.
///
/// On Windows, readiness is followed by a blocking receive without changing
/// the mode shared with socket clones. No other handle may receive from this
/// socket between those operations. In particular, this is suitable for a
/// dedicated reader whose owner only sends through its clone.
pub(crate) fn recv_exclusive(
    socket: &UdpSocket,
    buf: &mut [u8],
    wait: Duration,
) -> io::Result<usize> {
    let wait = wait.max(MIN_WAIT);
    #[cfg(windows)]
    {
        use rustix::event::PollFlags;

        let ready = poll_revents(socket, Some(wait))?;
        if ready.contains(PollFlags::NVAL) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        // Error-only wakes do not guarantee that a blocking recv completes.
        if !ready.intersects(PollFlags::IN) {
            return Err(socket
                .take_error()?
                .unwrap_or_else(|| io::Error::other("exclusive UDP reader became unreadable")));
        }
        socket.recv(buf)
    }
    #[cfg(not(windows))]
    {
        socket.set_read_timeout(Some(wait))?;
        socket.recv(buf)
    }
}

/// [`recv`] for an unconnected `socket`, with the sender's address.
pub(crate) fn recv_from(
    socket: &UdpSocket,
    buf: &mut [u8],
    wait: Option<Duration>,
) -> io::Result<(usize, SocketAddr)> {
    let wait = wait.map(|wait| wait.max(MIN_WAIT));
    #[cfg(windows)]
    {
        readable(socket, wait)?;
        without_blocking(socket, |socket| socket.recv_from(buf))
    }
    #[cfg(not(windows))]
    {
        socket.set_read_timeout(wait)?;
        socket.recv_from(buf)
    }
}

/// The longest single `WSAPoll` wait: its timeout is a C `int` of
/// milliseconds. A longer wait ends early as a timeout, which the adapters
/// treat as nothing received, and wait again.
#[cfg(windows)]
const MAX_POLL: Duration = Duration::from_secs(3600);

/// Waits until `socket` has a datagram (or an error) to read, for at most
/// `wait`.
#[cfg(windows)]
fn readable(socket: &UdpSocket, wait: Option<Duration>) -> io::Result<()> {
    use rustix::event::PollFlags;

    let ready = poll_revents(socket, wait)?;
    // Not a socket (any more): no receive would ever succeed.
    if ready.contains(PollFlags::NVAL) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // Readable, or an error (such as an ICMP report) that the nonblocking
    // receive then returns.
    Ok(())
}

#[cfg(windows)]
fn poll_revents(
    socket: &UdpSocket,
    wait: Option<Duration>,
) -> io::Result<rustix::event::PollFlags> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let timeout = wait
        .map(|wait| Timespec::try_from(wait.min(MAX_POLL)))
        .transpose()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut fds = [PollFd::new(socket, PollFlags::IN)];
    if poll(&mut fds, timeout.as_ref())? == 0 {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(fds[0].revents())
}

/// Runs `receive` with `socket` in non-blocking mode, then puts it back in
/// blocking mode: what another reader of the socket took meanwhile fails
/// with [`io::ErrorKind::WouldBlock`] instead of blocking past the wait.
/// Copies of the socket (`try_clone`) may share the mode, so a send on one
/// of them in that moment does not block either: the adapters' sends on
/// shared sockets are best effort.
#[cfg(windows)]
fn without_blocking<T>(
    socket: &UdpSocket,
    receive: impl FnOnce(&UdpSocket) -> io::Result<T>,
) -> io::Result<T> {
    socket.set_nonblocking(true)?;
    let result = receive(socket);
    let restored = socket.set_nonblocking(false);
    let value = result?;
    restored?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn pair() -> (UdpSocket, UdpSocket) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        (a, b)
    }

    #[test]
    fn nothing_within_the_wait_is_a_transient_error() {
        let (a, _b) = pair();
        let start = Instant::now();
        let err = recv(&a, &mut [0; 8], Some(Duration::from_millis(20))).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{err:?}"
        );
        assert!(start.elapsed() >= Duration::from_millis(15));
    }

    #[test]
    fn a_waiting_datagram_is_received_and_the_socket_stays_blocking() {
        let (a, b) = pair();
        b.send(b"one").unwrap();
        let mut buf = [0; 8];
        assert_eq!(recv(&a, &mut buf, Some(Duration::from_secs(5))).unwrap(), 3);
        assert_eq!(&buf[..3], b"one");
        b.send(b"two").unwrap();
        let (len, from) = recv_from(&a, &mut buf, None).unwrap();
        assert_eq!((len, from), (3, b.local_addr().unwrap()));
        // Still blocking: a read timeout applies to a plain receive.
        a.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let err = a.recv(&mut buf).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_datagram_sent_during_the_wait_ends_it() {
        let (a, b) = pair();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            b.send(b"late").unwrap();
        });
        let mut buf = [0; 8];
        let len = recv(&a, &mut buf, Some(Duration::from_secs(10))).unwrap();
        assert_eq!(&buf[..len], b"late");
        sender.join().unwrap();
    }

    #[test]
    fn exclusive_reader_remains_usable_after_idle_wait() {
        let (a, b) = pair();
        let mut buf = [0; 8];
        let error = recv_exclusive(&a, &mut buf, Duration::from_millis(20)).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        b.send(b"later").unwrap();
        let length = recv_exclusive(&a, &mut buf, Duration::from_secs(1)).unwrap();
        assert_eq!(&buf[..length], b"later");
    }
}
