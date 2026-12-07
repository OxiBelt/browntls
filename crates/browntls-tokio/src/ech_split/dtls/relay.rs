//! [`Forward::relay`]: the datagrams between a client and the back-end
//! server it was forwarded to.

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;

use browntls_core::Error;
use browntls_core::ech::split::DtlsClientFacing;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

use super::{Forward, Link, PathState};

/// The largest UDP payload.
const MAX_DATAGRAM: usize = 65_535;

/// What woke the relay.
enum Input {
    /// A datagram from the client (from one of its addresses, and on which
    /// path), or `None` once the driver forgot it.
    Client(Option<(Vec<u8>, SocketAddr, Option<Arc<PathState>>)>),
    /// A datagram from the back-end server, of this length.
    Backend(io::Result<usize>),
    /// A datagram from the back-end server on the socket of a further
    /// path, of this length.
    Path(usize, io::Result<usize>),
    /// A path's time is up.
    PathDue,
    Timeout,
}

/// A further address of the client (RFC 9853), with a socket of its own
/// toward the back-end server. Dropping it frees the address in the
/// driver.
struct Path {
    client: SocketAddr,
    state: Arc<PathState>,
    backend: UdpSocket,
    created: Instant,
    /// Whether the back-end server sent on this path.
    heard: bool,
    /// When a datagram last went either way on it.
    last: Instant,
}

impl Path {
    /// When this path ends: unconfirmed by the back-end server, or quiet.
    fn due(&self, limits: &browntls_core::ech::split::SplitLimits) -> Instant {
        match self.heard {
            false => self.created + limits.unvalidated_timeout,
            true => self.last + limits.idle_timeout,
        }
    }

    /// Whether the path goes on at `now`.
    fn lives(&self, limits: &browntls_core::ech::split::SplitLimits, now: Instant) -> bool {
        !self.state.ended.load(Ordering::Acquire) && self.due(limits) > now
    }
}

impl Drop for Path {
    fn drop(&mut self) {
        self.state.ended.store(true, Ordering::Release);
    }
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
    ///
    /// With [`DtlsClientFacingAcceptor::with_connection_id_routing`], a
    /// datagram from another address whose connection ID names the
    /// back-end server's route, once the forward relays, is the client on
    /// a new path (RFC 9853): the relay opens a socket of its own for it,
    /// bound to an ephemeral port and connected to `backend`'s back-end
    /// server, so that the back-end server sees a new address too and
    /// validates it with its own return routability checks; what it sends
    /// on that socket goes to that address. The path's socket is bound to
    /// port 0 of `backend`'s local address, with no other option of
    /// `backend`'s. There are at most [`SplitLimits::max_paths`]
    /// addresses: the driver gives a further one the place of the oldest
    /// path the back-end server never answered, or else of the oldest. A
    /// path the back-end server sends nothing on within the unvalidated
    /// timeout, such as one opened by a copied datagram, ends, and so does
    /// one without a datagram either way for the idle timeout; the forward
    /// is idle only once all its paths are. A path whose socket fails
    /// ends; the forward goes on. An ended path's address is free again:
    /// a ClientHello from it is a new client's, and so is one from a path
    /// the back-end server never answered.
    ///
    /// [`DtlsClientFacingAcceptor::with_connection_id_routing`]: browntls_core::ech::split::DtlsClientFacingAcceptor::with_connection_id_routing
    /// [`SplitLimits::max_paths`]: browntls_core::ech::split::SplitLimits::max_paths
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
            routed,
            limits,
            created,
        } = self;
        let mut buf = vec![0; MAX_DATAGRAM];
        let mut last = Instant::now();
        let mut client_first = true;
        let mut paths: Vec<Path> = Vec::new();
        let mut route_sent = false;
        loop {
            // Before the client sees the answer: the driver evicts no
            // validated forward.
            if engine.is_address_validated() {
                shared.validated.store(true, Ordering::Release);
            }
            if !route_sent && let Some(route) = engine.connection_id_route() {
                route_sent = true;
                routed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((link.peer, route, shared.clone()));
            }
            if engine.is_relaying() {
                shared.relaying.store(true, Ordering::Release);
            }
            flush(&mut engine, &backend, &link).await?;
            let now = Instant::now();
            paths.retain(|path| path.lives(&limits, now));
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
            let path_due = paths.iter().map(|path| path.due(&limits)).min();
            client_first = !client_first;
            let input = {
                let mut sleep = pin!(sleep_until(due));
                let mut path_sleep = pin!(sleep_until(path_due.unwrap_or(due)));
                let (rx, buf, paths) = (&mut link.rx, &mut buf, &paths);
                poll_fn(|cx| {
                    for client in [client_first, !client_first] {
                        if client {
                            if let Poll::Ready(queued) = rx.poll_recv(cx) {
                                return Poll::Ready(Input::Client(
                                    queued.map(|q| (q.data, q.from, q.path)),
                                ));
                            }
                        } else {
                            let mut read = ReadBuf::new(buf);
                            if let Poll::Ready(result) = backend.poll_recv(cx, &mut read) {
                                let len = read.filled().len();
                                return Poll::Ready(Input::Backend(result.map(|()| len)));
                            }
                            for (at, path) in paths.iter().enumerate() {
                                let mut read = ReadBuf::new(buf);
                                if let Poll::Ready(result) = path.backend.poll_recv(cx, &mut read) {
                                    let len = read.filled().len();
                                    return Poll::Ready(Input::Path(at, result.map(|()| len)));
                                }
                            }
                        }
                    }
                    if path_due.is_some() && path_sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Input::PathDue);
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
                Input::Client(Some((datagram, from, None))) if from == link.peer => {
                    last = Instant::now();
                    engine.read_client(&datagram)
                }
                Input::Client(Some((datagram, from, Some(state)))) => {
                    // Copies on a path the back-end server never answered
                    // do not keep the forward alive.
                    if state.answered.load(Ordering::Acquire) {
                        last = Instant::now();
                    }
                    if engine.is_relaying() && limits.max_paths > 1 {
                        to_path(&mut paths, &backend, from, state, &datagram, &limits).await;
                    } else {
                        state.ended.store(true, Ordering::Release);
                    }
                    Ok(())
                }
                Input::Client(Some(_)) => Ok(()),
                Input::Backend(Ok(len)) => {
                    last = Instant::now();
                    engine.read_backend(&buf[..len])
                }
                Input::Path(at, Ok(len)) if at < paths.len() => {
                    let now = Instant::now();
                    last = now;
                    let path = &mut paths[at];
                    path.heard = true;
                    path.state.answered.store(true, Ordering::Release);
                    path.last = now;
                    // A datagram the public socket cannot send is as good
                    // as lost.
                    let _ = link.socket.send_to(&buf[..len], path.client).await;
                    Ok(())
                }
                Input::Path(at, Err(error)) if at < paths.len() && !transient(&error) => {
                    paths.swap_remove(at);
                    Ok(())
                }
                Input::Path(..) | Input::PathDue => Ok(()),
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

/// Sends `datagram`, from the client's further address `client`, to the
/// back-end server on the socket of the path `state`, opening it first if
/// there is none: the driver chose the path, and ended the one it
/// replaces.
async fn to_path(
    paths: &mut Vec<Path>,
    backend: &UdpSocket,
    client: SocketAddr,
    state: Arc<PathState>,
    datagram: &[u8],
    limits: &browntls_core::ech::split::SplitLimits,
) {
    let now = Instant::now();
    // An ended path goes; so does any other at this address, which the
    // driver gave up.
    paths.retain(|path| {
        path.lives(limits, now) && (path.client != client || Arc::ptr_eq(&path.state, &state))
    });
    if state.ended.load(Ordering::Acquire) {
        return;
    }
    let at = match paths
        .iter()
        .position(|path| Arc::ptr_eq(&path.state, &state))
    {
        Some(at) => at,
        None => {
            if paths.len() + 1 >= limits.max_paths {
                // Not one the driver made room for: as many as it allows.
                state.ended.store(true, Ordering::Release);
                return;
            }
            let Some(socket) = open_path(backend).await else {
                state.ended.store(true, Ordering::Release);
                return;
            };
            paths.push(Path {
                client,
                state,
                backend: socket,
                created: now,
                heard: false,
                last: now,
            });
            paths.len() - 1
        }
    };
    let path = &mut paths[at];
    path.last = now;
    match path.backend.send(datagram).await {
        Err(error) if !transient(&error) => {
            paths.swap_remove(at);
        }
        _ => {}
    }
}

/// A socket for a new path: bound to port 0 of `backend`'s local address
/// and connected to its back-end server.
async fn open_path(backend: &UdpSocket) -> Option<UdpSocket> {
    let target = backend.peer_addr().ok()?;
    let mut local = backend.local_addr().ok()?;
    local.set_port(0);
    let socket = UdpSocket::bind(local).await.ok()?;
    socket.connect(target).await.ok()?;
    Some(socket)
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
