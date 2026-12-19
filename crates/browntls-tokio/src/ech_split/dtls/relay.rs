//! [`Forward::relay`]: the protected datagrams between a client and the
//! selected back-end relay.

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;

use browntls_core::Error;
use browntls_core::ech::split::dtls::{
    BackendTunnel, BackendTunnelClientConfig, DtlsClientFacing, TunnelReassemblyBudget,
    TunnelReassemblyLease,
};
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
    /// A datagram from the primary protected relay.
    Backend(io::Result<usize>),
    /// A datagram from a path's protected relay.
    Path(usize, io::Result<usize>),
    /// A path's time is up.
    PathDue,
    Timeout,
}

/// A further address of the client (RFC 9853), with an independent
/// authenticated tunnel and connected socket.
struct Path {
    client: SocketAddr,
    state: Arc<PathState>,
    backend: UdpSocket,
    tunnel: BackendTunnel,
    reassembly: TunnelReassemblyLease,
    created: Instant,
    /// Whether the path tunnel authenticated.
    heard: bool,
    /// When a datagram last went either way on it.
    last: Instant,
}

impl Path {
    /// When this path ends: unconfirmed by the relay, or quiet.
    fn due(&self, limits: &browntls_core::ech::split::SplitLimits) -> Instant {
        match self.heard {
            false => self.created + limits.unvalidated_timeout,
            true => self.last + limits.idle_timeout,
        }
    }

    fn tunnel_due(&self, origin: Instant) -> Option<Instant> {
        self.tunnel.next_timeout().map(|due| origin + due)
    }

    /// Whether this path goes on at `now`.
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
    /// Relays this client's datagrams through an authenticated DTLS tunnel
    /// to the selected protected relay until the forward ends. Dropping
    /// the future ends the relay and its sockets.
    ///
    /// `backend` must be connected to the selected protected relay and
    /// serve this forward only. `tunnel` authenticates that relay. Every
    /// inner DTLS datagram, including after the inner handshake completes,
    /// passes through the tunnel; the adapter never copies raw datagrams to
    /// or from the UDP socket.
    ///
    /// Resolves to `Ok(())` when the forward relayed and then went without
    /// a datagram from either side for the idle timeout of its
    /// [`SplitLimits`](browntls_core::ech::split::SplitLimits). Fails with
    /// `TimedOut` when the client's address was not validated, or the
    /// inner handshake did not complete, within their timeouts; with
    /// `InvalidData`, wrapping a [`browntls_core::Error`], on a protocol or
    /// tunnel error; with `ConnectionAborted` when the driver dropped the
    /// forward; with `OutOfMemory` when the shared tunnel reassembly budget
    /// refuses growth; and with a socket error from `backend`. ICMP reports
    /// are ignored.
    ///
    /// With [`DtlsClientFacingAcceptor::with_connection_id_routing`], a
    /// datagram from another address whose connection ID names this
    /// forward, once the inner handshake relays, opens a separate socket
    /// and authenticated tunnel using the same configuration. Client
    /// datagrams on that path are encrypted into its tunnel, and only
    /// decrypted inner replies are sent to the client. The path is bound
    /// to port 0 of `backend`'s local address. Existing path count, rate,
    /// queue, return-routability and cancellation bounds still apply.
    ///
    /// [`DtlsClientFacingAcceptor::with_connection_id_routing`]:
    ///     browntls_core::ech::split::DtlsClientFacingAcceptor::with_connection_id_routing
    pub async fn relay(
        self,
        backend: UdpSocket,
        tunnel_config: Arc<BackendTunnelClientConfig>,
    ) -> io::Result<()> {
        if backend.peer_addr().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an ECH split forward needs a connected protected relay socket",
            ));
        }
        let Self {
            engine,
            reassembly,
            mut link,
            shared,
            routed,
            limits,
            created,
        } = self;
        let mut engine = engine
            .connect_backend(&tunnel_config)
            .map_err(invalid_data)?;
        let mut primary_lease = reassembly.lease();
        if !primary_lease.settle(engine.backend_reassembly_bytes()) {
            return Err(budget_error());
        }
        let origin = Instant::now();
        let mut buf = vec![0; MAX_DATAGRAM];
        let mut last = Instant::now();
        let mut client_first = true;
        let mut backend_cursor = 0usize;
        let mut paths: Vec<Path> = Vec::new();
        let mut route_sent = false;

        loop {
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
            if engine.is_inner_relaying() {
                shared.relaying.store(true, Ordering::Release);
            }
            flush(&mut engine, &mut primary_lease, &backend, &link, origin).await?;

            let now = Instant::now();
            paths.retain(|path| path.lives(&limits, now));
            let (due, timeout) = if !engine.is_address_validated() {
                (
                    created + limits.unvalidated_timeout,
                    "the address was not validated",
                )
            } else if !engine.is_inner_relaying() {
                (
                    created + limits.handshake_timeout,
                    "the handshake did not complete",
                )
            } else {
                (last + limits.idle_timeout, "")
            };
            let path_due = paths.iter().map(|path| path.due(&limits)).min();
            let tunnel_due = engine
                .next_backend_timeout()
                .map(|at| origin + at)
                .into_iter()
                .chain(paths.iter().filter_map(|path| path.tunnel_due(origin)))
                .min();
            let wake_due = [Some(due), path_due, tunnel_due]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(due);
            client_first = !client_first;
            let input = {
                let mut sleep = pin!(sleep_until(wake_due));
                let (rx, buf, paths) = (&mut link.rx, &mut buf, &paths);
                poll_fn(|cx| {
                    let now = Instant::now();
                    if path_due.is_some_and(|at| at <= now) {
                        return Poll::Ready(Input::PathDue);
                    }
                    if wake_due <= now {
                        return Poll::Ready(Input::Timeout);
                    }
                    for client in [client_first, !client_first] {
                        if client {
                            if let Poll::Ready(queued) = rx.poll_recv(cx) {
                                return Poll::Ready(Input::Client(
                                    queued.map(|q| (q.data, q.from, q.path)),
                                ));
                            }
                        } else {
                            let sources = paths.len() + 1;
                            for offset in 0..sources {
                                let source = (backend_cursor + offset) % sources;
                                let mut read = ReadBuf::new(buf);
                                if source == 0 {
                                    if let Poll::Ready(result) = backend.poll_recv(cx, &mut read) {
                                        let len = read.filled().len();
                                        backend_cursor = (source + 1) % sources;
                                        return Poll::Ready(Input::Backend(result.map(|()| len)));
                                    }
                                } else {
                                    let at = source - 1;
                                    if let Poll::Ready(result) =
                                        paths[at].backend.poll_recv(cx, &mut read)
                                    {
                                        let len = read.filled().len();
                                        backend_cursor = (source + 1) % sources;
                                        return Poll::Ready(Input::Path(at, result.map(|()| len)));
                                    }
                                }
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
                Input::Client(Some((datagram, from, None))) if from == link.peer => {
                    last = Instant::now();
                    engine.read_client(&datagram)
                }
                Input::Client(Some((datagram, from, Some(state)))) => {
                    if state.answered.load(Ordering::Acquire) {
                        last = Instant::now();
                    }
                    if engine.is_inner_relaying() && limits.max_paths > 1 {
                        to_path(
                            &mut paths,
                            &backend,
                            &tunnel_config,
                            &reassembly,
                            from,
                            state,
                            &datagram,
                            &limits,
                            origin,
                        )
                        .await;
                    } else {
                        state.ended.store(true, Ordering::Release);
                    }
                    Ok(())
                }
                Input::Client(Some(_)) => Ok(()),
                Input::Backend(Ok(len)) => {
                    last = Instant::now();
                    if !primary_lease.reserve_growth(engine.backend_reassembly_bytes()) {
                        return Err(budget_error());
                    }
                    let result = engine.read_backend_tunnel(&buf[..len], origin.elapsed());
                    if !primary_lease.settle(engine.backend_reassembly_bytes()) {
                        return Err(budget_error());
                    }
                    result
                }
                Input::Path(at, Ok(len)) if at < paths.len() => {
                    let now = origin.elapsed();
                    let path = &mut paths[at];
                    if !path
                        .reassembly
                        .reserve_growth(path.tunnel.reassembly_bytes())
                    {
                        paths.swap_remove(at);
                        continue;
                    }
                    let result = path.tunnel.read_outer_datagram(&buf[..len], now);
                    if !path.reassembly.settle(path.tunnel.reassembly_bytes()) {
                        paths.swap_remove(at);
                        continue;
                    }
                    match result {
                        Ok(()) => {
                            if flush_path(path, origin).await.is_err() {
                                paths.swap_remove(at);
                                continue;
                            }
                            while let Some(inner) = path.tunnel.take_inner_datagram() {
                                path.heard = true;
                                path.state.answered.store(true, Ordering::Release);
                                path.last = Instant::now();
                                last = path.last;
                                let _ = link.socket.send_to(&inner, path.client).await;
                            }
                            Ok(())
                        }
                        Err(_) => {
                            paths.swap_remove(at);
                            Ok(())
                        }
                    }
                }
                Input::Path(at, Err(error)) if at < paths.len() && !transient(&error) => {
                    paths.swap_remove(at);
                    Ok(())
                }
                Input::Path(..) | Input::PathDue => Ok(()),
                Input::Backend(Err(error)) if transient(&error) => Ok(()),
                Input::Backend(Err(error)) => return Err(error),
                Input::Timeout => {
                    let now = origin.elapsed();
                    if engine.next_backend_timeout().is_some_and(|at| at <= now) {
                        let result = engine.handle_backend_timeout(now);
                        if !primary_lease.settle(engine.backend_reassembly_bytes()) {
                            return Err(budget_error());
                        }
                        if let Err(error) = result {
                            flush(&mut engine, &mut primary_lease, &backend, &link, origin).await?;
                            return Err(invalid_data(error));
                        }
                    }
                    let mut at = 0;
                    while at < paths.len() {
                        if paths[at]
                            .tunnel
                            .next_timeout()
                            .is_some_and(|due| due <= now)
                        {
                            let result = paths[at].tunnel.handle_timeout(now);
                            let actual = paths[at].tunnel.reassembly_bytes();
                            let settled = paths[at].reassembly.settle(actual);
                            if !settled
                                || result.is_err()
                                || flush_path(&mut paths[at], origin).await.is_err()
                            {
                                paths.swap_remove(at);
                            } else {
                                at += 1;
                            }
                        } else {
                            at += 1;
                        }
                    }
                    let now = Instant::now();
                    paths.retain(|path| path.lives(&limits, now));
                    if now >= due {
                        if timeout.is_empty() {
                            return Ok(());
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("ECH split: {timeout} in time"),
                        ));
                    }
                    continue;
                }
            };

            if let Err(error) = result {
                // Send any client-facing alerts before returning.
                flush(&mut engine, &mut primary_lease, &backend, &link, origin).await?;
                return Err(invalid_data(error));
            }
        }
    }
}

/// Sends client inner datagrams through a path's independent tunnel,
/// opening the socket and tunnel first when needed.
#[allow(clippy::too_many_arguments)]
async fn to_path(
    paths: &mut Vec<Path>,
    backend: &UdpSocket,
    config: &BackendTunnelClientConfig,
    reassembly: &Arc<TunnelReassemblyBudget>,
    client: SocketAddr,
    state: Arc<PathState>,
    datagram: &[u8],
    limits: &browntls_core::ech::split::SplitLimits,
    origin: Instant,
) {
    let now = Instant::now();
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
                #[cfg(browntls_route_probe)]
                super::route_probe::path_rejected();
                state.ended.store(true, Ordering::Release);
                return;
            }
            let Some(socket) = open_path(backend).await else {
                state.ended.store(true, Ordering::Release);
                return;
            };
            let Ok(tunnel) = BackendTunnel::client(config) else {
                state.ended.store(true, Ordering::Release);
                return;
            };
            let mut lease = reassembly.lease();
            if !lease.settle(tunnel.reassembly_bytes()) {
                state.ended.store(true, Ordering::Release);
                return;
            }
            paths.push(Path {
                client,
                state,
                backend: socket,
                tunnel,
                reassembly: lease,
                created: now,
                heard: false,
                last: now,
            });
            #[cfg(browntls_route_probe)]
            super::route_probe::path_opened();
            paths.len() - 1
        }
    };
    let path = &mut paths[at];
    path.last = now;
    if path.tunnel.send_inner_datagram(datagram).is_err() || flush_path(path, origin).await.is_err()
    {
        paths.swap_remove(at);
    }
}

/// Opens a path socket from the primary tunnel socket's local address.
async fn open_path(backend: &UdpSocket) -> Option<UdpSocket> {
    let target = backend.peer_addr().ok()?;
    let mut local = backend.local_addr().ok()?;
    local.set_port(0);
    let socket = UdpSocket::bind(local).await.ok()?;
    socket.connect(target).await.ok()?;
    Some(socket)
}

/// Sends all outer datagrams queued by a migration path tunnel.
async fn flush_path(path: &mut Path, origin: Instant) -> io::Result<()> {
    let result = async {
        while let Some(datagram) = path
            .tunnel
            .take_outer_datagram(origin.elapsed())
            .map_err(invalid_data)?
        {
            match path.backend.send(&datagram).await {
                Err(error) if !transient(&error) => return Err(error),
                _ => {}
            }
        }
        Ok(())
    }
    .await;
    // Taking output can expire an incomplete frame too.
    if !path.reassembly.settle(path.tunnel.reassembly_bytes()) {
        return Err(budget_error());
    }
    result
}

/// Sends outer tunnel datagrams and client-facing inner datagrams.
async fn flush(
    engine: &mut DtlsClientFacing,
    reassembly: &mut TunnelReassemblyLease,
    backend: &UdpSocket,
    link: &Link,
    origin: Instant,
) -> io::Result<()> {
    let result = async {
        while let Some(datagram) = engine
            .take_for_backend_tunnel(origin.elapsed())
            .map_err(invalid_data)?
        {
            match backend.send(&datagram).await {
                Err(error) if !transient(&error) => return Err(error),
                _ => {}
            }
        }
        while let Some(datagram) = engine.take_for_client() {
            let _ = link.socket.send_to(&datagram, link.peer).await;
        }
        Ok(())
    }
    .await;
    if !reassembly.settle(engine.backend_reassembly_bytes()) {
        return Err(budget_error());
    }
    result
}

/// Errors that leave a socket usable: ICMP reports and interruptions.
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

fn budget_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        "ECH split tunnel reassembly budget exhausted",
    )
}
