//! Encrypted Client Hello split mode through the Tokio client-facing
//! server (`ech_split::dtls`): `ClientFacingListener`, its driver, forwards
//! relayed to a back-end event server with `ech_backend`, and local clients
//! on the low-level driver over their datagram pipe.
//!
//! Flag bit 4 selects [`relay_session`] instead: one protected relay session
//! driven directly, with no operations.
//!
//! Flag bit 0 picks RustCrypto for both sides, bit 2 connection ID routing: the
//! back-end server issues its connection IDs under a routing key that the
//! client-facing server holds too, and runs return routability checks (RFC
//! 9853) with clients that do. With bit 3 too, the back-end server changes keys
//! before serving (`set_connection_id_routing`), and the listener takes an
//! acceptor that holds both (`set_acceptor`, after refusing one with other ECH
//! keys). The input after the MTU byte holds the split limits (`max_forwards`
//! 1 + byte modulo 4, `max_unvalidated` and `max_unvalidated_per_source` up to
//! it, the unvalidated and idle timeouts in steps of 50 ms, and with routing
//! the path bounds of `setup::path_limits`), the queue limits (`max_local` and
//! `accept_queue` 1 + byte modulo 4, `peer_queue` the smallest the listener
//! accepts, one transmission burst of 10, + byte modulo 4), then up to
//! [`MAX_OPS`] operations (first byte modulo 5), none started after
//! [`OPS_BUDGET`] (and no copies or moves of op 1 after [`MOVES_BUDGET`]):
//!
//! 0. first ClientHello: source (127.0.0.1 to 127.0.0.4), offer (none,
//!    the server's keys, stale keys, GREASE), from a low-level client; an
//!    accepted offer's forward is kept;
//! 1. forward: source; an accepted offer through `UdpClient` relayed to
//!    the back-end server, one datagram each way; with routing, then a
//!    move (bit 0: copies of the client's connection ID sent from another
//!    address, bit 1: the client moves to a new socket from a chosen
//!    source under a spare ID); then the relay is cancelled;
//! 2. local: whether through `into_parts`; a GREASE client through the
//!    pipe and a `ServerDriver`, one datagram each way;
//! 3. relay the kept forwards on silent back-end sockets until they end
//!    (or for 300 ms);
//! 4. junk: whether from a new address, then one shaped datagram.
//!
//! Then the listener and every forward are dropped, and the driver must
//! end. One backend relay task serves accepted forwards; op 3 starts at most
//! one temporary relay task for its silent-target timeout check. Each task
//! is aborted with its own socket after use. The driver is polled alongside
//! each operation.
//!
//! Checked properties: nothing panics; the driver runs until the end and
//! then ends without an error; a forward is decided only for an accepted
//! offer from the address that sent it, names `localhost` and is
//! accepted; offers that do not decrypt get the cookie exchange and no
//! forward; a forward whose client never validates its address ends with
//! `TimedOut` or `ConnectionAborted`; a complete handshake through a
//! forward or a local pipe exchanges its data; nothing reaches an address
//! that only sent copies of a connection ID, and a client's new address
//! is never decided as a client of its own.

use std::io;
use std::pin::Pin;

use browntls_core::dtls::{ClientConnection, Settings};
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::dtls::{BackendTunnelClientConfig, BackendTunnelServerConfig};
use browntls_core::ech::split::{DtlsClientFacingAcceptor, SplitLimits};
use browntls_tokio::dtls::low_level::ServerDriver;
use browntls_tokio::ech_split::dtls::{
    BackendRelay, BackendRelaySession, ClientFacingListener, Decided, Forward, QueueLimits,
};
use tokio::task::JoinHandle;

use super::*;
use crate::tls_dtls::backend_session;
use crate::tls_dtls::setup::EchOffer;
use crate::tls_dtls::shape;

/// Operations per input.
const MAX_OPS: usize = 10;
/// No operation starts after this long. A failed handshake costs up to
/// `with_driver`'s two seconds, op 3 up to 300 ms for each kept forward,
/// and the driver's end two more: all of it fits in the input's ten
/// seconds, with room for sanitizer builds.
const OPS_BUDGET: Duration = Duration::from_secs(4);
/// No forward copies or moves after this long: those are two more stages
/// of up to `with_driver`'s two seconds each (in practice about 150 ms and
/// 1.5 s), so that an operation started before it ends within seven
/// seconds, and one started later by `OPS_BUDGET` and two seconds; the
/// driver's end two more still fit in the input's ten seconds.
const MOVES_BUDGET: Duration = Duration::from_secs(1);
/// The smallest `QueueLimits::peer_queue` the listener accepts: one DTLS
/// transmission burst.
const MIN_PEER_QUEUE: usize = 10;

type Run = Pin<Box<dyn Future<Output = io::Result<()>>>>;

/// Owns a relay task created by this harness. Dropping it cannot leave the
/// task or its UDP socket running in the current-thread runtime.
struct RelayTask(JoinHandle<io::Result<()>>);

impl Drop for RelayTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl RelayTask {
    async fn abort_and_wait(&mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}

async fn start_relay(
    config: &BackendTunnelServerConfig,
    target: SocketAddr,
) -> (SocketAddr, RelayTask) {
    let outer = socket().await;
    let address = outer.local_addr().expect("relay address");
    let relay = BackendRelay::new(config, outer, target).expect("backend relay");
    let task = tokio::spawn(relay.run(std::future::pending::<()>()));
    (address, RelayTask(task))
}

fn tunnel_configs(rustcrypto: bool) -> (Arc<BackendTunnelClientConfig>, BackendTunnelServerConfig) {
    let provider = Arc::new(setup::provider(rustcrypto).clone());
    let name = browntls_pki::DnsName::try_from("relay.local")
        .expect("fixed tunnel name")
        .to_owned();
    let identity = b"browntls-fuzz-relay".to_vec();
    let key = vec![0x5a; 32];
    let client = BackendTunnelClientConfig::with_psk(
        provider.clone(),
        name.clone(),
        identity.clone(),
        key.clone(),
    )
    .expect("tunnel client config");
    let server = BackendTunnelServerConfig::with_psks(
        provider,
        name,
        vec![(identity, key)],
        browntls_core::crypto::rustcrypto::Ticketer::new().expect("tunnel cookie sealer"),
    )
    .expect("tunnel server config");
    (Arc::new(client), server)
}

/// Polls `operation` to completion while the driver runs too.
async fn with_driver<T>(run: &mut Run, operation: impl Future<Output = T>) -> T {
    let mut operation = pin!(operation);
    bounded(poll_fn(|cx| {
        if let Poll::Ready(result) = run.as_mut().poll(cx) {
            panic!("the driver ended early: {result:?}");
        }
        operation.as_mut().poll(cx)
    }))
    .await
}

fn read_limits(input: &mut Input<'_>, routed: bool) -> SplitLimits {
    let max_forwards = 1 + input.choose(4);
    let max_unvalidated = 1 + input.choose(max_forwards);
    let step = |n: usize| Duration::from_millis(50 * (1 + n as u64));
    let unvalidated = step(input.choose(8));
    let limits = SplitLimits {
        max_forwards,
        max_unvalidated,
        max_unvalidated_per_source: 1 + input.choose(max_unvalidated),
        unvalidated_timeout: unvalidated,
        handshake_timeout: Duration::from_secs(2),
        idle_timeout: step(input.choose(8)),
        ..SplitLimits::default()
    };
    if !routed {
        return limits;
    }
    let (max_paths, path_interval, max_new_paths_per_second) = setup::path_limits(input.byte());
    SplitLimits {
        max_paths,
        path_interval,
        max_new_paths_per_second,
        ..limits
    }
}

async fn socket_from(input: &mut Input<'_>, server: SocketAddr) -> UdpSocket {
    socket_at(1 + input.choose(4) as u8, server).await
}

/// A socket on 127.0.0.`last`, connected to `server`. Copies of a
/// connection ID come from 127.0.0.5 to 127.0.0.8, which no client of the
/// input has, so that nothing meant for a client can reach them.
async fn socket_at(last: u8, server: SocketAddr) -> UdpSocket {
    let ip = std::net::Ipv4Addr::new(127, 0, 0, last);
    let socket = bounded(UdpSocket::bind((ip, 0))).await.expect("socket");
    bounded(socket.connect(server)).await.expect("connect");
    socket
}

fn check(forward: &Forward, from: SocketAddr) {
    assert_eq!(forward.peer_addr(), from);
    assert_eq!(forward.server_name(), Some("localhost"));
    assert_eq!(forward.ech_status(), EchStatus::Accepted);
}

/// A protected relay session over a mutual-certificate tunnel, driven
/// directly (`BackendRelaySession`): an inner datagram from the
/// client-facing server's end reaches a loopback back-end socket from the
/// session's own address (`local_addr`), whose answer the session awaits
/// (`recv_inner`) and seals back; then a deadline (`handle_timeout`).
async fn relay_session() {
    backend_session::budget();
    let now = Duration::from_secs(1000);
    let (mut client, tunnel) = backend_session::authenticated_pair(now);
    let backend = socket().await;
    let mut session = bounded(BackendRelaySession::new(
        tunnel,
        backend.local_addr().expect("address"),
    ))
    .await
    .expect("relay session");
    let local = session.local_addr().expect("session address");
    client.send_inner_datagram(b"ping").expect("inner datagram");
    while let Some(datagram) = client.take_outer_datagram(now).expect("client output") {
        bounded(session.read_outer(&datagram, now))
            .await
            .expect("relay input");
    }
    let mut buf = [0; 64];
    let (len, from) = bounded(backend.recv_from(&mut buf))
        .await
        .expect("inner datagram");
    assert_eq!((&buf[..len], from), (&b"ping"[..], local));
    bounded(backend.send_to(b"pong", local))
        .await
        .expect("answer");
    bounded(session.recv_inner(now)).await.expect("answer read");
    while let Some(datagram) = session.take_outer(now).expect("relay output") {
        client
            .read_outer_datagram(&datagram, now)
            .expect("client input");
    }
    assert_eq!(client.take_inner_datagram().as_deref(), Some(&b"pong"[..]));
    let at = session.next_timeout().unwrap_or(now).max(now);
    session.handle_timeout(at).expect("deadline");
    reached("split relay session");
}

pub(super) async fn exercise(flags: u8, mut input: Input<'_>) {
    if flags & 0x10 != 0 {
        return relay_session().await;
    }
    let rustcrypto = flags & 1 != 0;
    let routed = flags & 4 != 0;
    let rotated = routed && flags & 8 != 0;
    let (current, stale) = setup::ech_server_keys();
    let (_, local) = setup::ech_configs(rustcrypto, EchOffer::None);
    let limits = read_limits(&mut input, routed);
    let queues = QueueLimits {
        max_local: 1 + input.choose(4),
        accept_queue: 1 + input.choose(4),
        peer_queue: MIN_PEER_QUEUE + input.choose(4),
        ..QueueLimits::default()
    };
    let key = setup::routing_key(rustcrypto);
    let mut backend = match routed {
        true => UdpServer::new_with_settings(
            setup::ech_backend_config(rustcrypto),
            socket().await,
            setup::routed_backend_settings(key.clone()),
        ),
        false => UdpServer::new(setup::ech_backend_config(rustcrypto), socket().await),
    }
    .expect("back end");
    let (tunnel_client, tunnel_server) = tunnel_configs(rustcrypto);
    let second = setup::second_routing_key(rustcrypto);
    if rotated {
        backend
            .set_connection_id_routing(second.clone())
            .expect("routed settings");
    }
    // Basic selection validates a new path at once: enhanced selection
    // probes the old one first, for about a second.
    backend.set_path_selection(browntls_core::dtls::rrc::Selection::Basic);
    backend.set_read_timeout(Some(Duration::from_millis(50)));
    let backend_addr = backend.socket().local_addr().unwrap();
    let (relay_addr, mut relay_task) = start_relay(&tunnel_server, backend_addr).await;
    let public = socket().await;
    let server = public.local_addr().unwrap();
    let acceptor = match routed {
        true => {
            DtlsClientFacingAcceptor::new(current.clone()).with_connection_id_routing(key.clone())
        }
        false => DtlsClientFacingAcceptor::new(current.clone()),
    };
    let (mut listener, driver) =
        ClientFacingListener::new(acceptor, local, public, Settings::default(), limits, queues)
            .expect("listener");
    if rotated {
        let refused = DtlsClientFacingAcceptor::new(stale).with_connection_id_routing(key.clone());
        assert!(listener.set_acceptor(refused).is_err());
        let both = DtlsClientFacingAcceptor::new(current)
            .with_connection_id_routing(key)
            .with_connection_id_routing(second);
        listener.set_acceptor(both).expect("same ECH keys");
    }
    let mut run: Run = Box::pin(driver.run());
    let mut kept = Vec::new();
    // The addresses clients moved to: never decided as clients.
    let mut moves_to = Vec::new();
    let started = std::time::Instant::now();
    for _ in 0..MAX_OPS {
        if input.is_empty() || started.elapsed() >= OPS_BUDGET {
            break;
        }
        match input.choose(5) {
            0 => {
                let socket = socket_from(&mut input, server).await;
                let offer = [
                    EchOffer::None,
                    EchOffer::Current,
                    EchOffer::Stale,
                    EchOffer::Grease,
                ][input.choose(4)];
                let (config, _) = setup::ech_configs(rustcrypto, offer);
                let mut client = ClientConnection::new(config, setup::localhost()).expect("client");
                let mut out = Vec::new();
                while client
                    .write_datagram(&mut out, Duration::ZERO)
                    .expect("write")
                {
                    bounded(socket.send(&out)).await.expect("send");
                    out.clear();
                }
                let from = socket.local_addr().unwrap();
                let decided = with_driver(&mut run, async {
                    timeout(Duration::from_millis(100), listener.accept()).await
                })
                .await;
                if let Ok(Ok(decided)) = &decided {
                    let peer = match decided {
                        Decided::Forward(forward) => Some(forward.peer_addr()),
                        Decided::Local(local) => Some(local.peer_addr()),
                        _ => None,
                    };
                    assert!(peer.is_none_or(|peer| !moves_to.contains(&peer)));
                }
                match decided {
                    Ok(Ok(Decided::Forward(forward))) => {
                        // Or a late retransmission of an earlier client's.
                        if forward.peer_addr() == from {
                            assert_eq!(offer, EchOffer::Current);
                        }
                        check(&forward, forward.peer_addr());
                        kept.push(forward);
                        reached("split forward decided");
                    }
                    Ok(Ok(other)) => drop(other),
                    Ok(Err(error)) => panic!("{offer:?}: {error:?}"),
                    // Over a limit, or the server's own client.
                    Err(_) => {
                        if offer != EchOffer::Current {
                            let mut buf = vec![0; 65535];
                            with_driver(&mut run, socket.recv(&mut buf))
                                .await
                                .expect("the cookie exchange");
                            reached("split local answered");
                        }
                    }
                }
            }
            1 => {
                let (moved, went) = forward(
                    &mut input,
                    &mut run,
                    &mut listener,
                    &mut backend,
                    (server, relay_addr),
                    &tunnel_client,
                    ForwardOptions {
                        routed,
                        in_time: started.elapsed() < MOVES_BUDGET,
                    },
                )
                .await;
                moves_to.extend(moved);
                if went && rotated {
                    reached("split moved after a key change");
                }
            }
            2 => serve_local(&mut input, &mut run, &mut listener, server, rustcrypto).await,
            3 => {
                for forward in kept.drain(..) {
                    let silent = socket().await;
                    let (silent_relay_addr, mut silent_relay_task) =
                        start_relay(&tunnel_server, silent.local_addr().unwrap()).await;
                    let backend = connected_socket(silent_relay_addr).await;
                    let ended = with_driver(&mut run, async {
                        timeout(
                            Duration::from_millis(300),
                            forward.relay(backend, tunnel_client.clone()),
                        )
                        .await
                    })
                    .await;
                    silent_relay_task.abort_and_wait().await;
                    if let Ok(Err(error)) = ended {
                        assert!(
                            matches!(
                                error.kind(),
                                ErrorKind::TimedOut | ErrorKind::ConnectionAborted
                            ),
                            "{error:?}"
                        );
                        reached("split relay ended");
                    }
                }
            }
            _ => {
                let datagram = if input.bool() {
                    socket().await
                } else {
                    socket_from(&mut input, server).await
                };
                let junk = shape::datagram(&mut input);
                let _ = bounded(datagram.send_to(&junk, server)).await;
                with_driver(&mut run, tokio::time::sleep(Duration::from_millis(10))).await;
                reached("split junk");
            }
        }
    }
    drop((listener, kept));
    bounded(run).await.expect("the driver ends");
    relay_task.abort_and_wait().await;
    reached("split driver ended");
}

/// A complete handshake through a forward, relayed to the back-end server,
/// then, with routing, copies of the client's connection ID and its move.
/// Returns the address the client moved to, if it tried, and whether the
/// move worked.
struct ForwardOptions {
    routed: bool,
    in_time: bool,
}

async fn forward(
    input: &mut Input<'_>,
    run: &mut Run,
    listener: &mut ClientFacingListener,
    backend: &mut UdpServer,
    (server, relay_addr): (SocketAddr, SocketAddr),
    tunnel_client: &Arc<BackendTunnelClientConfig>,
    ForwardOptions { routed, in_time }: ForwardOptions,
) -> (Option<SocketAddr>, bool) {
    let socket = socket_from(input, server).await;
    let from = socket.local_addr().unwrap();
    let (config, _) = setup::ech_configs(input.bool(), EchOffer::Current);
    let moves = if routed { input.choose(4) } else { 0 };
    let copy_from = (moves & 1 != 0).then(|| 5 + input.choose(4) as u8);
    let move_from = (moves & 2 != 0).then(|| 1 + input.choose(4) as u8);
    // Late in the input, the copies and the move are left out; their bytes
    // are read all the same, so that the rest of the input reads alike.
    let copier = match copy_from.filter(|_| in_time) {
        Some(last) => Some(socket_at(last, server).await),
        None => None,
    };
    let moved = match move_from.filter(|_| in_time) {
        Some(last) => Some(socket_at(last, server).await),
        None => None,
    };
    let settings = match routed {
        true => setup::routed_client_settings(),
        false => Settings::default(),
    };
    let mut client =
        UdpClient::new_with_settings(config, setup::localhost(), socket, settings).expect("client");
    client.set_timeout(Some(Duration::from_millis(1500)));
    let relayed = connected_socket(relay_addr).await;
    let front = async {
        // A forward decided for an earlier client of the input can come
        // first: a late retransmission, or a ClientHello whose decision came
        // after that client's operation stopped waiting for it. Skip those.
        let forward = loop {
            let Ok(Decided::Forward(forward)) = listener.accept().await else {
                return Err(io::Error::other("no forward"));
            };
            if forward.peer_addr() == from {
                break forward;
            }
            reached("split late forward skipped");
        };
        check(&forward, from);
        forward.relay(relayed, tunnel_client.clone()).await
    };
    let back = async {
        loop {
            if let Ok(ServerEvent::Received(peer, data)) = backend.next_event().await {
                let _ = backend.send_to(&data, peer).await;
            }
        }
    };
    let (mut front, mut back) = (pin!(front), pin!(back));
    let mut front_done = false;
    // Each stage runs with the relay and the back-end server, and has the
    // deadline of `with_driver` to itself.
    let mut stage = async |stage: Pin<&mut dyn Future<Output = io::Result<()>>>| {
        let mut stage = stage;
        with_driver(
            run,
            poll_fn(|cx| {
                if !front_done && front.as_mut().poll(cx).is_ready() {
                    front_done = true;
                }
                let _ = back.as_mut().poll(cx);
                stage.as_mut().poll(cx)
            }),
        )
        .await
    };
    let talk = async {
        client.complete_handshake().await?;
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        client.send(b"split").await?;
        let mut buf = [0; 8];
        let got = client.recv(&mut buf).await?;
        assert_eq!(got, browntls_tokio::dtls::Recv::Data(5));
        Ok::<_, io::Error>(())
    };
    if stage(pin!(talk)).await.is_err() {
        return (None, false);
    }
    reached("split forward relayed");
    if let Some(copier) = copier {
        let id = client
            .connection()
            .outbound_connection_id()
            .map(<[u8]>::to_vec);
        stage(pin!(copy_id(id, copier))).await.expect("copies");
    }
    let moved_to = moved.as_ref().map(|moved| moved.local_addr().unwrap());
    let mut went = false;
    if let Some(moved) = moved {
        let went = &mut went;
        let moving = async {
            *went = move_client(&mut client, moved).await?;
            Ok(())
        };
        let _ = stage(pin!(moving)).await;
    }
    if !front_done {
        // Dropping the relay cancels it.
        reached("split relay cancelled");
    }
    (moved_to, went)
}

/// Sends copies of connection ID `id` from `copier`: the back-end server
/// cannot authenticate them, so nothing comes back.
async fn copy_id(id: Option<Vec<u8>>, copier: UdpSocket) -> io::Result<()> {
    let Some(id) = id else {
        return Ok(());
    };
    let forged = setup::forged_with_id(&id);
    for _ in 0..2 {
        let _ = copier.send(&forged).await;
    }
    let mut buf = vec![0; 65535];
    let got = timeout(Duration::from_millis(150), copier.recv(&mut buf)).await;
    assert!(got.is_err(), "a copy was answered: {got:?}");
    reached("split copies unanswered");
    Ok(())
}

/// Moves `client` to `moved` under a spare connection ID of the back-end
/// server (RFC 9853), then echoes a datagram there if the forward has room
/// for a path. Whether the move succeeds depends on the limits and the
/// timeouts: returns whether it did.
async fn move_client(client: &mut UdpClient, moved: UdpSocket) -> io::Result<bool> {
    use browntls_core::dtls::ConnectionIdUsage;
    use browntls_tokio::dtls::Recv;

    let wait = Duration::from_millis(150);
    client.request_connection_ids(2).await?;
    client
        .issue_connection_ids(2, ConnectionIdUsage::Spare)
        .await?;
    let mut buf = [0; 8];
    for _ in 0..4 {
        if client.connection().spare_outbound_connection_ids() != 0 {
            break;
        }
        client.send(b"before").await?;
        let _ = timeout(wait, client.recv(&mut buf)).await;
    }
    if client.connection().spare_outbound_connection_ids() == 0 {
        return Ok(false);
    }
    drop(client.replace_socket(moved)?);
    for _ in 0..6 {
        client.send(b"after").await?;
        if let Ok(Ok(Recv::Data(5))) = timeout(wait, client.recv(&mut buf)).await
            && &buf[..5] == b"after"
        {
            reached("split moved");
            return Ok(true);
        }
    }
    Ok(false)
}

/// A GREASE client of the client-facing server's own, on its pipe.
async fn serve_local(
    input: &mut Input<'_>,
    run: &mut Run,
    listener: &mut ClientFacingListener,
    server: SocketAddr,
    rustcrypto: bool,
) {
    let parts = input.bool();
    let socket = socket_from(input, server).await;
    let from = socket.local_addr().unwrap();
    let (config, _) = setup::ech_configs(rustcrypto, EchOffer::Grease);
    let mut client = UdpClient::new(config, setup::localhost(), socket).expect("client");
    client.set_timeout(Some(Duration::from_millis(1500)));
    let front = async {
        let Ok(Decided::Local(local)) = listener.accept().await else {
            return Err(io::Error::other("no local client"));
        };
        assert_eq!(local.peer_addr(), from);
        assert!(local.connection().is_handshaking());
        let mut driver = if parts {
            let origin = local.clock_origin();
            let (conn, pipe) = local.into_parts();
            assert_eq!(pipe.peer_addr(), from);
            ServerDriver::with_clock_origin(conn, pipe, origin)
        } else {
            local.into_driver()
        };
        driver.complete_handshake().await?;
        let data = driver.recv().await?.map(|data| data.to_vec());
        if let Some(data) = data {
            driver.send(&data).await?;
        }
        std::future::pending::<io::Result<()>>().await
    };
    let talk = async {
        client.complete_handshake().await?;
        assert_eq!(client.connection().ech_status(), EchStatus::Grease);
        client.send(b"local").await?;
        let mut buf = [0; 8];
        let got = client.recv(&mut buf).await?;
        assert_eq!(got, browntls_tokio::dtls::Recv::Data(5));
        Ok::<_, io::Error>(())
    };
    let (mut front, mut talk) = (pin!(front), pin!(talk));
    let talked = with_driver(
        run,
        poll_fn(|cx| {
            let _ = front.as_mut().poll(cx);
            talk.as_mut().poll(cx)
        }),
    )
    .await;
    if talked.is_ok() {
        reached("split local pipe");
    }
}
