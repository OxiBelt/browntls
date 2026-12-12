//! Encrypted Client Hello split mode through the blocking `UdpServer`
//! (`set_ech_split`, `set_split_limits`, `forwards` and the forward
//! events), with a back-end `UdpServer` (`ech_backend`) in a thread of its
//! own that echoes application data.
//!
//! Header bit 4 selects [`relay_session`] instead: one protected relay
//! session driven directly, with no input after the header.
//!
//! Input after the header (bit 0: RustCrypto for both sides, bit 2: connection
//! ID routing, bit 3 with it: the back-end server changes routing keys before
//! serving, `set_connection_id_routing`, and the client-facing server holds
//! both): the limits (`max_forwards` 1 + byte modulo 4, `max_unvalidated` and
//! `max_unvalidated_per_source` up to it, the unvalidated and idle timeouts in
//! steps of 50 ms, and with routing the path bounds of `setup::path_limits`),
//! then up to [`MAX_OPS`] operations (first byte modulo 6):
//!
//! 0. first ClientHello: source (127.0.0.1 to 127.0.0.4), offer (none,
//!    the server's keys, stale keys, GREASE), from a low-level client on a
//!    new socket;
//! 1. handshake: source; an accepted offer through `UdpClient` to the
//!    back-end server, then one datagram each way; with routing, then a
//!    move (bit 0: copies of the client's connection ID sent from another
//!    address, bit 1: the client moves to a new socket from a chosen
//!    source under a spare ID, RFC 9853);
//! 2. junk: slot of an earlier client (or a new socket), one shaped
//!    datagram;
//! 3. wait: milliseconds (modulo 8, times 25) for events;
//! 4. limits: the three counts (each modulo 6), then five bytes as above
//!    for the timeouts, applied if `SplitLimits::validate` takes them;
//! 5. replace: whether the stale keys (refused) or the same keys with a
//!    route that drops every name.
//!
//! Checked properties: nothing panics; `forwards()` never exceeds the
//! largest `max_forwards` set plus the largest `max_unvalidated` (ending
//! forwards whose thread has not exited); `Forwarded` names one of the
//! harness's client addresses with the inner name `localhost`, never
//! twice without `ForwardEnded` between; `ForwardValidated` and
//! `ForwardEnded` follow a `Forwarded` of the same address; a handshake
//! that completed was forwarded and validated, and its data came back;
//! the server's own clients (offers that do not decrypt) are answered and
//! never forwarded; nothing reaches an address that only sent copies of a
//! connection ID; a client's new address never becomes a forward of its
//! own; dropping the servers ends every relay and path thread.
//!
//! With routing, the back-end server issues its connection IDs under a
//! routing key that the client-facing server holds too
//! (`ConnectionIdRoutingKey`, `with_connection_id_routing`), and runs
//! return routability checks with clients that do.

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use browntls_core::dtls::{ClientConnection, ServerEvent, UdpClient, UdpServer};
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::dtls::{
    BackendRelay, BackendRelaySession, BackendRoute, BackendTunnelClientConfig,
    BackendTunnelServerConfig,
};
use browntls_core::ech::split::{DtlsClientFacingAcceptor, SplitLimits};
use browntls_core::pki_types::DnsName;
use browntls_core::server::ProducesTickets;

use super::{BUDGET, loopback, reached};
use crate::input::Input;
use crate::tls_dtls::backend_session;
use crate::tls_dtls::setup::{self, EchOffer};
use crate::tls_dtls::shape;

/// Operations per input.
const MAX_OPS: usize = 8;
const TUNNEL_IDENTITY: &[u8] = b"browntls-fuzz-dtls-udp-backend";
const TUNNEL_PSK: &[u8] = b"browntls-fuzz-dtls-udp-psk-material-32-bytes";

/// A protected relay listener, stopped and joined when this scenario ends.
struct SplitRelay {
    address: SocketAddr,
    tunnel: Arc<BackendTunnelClientConfig>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<std::io::Result<()>>>,
}

impl SplitRelay {
    fn new(target: SocketAddr) -> Self {
        let provider = Arc::new(crate::native_provider());
        let name = DnsName::try_from("relay.example")
            .expect("tunnel DNS name")
            .to_owned();
        let tunnel = Arc::new(
            BackendTunnelClientConfig::with_psk(
                provider.clone(),
                name.clone(),
                TUNNEL_IDENTITY.to_vec(),
                TUNNEL_PSK.to_vec(),
            )
            .expect("tunnel client config"),
        );
        let cookie_sealer: Arc<dyn ProducesTickets> =
            browntls_core::crypto::rustcrypto::Ticketer::new().expect("tunnel cookie sealer");
        let server = BackendTunnelServerConfig::with_psks(
            provider,
            name,
            vec![(TUNNEL_IDENTITY.to_vec(), TUNNEL_PSK.to_vec())],
            cookie_sealer,
        )
        .expect("tunnel server config");
        let socket = loopback();
        let address = socket.local_addr().expect("relay address");
        let mut relay = BackendRelay::new(&server, socket, target).expect("protected relay");
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || relay.run(&worker_stop));
        Self {
            address,
            tunnel,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for SplitRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !std::thread::panicking() {
                result
                    .expect("protected backend relay worker panicked")
                    .expect("protected backend relay stopped with an I/O error");
            }
        }
    }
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
        handshake_timeout: unvalidated.max(Duration::from_secs(2)),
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

/// A socket for sending copies of a connection ID, from an address
/// (127.0.0.5 to 127.0.0.8) that no client of the input has, so that
/// nothing meant for a client can reach it.
fn copier(input: &mut Input<'_>, server: SocketAddr) -> UdpSocket {
    let ip = std::net::Ipv4Addr::new(127, 0, 0, 5 + input.choose(4) as u8);
    let socket = UdpSocket::bind((ip, 0)).expect("loopback socket");
    socket.connect(server).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_millis(150)))
        .expect("timeout");
    socket
}

fn socket_from(input: &mut Input<'_>, server: SocketAddr) -> UdpSocket {
    let ip = std::net::Ipv4Addr::new(127, 0, 0, 1 + input.choose(4) as u8);
    let socket = UdpSocket::bind((ip, 0)).expect("loopback socket");
    socket.connect(server).expect("connect");
    socket.set_read_timeout(Some(BUDGET)).expect("timeout");
    socket
}

/// What the harness expects of the forward events.
#[derive(Default)]
struct Expect {
    clients: HashSet<SocketAddr>,
    live: HashSet<SocketAddr>,
    validated: HashSet<SocketAddr>,
    max_forwards: usize,
    max_unvalidated: usize,
}

impl Expect {
    fn event(&mut self, event: &ServerEvent) {
        match event {
            ServerEvent::Forwarded(peer, name) => {
                assert!(self.clients.contains(peer), "{peer}");
                assert_eq!(name.as_deref(), Some("localhost"));
                assert!(self.live.insert(*peer), "forwarded twice");
                reached("split forwarded");
            }
            ServerEvent::ForwardValidated(peer) => {
                assert!(self.live.contains(peer));
                self.validated.insert(*peer);
                reached("split validated");
            }
            ServerEvent::ForwardEnded(peer, _) => {
                assert!(self.live.remove(peer));
                reached("split ended");
            }
            // The server's own clients.
            _ => {}
        }
    }

    fn wait(&mut self, server: &mut UdpServer, wait: Duration) {
        server.set_read_timeout(Some(wait));
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            match server.next_event() {
                Ok(event) => self.event(&event),
                Err(_) => break,
            }
        }
        assert!(server.forwards() <= self.max_relays());
    }

    /// The most relay threads: live forwards and ending ones.
    fn max_relays(&self) -> usize {
        self.max_forwards + self.max_unvalidated
    }
}

/// A protected relay session over a mutual-certificate tunnel, driven
/// directly (`BackendRelaySession`): an inner datagram from the
/// client-facing server's end reaches a loopback back-end socket from the
/// session's own address (`local_addr`), whose answer the session polls
/// (`poll_inner`) and seals back; then a deadline (`handle_timeout`). The
/// reassembly budget's accessors are checked too.
fn relay_session() {
    backend_session::budget();
    let now = Duration::from_secs(1000);
    let (mut client, tunnel) = backend_session::authenticated_pair(now);
    let backend = loopback();
    backend.set_read_timeout(Some(BUDGET)).expect("timeout");
    let mut session = BackendRelaySession::new(tunnel, backend.local_addr().expect("address"))
        .expect("relay session");
    let local = session.local_addr().expect("session address");
    assert!(!session.poll_inner(now).expect("nothing queued yet"));
    client.send_inner_datagram(b"ping").expect("inner datagram");
    while let Some(datagram) = client.take_outer_datagram(now).expect("client output") {
        session.read_outer(&datagram, now).expect("relay input");
    }
    let mut buf = [0; 64];
    let (len, from) = backend.recv_from(&mut buf).expect("inner datagram");
    assert_eq!((&buf[..len], from), (&b"ping"[..], local));
    backend.send_to(b"pong", local).expect("answer");
    let deadline = Instant::now() + BUDGET;
    while !session.poll_inner(now).expect("answer read") {
        assert!(Instant::now() < deadline, "the answer did not arrive");
        std::thread::sleep(Duration::from_millis(1));
    }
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

pub(super) fn exercise(header: u8, input: &mut Input) {
    if header & 0x10 != 0 {
        return relay_session();
    }
    let rustcrypto = header & 1 != 0;
    let routed = header & 4 != 0;
    let rotated = routed && header & 8 != 0;
    let (current, stale) = setup::ech_server_keys();
    let key = setup::routing_key(rustcrypto);
    let second = setup::second_routing_key(rustcrypto);
    let mut backend = match routed {
        true => UdpServer::new_with_settings(
            setup::ech_backend_config(rustcrypto),
            loopback(),
            setup::routed_backend_settings(key.clone()),
        ),
        false => UdpServer::new(setup::ech_backend_config(rustcrypto), loopback()),
    }
    .expect("back end");
    if rotated {
        backend
            .set_connection_id_routing(second.clone())
            .expect("routed settings");
    }
    // Basic selection validates a new path at once: enhanced selection
    // probes the old one first, for about a second.
    backend.set_path_selection(browntls_core::dtls::rrc::Selection::Basic);
    backend.set_read_timeout(Some(Duration::from_millis(20)));
    let backend_addr = backend.socket().local_addr().expect("address");
    let relay = SplitRelay::new(backend_addr);
    let (_, local) = setup::ech_configs(rustcrypto, EchOffer::None);
    let mut server = UdpServer::new(local, loopback()).expect("server");
    if rotated {
        // Its own settings have no routed connection IDs.
        assert!(server.set_connection_id_routing(second.clone()).is_err());
    }
    let server_addr = server.socket().local_addr().expect("address");
    let relay_addr = relay.address;
    let tunnel = relay.tunnel.clone();
    let route = move |name: Option<&str>| {
        (name == Some("localhost")).then(|| BackendRoute::new(relay_addr, tunnel.clone()))
    };
    let acceptor = || {
        let split = DtlsClientFacingAcceptor::new(current.clone());
        match (routed, rotated) {
            (true, true) => split
                .with_connection_id_routing(key.clone())
                .with_connection_id_routing(second.clone()),
            (true, false) => split.with_connection_id_routing(key.clone()),
            (false, _) => split,
        }
    };
    server
        .set_ech_split(acceptor(), Box::new(route))
        .expect("split");
    let limits = read_limits(input, routed);
    server.set_split_limits(limits).expect("limits");
    let mut expect = Expect {
        max_forwards: limits.max_forwards,
        max_unvalidated: limits.max_unvalidated,
        ..Expect::default()
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let back = std::thread::spawn(move || {
        while !stopping.load(Ordering::Acquire) {
            if let Ok(ServerEvent::Received(peer, data)) = backend.next_event() {
                let _ = backend.send_to(&data, peer);
            }
        }
    });
    let mut sockets = Vec::new();
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(6) {
            0 => {
                let socket = socket_from(input, server_addr);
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
                    socket.send(&out).expect("send");
                    out.clear();
                }
                expect.clients.insert(socket.local_addr().expect("address"));
                expect.wait(&mut server, Duration::from_millis(50));
                if offer != EchOffer::Current {
                    // The server's own: its cookie exchange answers.
                    let mut buf = vec![0; 65535];
                    assert!(socket.recv(&mut buf).is_ok(), "{offer:?} answered");
                    reached("split local");
                }
                sockets.push(socket);
            }
            1 => {
                let moved = handshake(input, &mut server, &mut expect, rustcrypto, routed);
                if moved && rotated {
                    reached("split moved after a key change");
                }
            }
            2 => {
                let slot = input.choose(sockets.len() + 1);
                let datagram = shape::datagram(input);
                match sockets.get(slot) {
                    Some(socket) => drop(socket.send(&datagram)),
                    None => drop(loopback().send_to(&datagram, server_addr)),
                }
                expect.wait(&mut server, Duration::from_millis(20));
                reached("split junk");
            }
            3 => expect.wait(
                &mut server,
                Duration::from_millis(25 * input.choose(8) as u64),
            ),
            4 => {
                let limits = SplitLimits {
                    max_forwards: input.choose(6),
                    max_unvalidated: input.choose(6),
                    max_unvalidated_per_source: input.choose(6),
                    ..read_limits(input, routed)
                };
                let set = server.set_split_limits(limits).is_ok();
                assert_eq!(set, limits.validate().is_ok());
                if set {
                    expect.max_forwards = expect.max_forwards.max(limits.max_forwards);
                    expect.max_unvalidated = expect.max_unvalidated.max(limits.max_unvalidated);
                }
                reached("split limits");
            }
            _ => {
                let refused = DtlsClientFacingAcceptor::new(stale.clone());
                let route = |_: Option<&str>| None;
                assert!(server.set_ech_split(refused, Box::new(route)).is_err());
                if input.bool() {
                    server
                        .set_ech_split(acceptor(), Box::new(route))
                        .expect("split");
                    reached("split replaced");
                }
            }
        }
    }
    let forwards = server.forwards();
    assert!(forwards <= expect.max_relays());
    drop(server);
    stop.store(true, Ordering::Release);
    back.join().expect("back end");
}

/// A complete handshake through the client-facing server, then, with
/// routing, copies of the client's connection ID and its move. Returns
/// whether the client moved.
fn handshake(
    input: &mut Input,
    server: &mut UdpServer,
    expect: &mut Expect,
    rustcrypto: bool,
    routed: bool,
) -> bool {
    let server_addr = server.socket().local_addr().expect("address");
    let socket = socket_from(input, server_addr);
    let peer = socket.local_addr().expect("address");
    expect.clients.insert(peer);
    let moves = if routed { input.choose(4) } else { 0 };
    let copier = (moves & 1 != 0).then(|| copier(input, server_addr));
    let moved = (moves & 2 != 0).then(|| socket_from(input, server_addr));
    let (config, _) = setup::ech_configs(rustcrypto, EchOffer::Current);
    let settings = match routed {
        true => setup::routed_client_settings(),
        false => browntls_core::dtls::Settings::default(),
    };
    let conn =
        ClientConnection::new_with_settings(config, setup::localhost(), settings).expect("client");
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(BUDGET));
    let thread = std::thread::spawn(move || {
        client.complete_handshake()?;
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        client.send(b"split")?;
        let mut buf = [0; 8];
        let len = client.recv(&mut buf)?;
        assert_eq!(&buf[..len], b"split");
        // `reached` records on the harness's thread only.
        let copied = copier.is_some_and(|copier| copy_id(&client, &copier));
        let moved = match moved {
            Some(moved) => move_client(&mut client, moved)?,
            None => false,
        };
        Ok::<_, std::io::Error>((copied, moved))
    });
    let deadline = Instant::now() + BUDGET * 2;
    while !thread.is_finished() && Instant::now() < deadline {
        expect.wait(server, Duration::from_millis(20));
    }
    let done = thread.join().expect("client thread");
    // The relay thread reports the validation within 50 ms.
    let deadline = Instant::now() + Duration::from_secs(1);
    while done.is_ok() && !expect.validated.contains(&peer) && Instant::now() < deadline {
        expect.wait(server, Duration::from_millis(20));
    }
    if let Ok((copied, moved)) = done {
        assert!(expect.validated.contains(&peer));
        reached("split handshake");
        if copied {
            reached("split copies unanswered");
        }
        if moved {
            reached("split moved");
        }
        return moved;
    }
    false
}

/// Sends copies of `client`'s connection ID from `copier`: the back-end
/// server cannot authenticate them, so nothing comes back. Returns whether
/// there was an ID to copy.
fn copy_id(client: &UdpClient, copier: &UdpSocket) -> bool {
    let Some(id) = client.connection().outbound_connection_id() else {
        return false;
    };
    let forged = setup::forged_with_id(id);
    for _ in 0..2 {
        let _ = copier.send(&forged);
    }
    let mut buf = vec![0; 65535];
    let got = copier.recv(&mut buf);
    assert!(
        got.as_ref().is_err_and(|err| matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )),
        "a copy was answered: {got:?}"
    );
    true
}

/// Moves `client` to `moved` under a spare connection ID of the back-end
/// server (RFC 9853), then echoes a datagram there if the forward still
/// relays and has room for a path. Whether the move succeeds depends on
/// the limits and the timeouts; only a failure of the client's own calls
/// is an error. Returns whether the datagram came back on the new path.
fn move_client(client: &mut UdpClient, moved: UdpSocket) -> std::io::Result<bool> {
    let wait = Duration::from_millis(200);
    client.set_read_timeout(Some(wait));
    client
        .connection_mut()
        .request_connection_ids(2)
        .map_err(other)?;
    client
        .connection_mut()
        .issue_connection_ids(2, browntls_core::dtls::ConnectionIdUsage::Spare)
        .map_err(other)?;
    let mut buf = [0; 8];
    for _ in 0..5 {
        if client.connection().spare_outbound_connection_ids() != 0 {
            break;
        }
        client.send(b"before")?;
        match client.recv(&mut buf) {
            Ok(_) => {}
            Err(err) if is_timeout(&err) => {}
            Err(err) => return Err(err),
        }
    }
    if client.connection().spare_outbound_connection_ids() == 0 {
        return Ok(false);
    }
    drop(client.replace_socket(moved)?);
    for _ in 0..8 {
        client.send(b"after")?;
        match client.recv(&mut buf) {
            Ok(len) if &buf[..len] == b"after" => return Ok(true),
            Ok(_) => {}
            Err(err) if is_timeout(&err) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(false)
}

fn is_timeout(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn other(err: browntls_core::Error) -> std::io::Error {
    std::io::Error::other(err)
}
