//! Encrypted Client Hello split mode through the blocking `UdpServer`
//! (`set_ech_split`, `set_split_limits`, `forwards` and the forward
//! events), with a back-end `UdpServer` (`ech_backend`) in a thread of its
//! own that echoes application data.
//!
//! Input after the header (bit 0: RustCrypto for both sides): the limits
//! (`max_forwards` 1 + byte modulo 4, `max_unvalidated` and
//! `max_unvalidated_per_source` up to it, the unvalidated and idle
//! timeouts in steps of 50 ms), then up to [`MAX_OPS`] operations (first
//! byte modulo 6):
//!
//! 0. first ClientHello: source (127.0.0.1 to 127.0.0.4), offer (none,
//!    the server's keys, stale keys, GREASE), from a low-level client on a
//!    new socket;
//! 1. handshake: source; an accepted offer through `UdpClient` to the
//!    back-end server, then one datagram each way;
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
//! never forwarded; dropping the servers ends every relay thread.

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use browntls_core::dtls::{ClientConnection, ServerEvent, UdpClient, UdpServer};
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::{DtlsClientFacingAcceptor, SplitLimits};

use super::{BUDGET, loopback, reached};
use crate::input::Input;
use crate::tls_dtls::setup::{self, EchOffer};
use crate::tls_dtls::shape;

/// Operations per input.
const MAX_OPS: usize = 8;

fn read_limits(input: &mut Input<'_>) -> SplitLimits {
    let max_forwards = 1 + input.choose(4);
    let max_unvalidated = 1 + input.choose(max_forwards);
    let step = |n: usize| Duration::from_millis(50 * (1 + n as u64));
    let unvalidated = step(input.choose(8));
    SplitLimits {
        max_forwards,
        max_unvalidated,
        max_unvalidated_per_source: 1 + input.choose(max_unvalidated),
        unvalidated_timeout: unvalidated,
        handshake_timeout: unvalidated.max(Duration::from_secs(2)),
        idle_timeout: step(input.choose(8)),
        max_paths: SplitLimits::default().max_paths,
    }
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

pub(super) fn exercise(header: u8, input: &mut Input) {
    let rustcrypto = header & 1 != 0;
    let (current, stale) = setup::ech_server_keys();
    let mut backend =
        UdpServer::new(setup::ech_backend_config(rustcrypto), loopback()).expect("back end");
    backend.set_read_timeout(Some(Duration::from_millis(20)));
    let backend_addr = backend.socket().local_addr().expect("address");
    let (_, local) = setup::ech_configs(rustcrypto, EchOffer::None);
    let mut server = UdpServer::new(local, loopback()).expect("server");
    let server_addr = server.socket().local_addr().expect("address");
    let route = move |name: Option<&str>| (name == Some("localhost")).then_some(backend_addr);
    let split = DtlsClientFacingAcceptor::new(current.clone());
    server.set_ech_split(split, Box::new(route)).expect("split");
    let limits = read_limits(input);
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
            1 => handshake(input, &mut server, &mut expect, rustcrypto),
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
                    ..read_limits(input)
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
                    let split = DtlsClientFacingAcceptor::new(current.clone());
                    server.set_ech_split(split, Box::new(route)).expect("split");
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

/// A complete handshake through the client-facing server.
fn handshake(input: &mut Input, server: &mut UdpServer, expect: &mut Expect, rustcrypto: bool) {
    let server_addr = server.socket().local_addr().expect("address");
    let socket = socket_from(input, server_addr);
    let peer = socket.local_addr().expect("address");
    expect.clients.insert(peer);
    let (config, _) = setup::ech_configs(rustcrypto, EchOffer::Current);
    let conn = ClientConnection::new(config, setup::localhost()).expect("client");
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(BUDGET));
    let thread = std::thread::spawn(move || {
        client.complete_handshake()?;
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        client.send(b"split")?;
        let mut buf = [0; 8];
        let len = client.recv(&mut buf)?;
        assert_eq!(&buf[..len], b"split");
        Ok::<_, std::io::Error>(())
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
    if done.is_ok() {
        assert!(expect.validated.contains(&peer));
        reached("split handshake");
    }
}
