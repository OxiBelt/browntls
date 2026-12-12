//! Split mode over DTLS 1.3 (scenario 7 of the `tls_ech` handshakes): a
//! client, the sans-I/O client-facing server
//! (`ech::split::DtlsClientFacingAcceptor`, `DtlsClientFacing`) and a DTLS
//! back-end server (`ServerConfig::ech_backend`) on a fuzz-driven network of
//! four links that drops, duplicates, holds back, damages and forges
//! datagrams.
//!
//! Checked properties: nothing panics; no datagram toward the back-end
//! server is one of the client's unprotected handshake datagrams or holds
//! the encrypted payload of an outer ClientHello; until the client's
//! address is validated, the client is sent at most three times the bytes
//! it sent; each call queues a bounded number of bytes; only accepted
//! offers are forwarded, and the others are left to a shared-mode
//! `dtls::Acceptor` with the same keys, which must not accept them either;
//! over a network that damages and forges nothing, an accepted offer
//! completes with the back-end server's cookie validating the address, and
//! the client-facing server then only relays, application data passing
//! unmodified, while a back-end server without the cookie exchange ends the
//! forward; with routed connection IDs, the forward knows the route that the
//! client's records name, and the acceptor reads the same route from them,
//! also after the back-end server changed keys (a key ID from the input,
//! the client-facing server holding the old key, the new one, or both).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls;
use browntls_core::ech::split::dtls::{
    BackendTunnel, BackendTunnelAccepted, BackendTunnelAcceptor, BackendTunnelClientConfig,
    BackendTunnelServerConfig, DtlsAccepted, DtlsClientFacing, DtlsClientFacingAcceptor,
};
use browntls_core::ech::{EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchStatus};
use browntls_core::pki_types::DnsName;
use browntls_core::pki_types::ServerName;
use browntls_core::server::ProducesTickets;
use browntls_core::{ClientConfig, Error, ServerConfig};

use crate::tls_dtls::setup;

use super::SECRET;
use super::handshake::{NoKeyLogCalls, client_config, server_config};
use super::split::stale_mode;
use crate::input::Input;
use browntls_core::crypto::native::hpke::ALL_SUPPORTED_SUITES;

/// The back-end server's view of the client-facing server's socket.
const PEER: &[u8] = b"192.0.2.7:4433";
const START: Duration = Duration::from_secs(1000);
/// What one call may queue at most: the queue bound of each direction and
/// one more datagram.
const MAX_DRAIN: usize = 2 * 128 * 1024 + 65_535;
const TUNNEL_IDENTITY: &[u8] = b"browntls-fuzz-backend";
const TUNNEL_PSK: &[u8] = b"browntls-fuzz-psk-material-32-bytes";

/// A fixed, authenticated outer PSK tunnel for the split fuzz scenarios.
pub(super) fn tunnel_configs() -> (BackendTunnelClientConfig, BackendTunnelServerConfig) {
    let provider = Arc::new(crate::native_provider());
    let name = DnsName::try_from("relay.example")
        .expect("tunnel DNS name")
        .to_owned();
    let client = BackendTunnelClientConfig::with_psk(
        provider.clone(),
        name.clone(),
        TUNNEL_IDENTITY.to_vec(),
        TUNNEL_PSK.to_vec(),
    )
    .expect("tunnel client config");
    let cookie_sealer: Arc<dyn ProducesTickets> =
        browntls_core::crypto::rustcrypto::Ticketer::new().expect("tunnel cookie sealer");
    let server = BackendTunnelServerConfig::with_psks(
        provider,
        name,
        vec![(TUNNEL_IDENTITY.to_vec(), TUNNEL_PSK.to_vec())],
        cookie_sealer,
    )
    .expect("tunnel server config");
    (client, server)
}

/// What the network does with a datagram, from the fuzzed script.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Deliver,
    Drop,
    Duplicate,
    Hold,
    Damage,
    Forge,
}

/// The four links, in the order of [`Fate`] scripts.
const C2F: usize = 0;
const F2C: usize = 1;
const F2B: usize = 2;
const B2F: usize = 3;

struct Net<'a> {
    now: Duration,
    script: &'a [u8],
    junk: &'a [u8],
    inbox: [VecDeque<Vec<u8>>; 4],
    held: [Option<Vec<u8>>; 4],
    /// Whether a datagram was damaged or forged.
    damaged: bool,
    dropped: usize,
}

impl Net<'_> {
    fn send(&mut self, link: usize, mut datagram: Vec<u8>) {
        let fate = match self.script.split_first() {
            Some((b, rest)) => {
                self.script = rest;
                match b % 8 {
                    1 => Fate::Drop,
                    2 => Fate::Duplicate,
                    3 => Fate::Hold,
                    4 => Fate::Damage,
                    5 => Fate::Forge,
                    _ => Fate::Deliver,
                }
            }
            None => Fate::Deliver,
        };
        match fate {
            Fate::Drop => {
                self.dropped += 1;
                return;
            }
            Fate::Duplicate => self.inbox[link].push_back(datagram.clone()),
            Fate::Hold => {
                if let Some(held) = self.held[link].replace(datagram) {
                    self.inbox[link].push_back(held);
                }
                return;
            }
            Fate::Damage if !datagram.is_empty() => {
                self.damaged = true;
                let at = usize::from(self.junk.first().copied().unwrap_or(0)) % datagram.len();
                datagram[at] ^= 0x41;
            }
            Fate::Forge => {
                self.damaged = true;
                let junk = self.junk.get(1..).unwrap_or_default();
                self.inbox[link].push_back(junk.to_vec());
            }
            _ => {}
        }
        self.inbox[link].push_back(datagram);
        if let Some(held) = self.held[link].take() {
            self.inbox[link].push_back(held);
        }
    }

    fn release(&mut self) -> bool {
        let mut any = false;
        for link in 0..4 {
            if let Some(held) = self.held[link].take() {
                self.inbox[link].push_back(held);
                any = true;
            }
        }
        any
    }
}

/// The back-end server: behind a `dtls::Acceptor` until it keeps a
/// connection, or a connection from the start.
struct Backend {
    acceptor: BackendTunnelAcceptor,
    tunnel: Option<BackendTunnel>,
    inner_acceptor: Option<dtls::Acceptor>,
    inner_conn: Option<dtls::ServerConnection>,
    inner_edit: Option<(usize, u8)>,
    inner_edit_applied: bool,
    inner_damaged: bool,
    inner_app_data: Vec<Vec<u8>>,
    replies: VecDeque<Vec<u8>>,
    error: Option<Error>,
}

impl Backend {
    fn read(&mut self, datagram: &mut [u8], now: Duration) {
        if self.error.is_some() {
            return;
        }
        let result = if let Some(tunnel) = self.tunnel.as_mut() {
            tunnel.read_outer_datagram(datagram, now)
        } else {
            let mut out = Vec::new();
            let accepted = self.acceptor.accept(datagram, PEER, &mut out, now);
            if !out.is_empty() {
                self.replies.push_back(out);
            }
            match accepted {
                Ok(BackendTunnelAccepted::Connection(tunnel)) => {
                    self.tunnel = Some(*tunnel);
                    Ok(())
                }
                Ok(_) => Ok(()),
                Err(error) => Err(error),
            }
        };
        if let Err(e) = result {
            self.error = Some(e);
            return;
        }
        self.flush_authenticated_inner(now);
    }

    fn write(&mut self, now: Duration) -> Option<Vec<u8>> {
        if let Some(reply) = self.replies.pop_front() {
            return Some(reply);
        }
        self.flush_inner_server(now);
        let tunnel = self.tunnel.as_mut()?;
        match tunnel.take_outer_datagram(now) {
            Ok(Some(datagram)) => Some(datagram),
            Ok(None) => None,
            Err(error) => {
                self.error.get_or_insert(error);
                None
            }
        }
    }

    fn next_timeout(&self) -> Option<Duration> {
        self.tunnel
            .as_ref()
            .and_then(BackendTunnel::next_timeout)
            .into_iter()
            .chain(
                self.inner_conn
                    .as_ref()
                    .and_then(|conn| conn.next_timeout()),
            )
            .min()
    }

    fn handle_timeout(&mut self, now: Duration) {
        if let Some(tunnel) = &mut self.tunnel
            && let Err(error) = tunnel.handle_timeout(now)
        {
            self.error.get_or_insert(error);
        }
        if let Some(conn) = &mut self.inner_conn
            && let Err(error) = conn.handle_timeout(now)
        {
            self.error.get_or_insert(error);
        }
    }

    fn flush_authenticated_inner(&mut self, now: Duration) {
        if !self
            .tunnel
            .as_ref()
            .is_some_and(BackendTunnel::is_authenticated)
        {
            return;
        }
        while let Some(mut datagram) = self
            .tunnel
            .as_mut()
            .and_then(BackendTunnel::take_inner_datagram)
        {
            if !self.inner_edit_applied {
                self.inner_edit_applied = true;
                if let Some((at, xor)) = self.inner_edit.filter(|(_, xor)| *xor != 0)
                    && !datagram.is_empty()
                {
                    let len = datagram.len();
                    datagram[at % len] ^= xor;
                    self.inner_damaged = true;
                }
            }
            let result = match (&mut self.inner_conn, &self.inner_acceptor) {
                (Some(conn), _) => match conn.read_datagram(&mut datagram, now) {
                    Ok(received) => {
                        self.inner_app_data.extend(
                            received
                                .app_data()
                                .iter()
                                .map(|range| datagram[range.clone()].to_vec()),
                        );
                        Ok(())
                    }
                    Err(error) => Err(error),
                },
                (None, Some(acceptor)) => {
                    let mut out = Vec::new();
                    let accepted = acceptor.accept(&mut datagram, PEER, &mut out, now);
                    if !out.is_empty()
                        && let Err(error) = self
                            .tunnel
                            .as_mut()
                            .expect("authenticated tunnel")
                            .send_inner_datagram(&out)
                    {
                        self.error.get_or_insert(error);
                        return;
                    }
                    match accepted {
                        Ok(dtls::Accepted::EchRetry(conn) | dtls::Accepted::Connection(conn)) => {
                            self.inner_conn = Some(*conn);
                            Ok(())
                        }
                        Ok(_) => Ok(()),
                        Err(error) => Err(error),
                    }
                }
                (None, None) => Ok(()),
            };
            if let Err(error) = result {
                self.error.get_or_insert(error);
                return;
            }
        }
    }

    fn flush_inner_server(&mut self, now: Duration) {
        let Some(tunnel) = &mut self.tunnel else {
            return;
        };
        if !tunnel.is_authenticated() {
            return;
        }
        if let Some(conn) = &mut self.inner_conn {
            let mut out = Vec::new();
            loop {
                match conn.write_datagram(&mut out, now) {
                    Ok(true) => {
                        if let Err(error) = tunnel.send_inner_datagram(&out) {
                            self.error.get_or_insert(error);
                            return;
                        }
                        out.clear();
                    }
                    Ok(false) => break,
                    Err(error) => {
                        self.error.get_or_insert(error);
                        return;
                    }
                }
            }
        }
    }
}

/// Program (after the shared handshake fields): variant (accepted, stale,
/// GREASE, no ECH), back-end (acceptor, connection, connection without the
/// cookie exchange), back-end MTU byte (255: the default), second hello
/// bound byte (0: the default), then the 8-bit-prefixed network script and
/// junk (damage offset, then forged bytes), then the routing byte: bit 0,
/// whether the back-end server issues routed connection IDs (RFC 9146)
/// that the client-facing server reads its route from; bits 1 to 3, the key
/// ID of a second key; bit 4, whether the back-end server issues under the
/// second key (set on its acceptor while serving, or in its connection's
/// settings), which the client-facing server holds next to the first; bit
/// 5, whether the client-facing server then drops the first key.
pub(super) fn split_dtls(input: &mut Input, current: &Arc<EchServerConfig>) {
    let variant = input.choose(4);
    let backend_kind = input.choose(3);
    let mtu = input.byte();
    let max_second = input.byte();
    let script = input.short_field();
    let junk = input.short_field();
    let routing = input.byte();
    let routed = routing & 1 != 0;
    let key_id = (routing >> 1) & 7;
    let rotated = routing & 0x10 != 0;

    let mut acceptor =
        DtlsClientFacingAcceptor::new(current.clone()).with_key_log(Arc::new(NoKeyLogCalls));
    assert!(Arc::ptr_eq(acceptor.config(), current));
    assert!(
        DtlsClientFacingAcceptor::new(current.clone())
            .with_backend_mtu(usize::from(mtu))
            .is_err()
    );
    if mtu != 255 {
        acceptor = acceptor
            .with_backend_mtu(256 + usize::from(mtu) * 4)
            .expect("an MTU in range");
    }
    if max_second != 0 {
        acceptor = acceptor.with_max_second_hello(usize::from(max_second) * 64);
    }
    let _ = format!("{acceptor:?}");
    let first = dtls::ConnectionIdRoutingKey::new(&[0x5a; 32], &crate::native_provider())
        .expect("routing key");
    let _ = format!("{first:?}");
    assert!(dtls::ConnectionIdRoutingKey::new(&[0x5a; 15], &crate::native_provider()).is_err());
    assert!(first.clone().with_key_id(8 + key_id).is_err());
    let second = dtls::ConnectionIdRoutingKey::new(&[0xa5; 32], &crate::native_provider())
        .expect("routing key")
        .with_key_id(key_id)
        .expect("key ID");
    assert_eq!((first.key_id(), second.key_id()), (0, key_id));
    // The key the back-end server issues under.
    let key = if rotated { &second } else { &first };
    let mut client_settings = dtls::Settings::default();
    let mut backend_settings = dtls::Settings::default();
    if routed {
        acceptor = acceptor.with_connection_id_routing(first.clone());
        if rotated {
            acceptor = acceptor.with_connection_id_routing(second.clone());
            if routing & 0x20 != 0 && key_id != 0 {
                acceptor = acceptor.without_connection_id_routing(0);
            }
        }
        let ids: Vec<u8> = acceptor.connection_id_routing_key_ids().collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
        assert!(ids.contains(&key.key_id()));
        client_settings = client_settings
            .with_connection_ids(dtls::ConnectionIdPolicy::new(0, true).expect("policy"));
        backend_settings = backend_settings
            .with_connection_ids(dtls::ConnectionIdPolicy::new(16, true).expect("policy"))
            .with_connection_id_routing(first.clone());
        if rotated && backend_kind != 0 {
            backend_settings = backend_settings.with_connection_id_routing(second.clone());
        }
    } else if rotated {
        // A key change needs routed connection IDs in the settings.
        let mut refused = shared_acceptor(current.clone());
        assert!(refused.set_connection_id_routing(second.clone()).is_err());
    }

    let mode = match variant {
        0 => match EchConfig::new(current.ech_config_list(), ALL_SUPPORTED_SUITES) {
            Ok(config) => Some(EchMode::Enable(config)),
            Err(_) => return,
        },
        1 => Some(stale_mode()),
        2 => Some(EchMode::Grease(
            EchGreaseConfig::generate(ALL_SUPPORTED_SUITES[0]).expect("GREASE"),
        )),
        _ => None,
    };
    let name = ServerName::try_from(SECRET).expect("name");
    let Ok(mut client) = dtls::ClientConnection::new_with_settings(
        Arc::new(client_config(mode)),
        name,
        client_settings,
    ) else {
        return;
    };
    let mut backend_config: ServerConfig = (*server_config(None, false)).clone();
    backend_config.ech_backend = true;
    backend_config.hello_retry_cookies =
        Some(browntls_core::crypto::rustcrypto::Ticketer::new().expect("cookie sealer"));
    let backend_config = Arc::new(backend_config);
    let (tunnel_client, tunnel_server) = tunnel_configs();
    let mut backend = Backend {
        acceptor: tunnel_server.acceptor().expect("tunnel acceptor"),
        tunnel: None,
        inner_acceptor: None,
        inner_conn: None,
        inner_edit: None,
        inner_edit_applied: false,
        inner_damaged: false,
        inner_app_data: Vec::new(),
        replies: VecDeque::new(),
        error: None,
    };
    match backend_kind {
        0 => {
            let mut acceptor = dtls::Acceptor::new_with_settings(backend_config, backend_settings)
                .expect("acceptor");
            if routed && rotated {
                // The key change while serving.
                acceptor
                    .set_connection_id_routing(second.clone())
                    .expect("routed settings");
            }
            backend.inner_acceptor = Some(acceptor);
        }
        1 => {
            backend.inner_conn = Some(
                dtls::ServerConnection::new_with_settings(backend_config, PEER, backend_settings)
                    .expect("server"),
            )
        }
        _ => {
            backend.inner_conn = Some(
                dtls::ServerConnection::new_without_cookie_exchange_with_settings(
                    backend_config,
                    PEER,
                    backend_settings,
                )
                .expect("server"),
            );
        }
    }

    let mut run = Run {
        net: Net {
            now: START,
            script,
            junk,
            inbox: Default::default(),
            held: Default::default(),
            damaged: false,
            dropped: 0,
        },
        acceptor,
        tunnel_client,
        shared: None,
        forward: None,
        locals: 0,
        front_error: None,
        outer_payloads: Vec::new(),
        client_hellos: Vec::new(),
        received: 0,
        sent: 0,
    };
    let client_error = run.run(&mut client, &mut backend);
    // Nothing damaged or forged, and few enough losses that no
    // retransmission limit is reached.
    let gentle = !run.net.damaged && run.net.dropped <= 3;
    let Some(forward) = run.forward.as_deref() else {
        if gentle {
            // Only an accepted offer is forwarded.
            assert!(variant != 0 || client_error.is_some() || run.locals == 0);
        }
        return;
    };
    let _ = format!("{forward:?}");
    assert_eq!(forward.ech_status(), EchStatus::Accepted);
    assert_eq!(forward.server_name(), Some(SECRET));
    assert!(variant == 0 || !gentle, "variant {variant} was forwarded");
    if forward.is_inner_relaying() {
        assert!(forward.is_address_validated() && !forward.is_failed());
    }
    if backend_kind == 2 {
        // Nothing validates the address: the forward ends.
        assert!(!forward.is_address_validated() && !forward.is_inner_relaying());
        if gentle {
            assert!(forward.is_failed(), "{forward:?}");
            assert!(
                matches!(run.front_error, Some(Error::General(_))),
                "{:?}",
                run.front_error
            );
            assert!(client.is_handshaking());
        }
    }
    if gentle && max_second == 0 && backend_kind != 2 {
        assert!(
            client_error.is_none() && run.front_error.is_none() && backend.error.is_none(),
            "{client_error:?} {:?} {:?}",
            run.front_error,
            backend.error
        );
        assert_eq!(client.ech_status(), EchStatus::Accepted);
        assert!(!client.is_handshaking());
        assert!(forward.is_inner_relaying(), "{forward:?}");
        // Application data passes unmodified.
        {
            let forward = run.forward.as_mut().expect("forward");
            let mut out = Vec::new();
            client.send(b"hidden", &mut out).expect("send");
            forward.read_client(&out).expect("relay");
            // With routed IDs, the client's records name the route that the
            // client-facing server read from the back-end ServerHello.
            let route = forward.connection_id_route();
            if routed {
                let id = client.outbound_connection_id().expect("a connection ID");
                assert_eq!(id.len(), usize::from(dtls::ConnectionIdRoutingKey::CID_LEN));
                assert!(route.is_some());
                assert_eq!(key.route_of(id), route);
                assert_eq!(key.route_of_datagram(&out), route);
                assert_eq!(run.acceptor.connection_id_route(&out), route);
            } else {
                assert_eq!(route, None);
                assert_eq!(run.acceptor.connection_id_route(&out), None);
            }
        }
        // The tunnel carries inner datagrams as UDP does, without
        // retransmitting them, so the rest of the script must not drop or
        // hold this one: the network now delivers everything.
        run.net.script = &[];
        run.drain();
        let _ = run.run(&mut client, &mut backend);
        assert!(
            backend
                .inner_app_data
                .iter()
                .any(|data| data.as_slice() == b"hidden"),
            "inner application data did not traverse the authenticated tunnel"
        );
    }
}

/// Drives the older DTLS ECH corpus through the protected outer tunnel too.
pub(crate) fn backend_tunnel(
    client_config: Arc<ClientConfig>,
    shared: Arc<ServerConfig>,
    offer: usize,
    fates: &[u8],
    edit: &[u8],
) {
    let Some(keys) = shared.ech.clone() else {
        return;
    };
    let mut config = (*shared).clone();
    config.ech = None;
    config.ech_backend = true;
    config.hello_retry_cookies =
        Some(browntls_core::crypto::rustcrypto::Ticketer::new().expect("inner cookie sealer"));
    let config = Arc::new(config);
    let mut client = dtls::ClientConnection::new(client_config, setup::localhost()).unwrap();
    let (tunnel_client, tunnel_server) = tunnel_configs();
    let mut backend = Backend {
        acceptor: tunnel_server.acceptor().expect("tunnel acceptor"),
        tunnel: None,
        inner_acceptor: Some(dtls::Acceptor::new(config).expect("inner acceptor")),
        inner_conn: None,
        inner_edit: match edit {
            [at, xor, ..] => Some((usize::from(*at), *xor)),
            _ => None,
        },
        inner_edit_applied: false,
        inner_damaged: false,
        inner_app_data: Vec::new(),
        replies: VecDeque::new(),
        error: None,
    };
    let mut run = Run {
        net: Net {
            now: START,
            script: fates,
            junk: &[],
            inbox: Default::default(),
            held: Default::default(),
            damaged: false,
            dropped: 0,
        },
        acceptor: DtlsClientFacingAcceptor::new(keys),
        tunnel_client,
        shared: None,
        forward: None,
        locals: 0,
        front_error: None,
        outer_payloads: Vec::new(),
        client_hellos: Vec::new(),
        received: 0,
        sent: 0,
    };
    let client_error = run.run(&mut client, &mut backend);
    let gentle = !run.net.damaged && run.net.dropped <= 3;
    let Some(forward) = run.forward.as_deref() else {
        assert_ne!(offer, 0, "an accepted ECH offer was left local");
        return;
    };
    assert_eq!(offer, 0, "a non-accepted ECH offer was forwarded");
    assert_eq!(forward.ech_status(), EchStatus::Accepted);
    if !backend.inner_damaged {
        if let Some(server) = &backend.inner_conn {
            assert_eq!(server.ech_status(), EchStatus::Accepted);
            assert_eq!(server.alpn_protocol(), Some(b"h2".as_slice()));
        } else if gentle {
            panic!("an undamaged accepted inner ClientHello was not accepted");
        }
    }
    if gentle && !backend.inner_damaged {
        assert!(client_error.is_none(), "{client_error:?}");
        assert!(run.front_error.is_none(), "{:?}", run.front_error);
        assert!(backend.error.is_none(), "{:?}", backend.error);
        assert!(!client.is_handshaking());
        assert!(forward.is_inner_relaying(), "{forward:?}");
        assert!(forward.is_address_validated());
    }
}

/// The client-facing server's side of a run.
struct Run<'a> {
    net: Net<'a>,
    acceptor: DtlsClientFacingAcceptor,
    tunnel_client: BackendTunnelClientConfig,
    /// A shared-mode acceptor with the same keys, made on first use.
    shared: Option<dtls::Acceptor>,
    forward: Option<Box<DtlsClientFacing>>,
    locals: usize,
    front_error: Option<Error>,
    /// The tails of the encrypted payloads of the outer ClientHellos seen
    /// whole, and every client datagram that starts with an unprotected
    /// handshake record.
    outer_payloads: Vec<Vec<u8>>,
    client_hellos: Vec<Vec<u8>>,
    /// UDP payload bytes from and to the client.
    received: usize,
    sent: usize,
}

impl Run<'_> {
    /// Runs until nothing moves and no timer is armed (or for a bounded
    /// number of steps); the client's error, if any.
    fn run(&mut self, client: &mut dtls::ClientConnection, backend: &mut Backend) -> Option<Error> {
        let mut client_error = None;
        for _ in 0..2000 {
            let now = self.net.now;
            let mut moved = false;
            let mut out = Vec::new();
            while client_error.is_none() && matches!(client.write_datagram(&mut out, now), Ok(true))
            {
                self.net.send(C2F, std::mem::take(&mut out));
                moved = true;
            }
            while let Some(datagram) = backend.write(now) {
                self.net.send(B2F, datagram);
                moved = true;
            }
            while let Some(datagram) = self.net.inbox[C2F].pop_front() {
                self.client_sent(&datagram);
                moved = true;
            }
            while let Some(datagram) = self.net.inbox[B2F].pop_front() {
                if let Some(forward) = &mut self.forward
                    && let Err(e) = forward.read_backend_tunnel(&datagram, now)
                {
                    self.front_error.get_or_insert(e);
                }
                moved = true;
            }
            self.drain();
            while let Some(mut datagram) = self.net.inbox[F2B].pop_front() {
                backend.read(&mut datagram, now);
                moved = true;
            }
            while let Some(mut datagram) = self.net.inbox[F2C].pop_front() {
                if client_error.is_none()
                    && let Err(e) = client.read_datagram(&mut datagram, now)
                {
                    client_error = Some(e);
                }
                moved = true;
            }
            if moved || self.net.release() {
                continue;
            }
            let timers = [
                client_error
                    .is_none()
                    .then(|| client.next_timeout())
                    .flatten(),
                backend.next_timeout(),
                self.forward
                    .as_ref()
                    .and_then(|forward| forward.next_backend_timeout()),
            ];
            let Some(next) = timers.into_iter().flatten().min() else {
                break;
            };
            self.net.now = self.net.now.max(next);
            if client_error.is_none()
                && let Err(e) = client.handle_timeout(self.net.now)
            {
                client_error = Some(e);
            }
            backend.handle_timeout(self.net.now);
            if let Some(forward) = &mut self.forward
                && let Err(error) = forward.handle_backend_timeout(self.net.now)
            {
                self.front_error.get_or_insert(error);
            }
        }
        client_error
    }

    fn client_sent(&mut self, datagram: &[u8]) {
        self.received += datagram.len();
        if datagram.first() == Some(&22) && datagram.get(3..5) == Some(&[0, 0]) {
            self.client_hellos.push(datagram.to_vec());
            if let Some(tail) = outer_payload_tail(datagram) {
                self.outer_payloads.push(tail);
            }
        }
        let result = match &mut self.forward {
            Some(forward) => forward.read_client(datagram),
            None => match self.acceptor.accept(datagram) {
                Ok(DtlsAccepted::Forward(unrouted)) => {
                    match unrouted.connect_backend(&self.tunnel_client) {
                        Ok(forward) => {
                            self.forward = Some(forward);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                }
                Ok(_) => {
                    self.locals += 1;
                    let keys = self.acceptor.config().clone();
                    let shared = self.shared.get_or_insert_with(|| shared_acceptor(keys));
                    local(shared, datagram, self.net.damaged);
                    Ok(())
                }
                Err(e) => Err(e),
            },
        };
        if let Err(e) = result {
            self.front_error.get_or_insert(e);
        }
    }

    /// Sends what the client-facing server queued, checking the
    /// invariants.
    fn drain(&mut self) {
        let Some(forward) = &mut self.forward else {
            return;
        };
        let mut bytes = 0;
        loop {
            match forward.take_for_backend_tunnel(self.net.now) {
                Ok(Some(datagram)) => {
                    bytes += datagram.len();
                    assert!(
                        !self.client_hellos.contains(&datagram),
                        "a client-facing ClientHello reached the back-end tunnel"
                    );
                    for tail in &self.outer_payloads {
                        assert!(
                            !datagram.windows(tail.len()).any(|w| w == tail.as_slice()),
                            "an outer ECH payload reached the back-end tunnel"
                        );
                    }
                    self.net.send(F2B, datagram);
                }
                Ok(None) => break,
                Err(error) => {
                    self.front_error.get_or_insert(error);
                    break;
                }
            }
        }
        while let Some(datagram) = forward.take_for_client() {
            bytes += datagram.len();
            self.sent += datagram.len();
            if !forward.is_address_validated() {
                assert!(self.sent <= 3 * self.received, "amplification");
            }
            self.net.send(F2C, datagram);
        }
        assert!(bytes <= MAX_DRAIN, "{bytes} bytes queued");
    }
}

/// A first datagram the client-facing server left local: the shared-mode
/// acceptor with the same keys answers it without keeping anything (for an
/// offer that did not decrypt, with the retry configurations) or ignores
/// it. Unless a datagram was `damaged` (which can make the two read
/// different records of a datagram), it must not accept an offer there.
fn local(shared: &dtls::Acceptor, datagram: &[u8], damaged: bool) {
    let mut datagram = datagram.to_vec();
    let mut out = Vec::new();
    let accepted = shared.accept(&mut datagram, PEER, &mut out, START);
    if let Ok(dtls::Accepted::EchRetry(_)) = accepted {
        assert!(damaged, "an accepted offer was left local");
    }
}

/// A shared-mode acceptor holding `keys`, as the client-facing server
/// pairs with its `DtlsClientFacingAcceptor`.
fn shared_acceptor(keys: Arc<EchServerConfig>) -> dtls::Acceptor {
    let mut config: ServerConfig = (*server_config(Some(keys), false)).clone();
    config.hello_retry_cookies =
        Some(browntls_core::crypto::rustcrypto::Ticketer::new().expect("cookie sealer"));
    dtls::Acceptor::new(Arc::new(config)).expect("acceptor")
}

/// The last 16 bytes of the outer ECH extension of the ClientHello that the
/// datagram's first record holds whole, if it has one.
fn outer_payload_tail(datagram: &[u8]) -> Option<Vec<u8>> {
    let u24 = |at: usize| -> Option<usize> {
        let b = datagram.get(at..at + 3)?;
        Some(usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    };
    let u16_at = |at: usize| -> Option<usize> {
        let b = datagram.get(at..at + 2)?;
        Some(usize::from(u16::from_be_bytes([b[0], b[1]])))
    };
    if datagram.get(13) != Some(&1) || u24(19)? != 0 || u24(22)? != u24(14)? {
        return None;
    }
    let mut at = 25 + 34;
    at += 1 + usize::from(*datagram.get(at)?);
    at += 1 + usize::from(*datagram.get(at)?);
    at += 2 + u16_at(at)?;
    at += 1 + usize::from(*datagram.get(at)?);
    let end = at + 2 + u16_at(at)?;
    at += 2;
    while at + 4 <= end {
        let typ = u16_at(at)?;
        let len = u16_at(at + 2)?;
        let body = datagram.get(at + 4..at + 4 + len)?;
        if typ == 0xfe0d && body.first() == Some(&0) && body.len() >= 16 {
            return Some(body[body.len() - 16..].to_vec());
        }
        at += 4 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    /// The split-mode DTLS seeds (handshake operation 7, scenario 7), whole
    /// and cut short.
    #[test]
    fn dtls_split_seeds_replay() {
        let seeds: Vec<_> = crate::tls_ech::seeds()
            .into_iter()
            .filter(|seed| seed.starts_with(&[7, 7]))
            .collect();
        assert_eq!(seeds.len(), 14);
        for seed in seeds {
            for len in (2..=seed.len()).rev() {
                crate::tls_ech::run(&seed[..len]);
            }
        }
    }
}
