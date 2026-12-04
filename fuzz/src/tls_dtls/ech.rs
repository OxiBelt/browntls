//! Encrypted Client Hello over DTLS 1.3 (RFC 9849): in shared mode, a
//! handshake with an accepted, a rejected (stale keys) or a GREASE offer,
//! with or without the cookie exchange or through the `Acceptor`, over the
//! fuzz-driven network, then application data both ways; and the back-end
//! server of split mode (`ServerConfig::ech_backend`, §7.2), given the
//! inner ClientHello a client-facing server forwards, optionally damaged.
//!
//! Checked properties: the `Acceptor` keeps the connection of an accepted
//! offer (`EchRetry`) and nothing for a rejected or GREASE one (`Retry`);
//! over a network that loses at most [`super::net::MAX_LOSS`] datagrams and
//! damages or forges none, an accepted offer completes with the inner
//! hello (its ALPN offer) on both sides, a GREASE offer completes, and a
//! rejection fails the client with the server's retry configurations;
//! nothing else ends a gentle handshake. A back-end server keeps the
//! connection of an undamaged inner ClientHello (`EchRetry`), which then
//! completes through the client-facing server with ECH accepted on both
//! sides, refuses an outer ClientHello with `illegal_parameter`, and keeps
//! nothing for a damaged one unless it still has an inner extension.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::dtls;
use browntls_core::ech::split::{DtlsAccepted, DtlsClientFacingAcceptor};
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::{ClientConfig, Error, ServerConfig};

use super::net::Failure;
use super::{Net, PEER, START, settled, setup};
use crate::input::Input;
use crate::tls_conn::setup::Pki;

pub(super) const PREFIX: &[u8] = b"\xffDTLS-ECH\0";

const ALPN: &[u8] = b"h2";

pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // The back-end server of split mode, undamaged and with a damaged
    // inner ClientHello.
    for offer in 0..3 {
        for edit in [&[][..], &[2, 40, 0x10], &[2, 200, 0x01]] {
            let mut seed = PREFIX.to_vec();
            seed.extend_from_slice(&[3, offer]);
            seed.extend_from_slice(edit);
            seed.push(0);
            seeds.push(seed);
        }
    }
    for mode in 0..3 {
        for offer in 0..3 {
            // A perfect network, one losing the second datagram, and one
            // holding back and duplicating the first two.
            for script in [&[0, 0][..], &[2, 0, 4, 0], &[2, 6, 5, 0]] {
                let mut seed = PREFIX.to_vec();
                seed.extend_from_slice(&[mode, offer]);
                seed.extend_from_slice(script);
                seeds.push(seed);
            }
        }
    }
    seeds
}

/// The server's keys, and keys it no longer has, made once per process.
fn keys() -> &'static (Arc<EchServerConfig>, Arc<EchServerConfig>) {
    static KEYS: OnceLock<(Arc<EchServerConfig>, Arc<EchServerConfig>)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let config = |id| {
            let key =
                EchServerKey::generate(id, "localhost", 32, ALL_SUPPORTED_SUITES).expect("ECH key");
            Arc::new(EchServerConfig::new(vec![key]).expect("ECH config"))
        };
        (config(1), config(2))
    })
}

fn configs(offer: usize) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = Pki::get();
    let provider = Arc::new(setup::provider(false).clone());
    let (current, stale) = keys();
    let mode = match offer {
        0 | 1 => {
            let list = if offer == 0 { current } else { stale };
            EchMode::Enable(
                EchConfig::new(list.ech_config_list(), ALL_SUPPORTED_SUITES).expect("ECH list"),
            )
        }
        _ => EchMode::Grease(
            EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).expect("GREASE"),
        ),
    };
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_root_certificates(pki.roots.clone())
        .with_no_client_auth();
    client.alpn_protocols = vec![ALPN.to_vec()];
    client.ech_mode = Some(mode);
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .expect("server credentials");
    server.alpn_protocols = vec![ALPN.to_vec()];
    server.ech = Some(current.clone());
    server.hello_retry_cookies = Some(setup::sealers().0.clone());
    (Arc::new(client), Arc::new(server))
}

/// Program: mode (0: cookie, 1: no cookie, 2: `Acceptor`, 3: split-mode
/// back-end server), offer (0: accepted, 1: rejected, 2: GREASE), then the
/// handshake's 8-bit-prefixed fates and clock (for the back-end server: an
/// offset and an XOR byte damaging the inner ClientHello, if present).
pub(super) fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let mode = input.choose(4);
    let offer = input.choose(3);
    let fates = input.short_field();
    let clock = input.short_field();
    let (client_config, server_config) = configs(offer);
    if mode == 3 {
        backend(client_config, &server_config, offer, fates);
        return;
    }
    let mut client = dtls::ClientConnection::new(client_config, setup::localhost()).unwrap();
    let mut net = Net::new(START);
    let mut server = match mode {
        0 => dtls::ServerConnection::new(server_config, PEER).unwrap(),
        1 => dtls::ServerConnection::new_without_cookie_exchange(server_config, PEER).unwrap(),
        _ => match accept(server_config, &mut client, offer) {
            Some(server) => server,
            None => return,
        },
    };
    net.script(fates, clock, &[]);
    let result = net.run(&mut client, &mut server, settled);
    let gentle = net.undamaged();
    match (offer, result) {
        (1, Err(Failure::Client(Error::RejectedEch(rejected)))) => {
            assert_eq!(client.ech_status(), EchStatus::Rejected);
            assert_eq!(server.ech_status(), EchStatus::Rejected);
            assert_eq!(rejected.retry_configs(), Some(keys().0.ech_config_list()));
        }
        (0 | 2, Ok(())) => {
            let (client_status, server_status) = match offer {
                0 => (EchStatus::Accepted, EchStatus::Accepted),
                _ => (EchStatus::Grease, EchStatus::Rejected),
            };
            assert_eq!(client.ech_status(), client_status);
            assert_eq!(server.ech_status(), server_status);
            // The outer hello of a real offer has no ALPN: the server read
            // the inner one. A GREASE hello is the real one.
            assert_eq!(server.alpn_protocol(), Some(ALPN));
            assert_eq!(server.server_name(), Some("localhost"));
            exchange(&mut net, &mut client, &mut server);
        }
        (_, result) => assert!(!gentle, "ECH offer {offer}: {result:?}"),
    }
}

/// The back-end server of split mode behind a client-facing server with
/// the shared-mode server's keys: the inner first ClientHello (damaged by
/// `edit`, an offset and an XOR byte, if given) through a `dtls::Acceptor`,
/// then the rest of the handshake through the forward.
fn backend(
    client_config: Arc<ClientConfig>,
    shared: &Arc<ServerConfig>,
    offer: usize,
    edit: &[u8],
) {
    let mut config = (**shared).clone();
    let keys = config.ech.take().expect("ECH keys");
    config.ech_backend = true;
    let config = Arc::new(config);
    let acceptor = dtls::Acceptor::new(config.clone()).expect("back-end acceptor");
    let front = DtlsClientFacingAcceptor::new(keys);
    let mut client = dtls::ClientConnection::new(client_config, setup::localhost()).unwrap();
    let first = drain(&mut client);
    if first.len() != 1 {
        return;
    }
    // An outer ClientHello is never for a back-end server (§7).
    let mut outer = first[0].clone();
    // A GREASE extension is an outer one too.
    let mut refused = dtls::ServerConnection::new(config.clone(), PEER).unwrap();
    assert!(refused.read_datagram(&mut outer, START).is_err());
    let mut forward = match front.accept(&first[0]) {
        Ok(DtlsAccepted::Forward(forward)) => forward,
        Ok(_) => {
            assert_ne!(offer, 0, "an accepted offer left local");
            return;
        }
        Err(e) => panic!("an undamaged ClientHello failed: {e:?}"),
    };
    let mut inner = std::iter::from_fn(|| forward.take_for_backend()).collect::<Vec<_>>();
    let damaged = match edit {
        [at, xor, ..] if *xor != 0 && !inner.is_empty() => {
            let len = inner[0].len();
            inner[0][usize::from(*at) % len] ^= xor;
            true
        }
        _ => false,
    };
    let mut retry = Vec::new();
    let mut server = match acceptor.accept(&mut inner[0], PEER, &mut retry, START) {
        Ok(dtls::Accepted::EchRetry(server)) => {
            assert_eq!(server.ech_status(), EchStatus::Accepted);
            *server
        }
        other => {
            assert!(damaged, "an inner ClientHello gave {other:?}");
            return;
        }
    };
    if damaged {
        return;
    }
    forward.read_backend(&retry).expect("HelloRetryRequest");
    // The rest of the handshake through the forward, losing nothing.
    let mut now = START;
    for _ in 0..64 {
        let mut moved = false;
        for mut datagram in std::iter::from_fn(|| forward.take_for_client()) {
            client.read_datagram(&mut datagram, now).expect("client");
            moved = true;
        }
        for datagram in drain_at(&mut client, now) {
            forward
                .read_client(&datagram)
                .expect("client-facing server");
            moved = true;
        }
        for mut datagram in std::iter::from_fn(|| forward.take_for_backend()) {
            server
                .read_datagram(&mut datagram, now)
                .expect("back-end server");
            moved = true;
        }
        let mut out = Vec::new();
        while server.write_datagram(&mut out, now).unwrap() {
            forward
                .read_backend(&std::mem::take(&mut out))
                .expect("client-facing server");
            moved = true;
        }
        if moved {
            continue;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        let Some(next) = [client.next_timeout(), server.next_timeout()]
            .into_iter()
            .flatten()
            .min()
        else {
            break;
        };
        now = now.max(next);
        client.handle_timeout(now).expect("client timer");
        server.handle_timeout(now).expect("server timer");
    }
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert_eq!(server.ech_status(), EchStatus::Accepted);
    assert_eq!(server.alpn_protocol(), Some(ALPN));
    assert!(forward.is_address_validated());
}

fn drain_at(client: &mut dtls::ClientConnection, now: Duration) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut out = Vec::new();
    while client.write_datagram(&mut out, now).unwrap() {
        datagrams.push(std::mem::take(&mut out));
    }
    datagrams
}

/// The cookie exchange through the `Acceptor`: only an accepted offer
/// keeps a connection before the cookie comes back. `None` when the first
/// ClientHello does not fit one datagram.
fn accept(
    config: Arc<ServerConfig>,
    client: &mut dtls::ClientConnection,
    offer: usize,
) -> Option<dtls::ServerConnection> {
    let acceptor = dtls::Acceptor::new(config).unwrap();
    let mut first = drain(client);
    if first.len() != 1 {
        return None;
    }
    let mut retry = Vec::new();
    let outcome = acceptor.accept(&mut first[0], PEER, &mut retry, START);
    assert!(!retry.is_empty(), "{outcome:?}");
    client
        .read_datagram(&mut retry, START)
        .expect("cookie retry");
    let mut second = drain(client).into_iter();
    let mut server = match (offer, outcome) {
        (0, Ok(dtls::Accepted::EchRetry(server))) => *server,
        (1 | 2, Ok(dtls::Accepted::Retry)) => {
            let mut head = second.next().expect("second ClientHello");
            match acceptor.accept(&mut head, PEER, &mut Vec::new(), START) {
                Ok(dtls::Accepted::Connection(server)) => *server,
                other => panic!("a second ClientHello gave {other:?}"),
            }
        }
        (_, other) => panic!("ECH offer {offer}: a first ClientHello gave {other:?}"),
    };
    for mut datagram in second {
        server
            .read_datagram(&mut datagram, START)
            .expect("second ClientHello");
    }
    Some(server)
}

fn drain(client: &mut dtls::ClientConnection) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut out = Vec::new();
    while client.write_datagram(&mut out, START).unwrap() {
        datagrams.push(std::mem::take(&mut out));
    }
    datagrams
}

/// One datagram of application data each way, delivered.
fn exchange(
    net: &mut Net<'_>,
    client: &mut dtls::ClientConnection,
    server: &mut dtls::ServerConnection,
) {
    for (from_client, data) in [(true, &b"to server"[..]), (false, b"to client")] {
        let mut out = Vec::new();
        let received = match from_client {
            true => {
                client.send(data, &mut out).expect("client data");
                server
                    .read_datagram(&mut out, net.now)
                    .expect("server read")
            }
            false => {
                server.send(data, &mut out).expect("server data");
                client
                    .read_datagram(&mut out, net.now)
                    .expect("client read")
            }
        };
        assert_eq!(received.app_data().len(), 1);
        assert_eq!(&out[received.app_data()[0].clone()], data);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ech_seeds_replay() {
        let seeds = super::seeds();
        assert_eq!(seeds.len(), 36);
        for seed in seeds {
            super::super::run(&seed);
        }
    }
}
