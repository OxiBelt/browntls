//! 0-RTT over DTLS 1.3 (RFC 9147 §5.6, §6.1): a first handshake over a
//! perfect network leaves the client tickets issued to its address, then a
//! resumption sends early data over the fuzz-driven network to a server
//! without the cookie exchange, with it (with or without
//! `Settings::with_early_data_without_cookie`, from the ticket's address or
//! another one) or through an `Acceptor` with that setting; the tickets are
//! single-use or stateless, and the resuming ClientHello may first be
//! replayed to another connection, which uses the ticket up and may read
//! the early data.
//!
//! Checked properties: early data is possible on the client exactly when its
//! ticket allows it (single-use tickets); over a network that damages or forges
//! nothing and loses at most [`super::net::MAX_LOSS`] datagrams the handshake
//! completes and both sides accept early data exactly when the rules say so (a
//! single-use ticket used once, and no cookie exchange or one skipped for the
//! ticket's address); early data arrives at most once over the replay and the
//! real connection, only as sent, only through `Received::early_data` and only
//! when accepted; 1-RTT data never shows there; the server never sends more
//! than three times what it received before the client's address is validated
//! (checked by [`super::net::Net::run`]); no early data is possible after the
//! handshake.

use std::sync::Arc;

use browntls_core::{ClientConfig, NamedGroup, ServerConfig, dtls};

use super::{Net, OTHER, PEER, START, drain, settled, setup};
use crate::input::Input;
use crate::tls_conn::setup::Pki;

pub(super) const PREFIX: &[u8] = b"\xffDTLS-0RTT\0";

/// The most early data the server accepts.
const EARLY_LIMIT: u32 = 1024;

pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for provider in 0..2 {
        for mode in 0..5 {
            for flags in 0..4 {
                let mut seed = PREFIX.to_vec();
                seed.extend_from_slice(&[provider, mode, flags, 2]);
                // A perfect network, then one holding back, duplicating and
                // losing datagrams.
                let script: &[u8] = match (mode + flags) % 2 {
                    0 => &[0, 0],
                    _ => &[4, 6, 5, 4, 0, 0, 0],
                };
                seed.extend_from_slice(script);
                seeds.push(seed);
            }
        }
        // The cookie skipped, then every later datagram lost for a while:
        // the server's retransmissions run into the amplification limit,
        // which cuts their datagrams short before it blocks them.
        for (mode, delivered) in [(1, 3), (4, 2)] {
            let mut seed = PREFIX.to_vec();
            seed.extend_from_slice(&[provider, mode, 0, 2, 24]);
            seed.extend((0..24).map(|i| if i < delivered { 0 } else { 4 }));
            seed.push(0);
            seeds.push(seed);
        }
    }
    seeds
}

/// A client offering 0-RTT with an X25519 key share, which fits its first
/// ClientHello, and a server allowing it on single-use tickets, or issuing
/// stateless ones.
fn configs(rustcrypto: bool, stateless: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = Pki::get();
    let mut provider = setup::provider(rustcrypto).clone();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    let provider = Arc::new(provider);
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(pki.roots.clone())
        .with_no_client_auth();
    client.enable_early_data = true;
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .expect("server credentials");
    let (cookies, ticketer) = setup::sealers();
    server.hello_retry_cookies = Some(cookies.clone());
    server.max_early_data_size = EARLY_LIMIT;
    if stateless {
        server.ticketer = ticketer.clone();
    }
    (Arc::new(client), Arc::new(server))
}

/// Program: provider, mode (modulo 5: 0 no cookie exchange, 1 the cookie
/// skipped for the ticket's address, 2 the same setting from another
/// address, 3 the cookie exchange without that setting, 4 the `Acceptor`
/// with that setting), flags (bit 0: stateless tickets, bit 1: the
/// resuming ClientHello and its early data replayed first), how many early
/// datagrams (modulo 4), then the resumption's 8-bit-prefixed fates and
/// clock.
pub(super) fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let rustcrypto = input.bool();
    let mode = input.choose(5);
    let flags = input.byte();
    let count = input.choose(4);
    let fates = input.short_field();
    let clock = input.short_field();
    let stateless = flags & 1 != 0;
    let replayed = flags & 2 != 0;
    let (client_config, server_config) = configs(rustcrypto, stateless);
    let settings = match mode {
        1 | 2 | 4 => dtls::Settings::default().with_early_data_without_cookie(),
        _ => dtls::Settings::default(),
    };
    let server_for = |address: &[u8]| match mode {
        0 => dtls::ServerConnection::new_without_cookie_exchange(server_config.clone(), address),
        _ => dtls::ServerConnection::new_with_settings(
            server_config.clone(),
            address,
            settings.clone(),
        ),
    };

    // Tickets issued to PEER.
    let mut client =
        dtls::ClientConnection::new(client_config.clone(), setup::localhost()).unwrap();
    let mut server = server_for(PEER).unwrap();
    let mut net = Net::new(START);
    net.run(&mut client, &mut server, settled)
        .expect("first handshake");
    assert!(client.tls13_tickets_received() > 0);

    // The resumption: its ClientHello and early data.
    let mut client = dtls::ClientConnection::new(client_config, setup::localhost()).unwrap();
    let hello = drain(&mut client, START);
    assert_eq!(hello.len(), 1, "the ClientHello fits one datagram");
    assert_eq!(client.max_early_data().is_some(), !stateless);
    let mut early = Vec::new();
    let mut sent = Vec::new();
    for i in 0..count {
        let data = format!("early {i}").into_bytes();
        let mut out = Vec::new();
        let result = client.send_early_data(&data, &mut out);
        assert_eq!(result.is_ok(), !stateless, "{result:?}");
        if result.is_ok() {
            early.push(out);
            sent.push(data);
        }
    }
    // Early data the replays accepted.
    let mut replay_early = Vec::new();
    if replayed {
        // Another connection from the same address takes the ticket when
        // it goes past the cookie exchange, and may read the early data.
        let mut replay = if mode == 4 {
            let acceptor =
                dtls::Acceptor::new_with_settings(server_config.clone(), settings.clone()).unwrap();
            match acceptor.accept(&mut hello[0].clone(), PEER, &mut Vec::new(), START) {
                Ok(dtls::Accepted::Connection(conn)) => Some(*conn),
                _ => None,
            }
        } else {
            let mut replay = server_for(PEER).unwrap();
            let received = replay.read_datagram(&mut hello[0].clone(), START);
            assert!(received.is_ok_and(|r| r.early_data().is_empty()));
            Some(replay)
        };
        if let Some(replay) = &mut replay {
            replay_early.extend(replay.take_acceptor_early_data());
            for datagram in &early {
                let mut datagram = datagram.clone();
                let received = replay.read_datagram(&mut datagram, START).unwrap();
                assert!(received.app_data().is_empty());
                replay_early.extend(
                    received
                        .early_data()
                        .iter()
                        .map(|range| datagram[range.clone()].to_vec()),
                );
            }
        }
    }
    let expected = !stateless && !replayed && matches!(mode, 0 | 1 | 4);

    let mut net = Net::new(START);
    net.script(fates, clock, &[]);
    let mut server = match mode {
        4 => match accept(server_config, settings, &mut client, &hello[0], &mut net) {
            Some(server) => server,
            None => return,
        },
        _ => {
            for datagram in &hello {
                net.send(true, datagram.clone());
            }
            server_for(if mode == 2 { OTHER } else { PEER }).unwrap()
        }
    };
    for datagram in early {
        net.send(true, datagram);
    }
    let result = net.run(&mut client, &mut server, settled);
    let gentle = net.undamaged();
    // Early data arrives once at most over all connections, as sent, and
    // only when accepted.
    assert!(net.server_early.is_empty() || server.is_early_data_accepted());
    let all: Vec<_> = replay_early.iter().chain(&net.server_early).collect();
    for (i, data) in all.iter().enumerate() {
        assert!(sent.contains(data), "unsent early data");
        assert!(!all[..i].contains(data), "early data twice");
    }
    assert!(net.server_received.iter().all(|data| !sent.contains(data)));
    if let Err(failure) = result {
        assert!(!gentle, "0-RTT handshake failed: {failure:?}");
        return;
    }
    assert_eq!(server.is_early_data_accepted(), expected);
    assert_eq!(client.is_early_data_accepted(), expected);
    assert_eq!(server.skipped_cookie_exchange(), expected && mode != 0);
    assert!(server.is_address_validated());
    assert!(client.send_early_data(b"late", &mut Vec::new()).is_err());
    assert_eq!(client.early_data_bytes_left(), 0);

    // 1-RTT data is reported apart.
    let mut out = Vec::new();
    client.send(b"one rtt", &mut out).expect("client data");
    let received = server.read_datagram(&mut out, net.now).expect("data");
    assert!(received.early_data().is_empty());
    assert_eq!(received.app_data().len(), 1);
}

/// The resuming ClientHello through an `Acceptor`: a connection at once
/// when the cookie exchange is skipped, otherwise after the cookie.
fn accept(
    config: Arc<ServerConfig>,
    settings: dtls::Settings,
    client: &mut dtls::ClientConnection,
    hello: &[u8],
    net: &mut Net,
) -> Option<dtls::ServerConnection> {
    let acceptor = dtls::Acceptor::new_with_settings(config, settings).unwrap();
    let mut out = Vec::new();
    net.server_in += hello.len();
    match acceptor.accept(&mut hello.to_vec(), PEER, &mut out, START) {
        Ok(dtls::Accepted::Connection(mut server)) => {
            assert!(out.is_empty());
            assert!(server.skipped_cookie_exchange() && !server.is_address_validated());
            // The ClientHello came alone.
            assert!(server.take_acceptor_early_data().is_empty());
            Some(*server)
        }
        Ok(dtls::Accepted::Retry) => {
            client.read_datagram(&mut out, START).expect("cookie retry");
            let mut second = drain(client, START).into_iter();
            let mut head = second.next().expect("second ClientHello");
            net.server_in += head.len();
            let server = match acceptor.accept(&mut head, PEER, &mut Vec::new(), START) {
                Ok(dtls::Accepted::Connection(server)) => *server,
                other => panic!("a second ClientHello gave {other:?}"),
            };
            for datagram in second {
                net.send(true, datagram);
            }
            assert!(!server.skipped_cookie_exchange());
            assert!(server.is_address_validated());
            Some(server)
        }
        other => panic!("a first ClientHello gave {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn early_seeds_replay() {
        let seeds = super::seeds();
        assert_eq!(seeds.len(), 44);
        for seed in seeds {
            super::super::run(&seed);
        }
    }
}
