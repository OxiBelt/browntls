//! Post-handshake client authentication over DTLS 1.3 (RFC 9147 §5.8.4,
//! §7.1): bounded programs of requests, application data, key updates and
//! closure over the fuzz-driven network, after a handshake on either
//! provider with or without the cookie exchange or through the `Acceptor`.
//!
//! Checked properties: a request is accepted exactly when the handshake is
//! complete, the client offered `post_handshake_auth`, no request is
//! unanswered and neither side closed; over a network that loses or damages
//! at most [`super::net::MAX_LOSS`] datagrams (forgeries allowed, as none
//! authenticates) every request completes, the server then reports the
//! client's certificate and nothing waits on a timer; the client counts one
//! answer per request; data sent during an answer arrives.

use std::sync::Arc;

use browntls_core::server::{PostHandshakeAuthStatus, WebPkiClientVerifier};
use browntls_core::{ClientConfig, ServerConfig, dtls};

use super::{Net, PEER, START, accept, settled, setup};
use crate::input::Input;
use crate::tls_conn::setup::Pki;

pub(super) const PREFIX: &[u8] = b"\xffDTLS-PHA\0";

/// Operations per program.
const MAX_OPS: usize = 12;

pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for provider in 0..2 {
        for mode in 0..3 {
            for offer in [true, false] {
                let mut seed = PREFIX.to_vec();
                seed.extend_from_slice(&[provider, mode, u8::from(offer)]);
                // Request, run, data, request, client key update, run,
                // server key update, run losing one datagram, close.
                seed.extend_from_slice(&[0, 1, 0, 0, 2, 0, 3, 1, 0, 0, 4, 1, 1, 4, 0, 5]);
                seeds.push(seed);
            }
        }
    }
    seeds
}

fn configs(rustcrypto: bool, offer: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = Pki::get();
    let provider = Arc::new(setup::provider(rustcrypto).clone());
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(pki.roots.clone())
        .with_client_auth_cert(pki.client_chain.clone(), pki.client_key())
        .expect("client credentials");
    client.enable_post_handshake_auth = offer;
    let verifier = WebPkiClientVerifier::builder_with_provider(pki.roots.clone(), provider.clone())
        .build()
        .expect("client verifier");
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .expect("server credentials");
    server.request_client_auth_after_handshake = true;
    server.hello_retry_cookies = Some(setup::sealers().0.clone());
    (Arc::new(client), Arc::new(server))
}

/// Program: provider, mode (0: cookie, 1: no cookie, 2: `Acceptor`), the
/// client's offer, then operations (modulo 6): 0 request, 1 run (8-bit
/// prefixed fates and clock), 2 client data, 3 client key update, 4 server
/// key update, 5 client close_notify (which ends the program).
pub(super) fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let rustcrypto = input.bool();
    let mode = input.choose(3);
    let offer = input.bool();
    let (client_config, server_config) = configs(rustcrypto, offer);
    let mut client = dtls::ClientConnection::new(client_config, setup::localhost()).unwrap();
    let mut server = match mode {
        0 => dtls::ServerConnection::new(server_config, PEER).unwrap(),
        1 => dtls::ServerConnection::new_without_cookie_exchange(server_config, PEER).unwrap(),
        _ => {
            let acceptor = dtls::Acceptor::new(server_config).unwrap();
            match accept(&acceptor, &mut client, false, true, START) {
                Some(server) => server,
                None => return,
            }
        }
    };
    // Not before the handshake completes.
    assert!(server.request_client_auth().is_err());
    let mut net = Net::new(START);
    net.run(&mut client, &mut server, settled)
        .expect("PHA handshake");
    assert_eq!(server.post_handshake_auth_offered(), offer);
    // Deferred when offered; otherwise in the handshake.
    assert_eq!(server.peer_certificates().is_none(), offer);

    let mut requests = 0u32;
    let mut answered = 0;
    // Requests either side made without data from the client since: the
    // server allows eight KeyUpdate requests, the client eight
    // authentication requests.
    let mut key_updates = 0;
    let mut since_data = 0;
    let mut sent = Vec::new();
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(6) {
            0 if since_data < 8 => {
                let pending =
                    server.post_handshake_auth_status() == Some(PostHandshakeAuthStatus::Requested);
                let result = server.request_client_auth();
                assert_eq!(result.is_ok(), offer && !pending, "{result:?}");
                if result.is_ok() {
                    requests += 1;
                    since_data += 1;
                }
            }
            1 => {
                let fates = input.short_field();
                let clock = input.short_field();
                net.script(fates, clock, &[]);
                if let Err(failure) = net.run(&mut client, &mut server, settled) {
                    assert!(!net.lossless(), "PHA failed: {failure:?}");
                    return;
                }
                if requests > answered {
                    assert_eq!(
                        server.post_handshake_auth_status(),
                        Some(PostHandshakeAuthStatus::Authenticated)
                    );
                    assert_eq!(
                        server.peer_certificates(),
                        Some(Pki::get().client_chain.as_slice())
                    );
                    assert!(server.client_delegated_credential().is_none());
                    answered = requests;
                }
                assert_eq!(client.post_handshake_auth_responses(), answered);
                for data in sent.drain(..) {
                    assert!(net.server_received.contains(&data), "data lost");
                }
            }
            2 => {
                let data = format!("data {}", sent.len()).into_bytes();
                let mut out = Vec::new();
                client.send(&data, &mut out).expect("client data");
                // The data itself is not lost or damaged.
                let received = server.read_datagram(&mut out, net.now).expect("data");
                assert_eq!(received.app_data().len(), 1);
                net.server_received
                    .push(out[received.app_data()[0].clone()].to_vec());
                sent.push(data);
                key_updates = 0;
                since_data = 0;
            }
            3 if key_updates < 8 => {
                client.refresh_traffic_keys().expect("client key update");
                key_updates += 1;
            }
            4 => server.refresh_traffic_keys().expect("server key update"),
            5 => {
                // A request the client has not read yet goes unanswered.
                client.send_close_notify();
                net.script(&[], &[], &[]);
                let _ = net.run(&mut client, &mut server, settled);
                assert!(server.request_client_auth().is_err());
                return;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pha_seeds_replay() {
        let seeds = super::seeds();
        assert_eq!(seeds.len(), 12);
        for seed in seeds {
            super::super::run(&seed);
        }
    }
}
