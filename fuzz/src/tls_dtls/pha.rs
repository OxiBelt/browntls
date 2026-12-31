//! Post-handshake client authentication over DTLS 1.3 (RFC 9147 §5.8.4,
//! §7.1): bounded programs of requests, application data, key updates and
//! closure over the fuzz-driven network, after a handshake on either
//! provider with or without the cookie exchange or through the `Acceptor`.
//! The same programs make and validate exported authenticators (RFC 9261)
//! between the two connections, whose certificates they hold.
//!
//! Checked properties: a request is accepted exactly when the handshake is
//! complete, the client offered `post_handshake_auth`, no request is
//! unanswered and neither side closed; over a network that loses or damages
//! at most [`super::net::MAX_LOSS`] datagrams (forgeries allowed, as none
//! authenticates) every request completes, the server then reports the
//! client's certificate and nothing waits on a timer; the client counts one
//! answer per request; data sent during an answer arrives; nothing is
//! exported before the handshake completes; afterwards every exported
//! authenticator round trip (server authentication on the client's
//! request, client authentication on the server's, the empty
//! authenticator, a spontaneous server authenticator) validates to the
//! certificates that made it, whatever traffic and key updates came
//! between, and a tampered one fails.

use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::server::PostHandshakeAuthStatus;
use browntls_core::sign::CertifiedKey;
use browntls_core::{Error, dtls};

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
                // Request, run, data, request, exported authenticators
                // (all four sequences), client key update, run, server key
                // update, tampered authenticators (on the client's request),
                // run losing one datagram, close.
                seed.extend_from_slice(&[
                    0, 1, 0, 0, 2, 0, 6, 15, 3, 1, 0, 0, 4, 6, 17, 1, 1, 4, 0, 5,
                ]);
                seeds.push(seed);
            }
        }
    }
    seeds
}

/// Program: provider, mode (0: cookie, 1: no cookie, 2: `Acceptor`), the
/// client's offer, then operations (modulo 7): 0 request, 1 run (8-bit
/// prefixed fates and clock), 2 client data, 3 client key update, 4 server
/// key update, 5 client close_notify (which ends the program), 6 exported
/// authenticators (a byte of [`exported`] sequences).
pub(super) fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let rustcrypto = input.bool();
    let mode = input.choose(3);
    let offer = input.bool();
    let (client_config, server_config) = setup::pha_configs(rustcrypto, offer, false);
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
    let keys = Keys::new(rustcrypto);
    assert_eq!(
        server.authenticator(None, Some(&keys.server)),
        Err(Error::HandshakeNotComplete)
    );
    assert_eq!(
        client.validate_authenticator(None, &[]),
        Err(Error::HandshakeNotComplete)
    );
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
    let mut contexts = 0u8;
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(7) {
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
            6 => exported(&mut client, &mut server, &keys, input.byte(), &mut contexts),
            _ => {}
        }
    }
}

/// The certificates of both connections, as signing keys.
struct Keys {
    server: CertifiedKey,
    client: CertifiedKey,
}

impl Keys {
    fn new(rustcrypto: bool) -> Self {
        let pki = Pki::get();
        let provider = setup::provider(rustcrypto);
        let key = |chain: &[_], der| CertifiedKey::from_der(chain.to_vec(), der, provider);
        Self {
            server: key(&pki.server_chain, pki.server_key()).expect("server key"),
            client: key(&pki.client_chain, pki.client_key()).expect("client key"),
        }
    }
}

/// Exported authenticator sequences (RFC 9261 §3) between the established
/// connections, by bit of `which`: 0 server authentication on the client's
/// request, 1 client authentication on the server's request, 2 the empty
/// authenticator declining the server's request, 3 a spontaneous server
/// authenticator; bit 4 tampers with the last byte of each authenticator,
/// which must then fail. `contexts` numbers the contexts, unique per
/// connection.
fn exported(
    client: &mut dtls::ClientConnection,
    server: &mut dtls::ServerConnection,
    keys: &Keys,
    which: u8,
    contexts: &mut u8,
) {
    let tamper = which & 16 != 0;
    let pki = Pki::get();
    let mut context = || {
        *contexts = contexts.wrapping_add(1);
        [b'c', *contexts]
    };
    let no_extensions = AuthenticatorRequestExtensions::default();
    let spoil = |mut auth: Vec<u8>| {
        if tamper {
            *auth
                .last_mut()
                .expect("an authenticator ends in a Finished") ^= 1;
        }
        auth
    };
    if which & 1 != 0 {
        let request = client
            .request_authenticator(&context(), &no_extensions)
            .expect("client request");
        let auth = server
            .authenticator(Some(&request), Some(&keys.server))
            .expect("server authenticator");
        let result = client.validate_authenticator(Some(&request), &spoil(auth));
        if tamper {
            assert_eq!(result, Err(Error::DecryptError));
        } else {
            assert_eq!(result, Ok(Some(pki.server_chain.clone())));
        }
    }
    for (bit, key) in [(2, Some(&keys.client)), (4, None)] {
        if which & bit == 0 {
            continue;
        }
        let request = server
            .request_authenticator(&context(), &no_extensions)
            .expect("server request");
        let auth = client
            .authenticator(&request, key)
            .expect("client authenticator");
        let result = server.validate_authenticator(&request, &spoil(auth));
        match (tamper, key) {
            (true, _) => assert_eq!(result, Err(Error::DecryptError)),
            (false, Some(_)) => assert_eq!(result, Ok(Some(pki.client_chain.clone()))),
            (false, None) => assert_eq!(result, Ok(None)),
        }
    }
    if which & 8 != 0 {
        let auth = server
            .authenticator(None, Some(&keys.server))
            .expect("spontaneous authenticator");
        let result = client.validate_authenticator(None, &spoil(auth));
        if tamper {
            assert_eq!(result, Err(Error::DecryptError));
        } else {
            assert_eq!(result, Ok(Some(pki.server_chain.clone())));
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
