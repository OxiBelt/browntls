// DTLS 1.2 and 1.3 cases for extensions that the handshake shares with TLS
// and that the configuration turns on: each submodule covers one RFC over
// the simulated datagram network of `cases/dtls.rs`, and reads the
// unprotected hellos with `common::dtls_wire`.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use common::dtls_wire::*;

/// Every datagram sent each way, as sent.
#[derive(Clone, Default)]
struct Wire {
    to_server: Rc<RefCell<Vec<Vec<u8>>>>,
    to_client: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl Wire {
    /// A perfect network that records every datagram.
    fn sim(&self) -> Sim {
        Sim::new(record(&self.to_server), record(&self.to_client))
    }

    /// The client's handshake messages at epoch 0: type and body.
    fn client_messages(&self) -> Vec<(u8, Vec<u8>)> {
        epoch0_messages(self.to_server.borrow().iter())
    }

    /// The server's handshake messages at epoch 0: type and body.
    fn server_messages(&self) -> Vec<(u8, Vec<u8>)> {
        epoch0_messages(self.to_client.borrow().iter())
    }

    /// The extensions of the client's last ClientHello.
    fn client_hello(&self) -> Vec<(u16, Vec<u8>)> {
        let messages = self.client_messages();
        let hellos = bodies_of(&messages, 1);
        client_hello_extensions(hellos.last().expect("a ClientHello"))
    }

    /// The extensions of the client's first ClientHello (a DTLS 1.3 server
    /// answers it with a HelloRetryRequest).
    fn first_client_hello(&self) -> Vec<(u16, Vec<u8>)> {
        let messages = self.client_messages();
        client_hello_extensions(bodies_of(&messages, 1)[0])
    }

    /// The extensions of the server's ServerHello (not a
    /// HelloRetryRequest).
    fn server_hello(&self) -> Vec<(u16, Vec<u8>)> {
        let messages = self.server_messages();
        let hello = bodies_of(&messages, 2)
            .into_iter()
            .find(|body| body[2..34] != HRR_RANDOM)
            .expect("a ServerHello");
        server_hello_extensions(hello)
    }
}

/// The random of a HelloRetryRequest (RFC 9846 §4.2.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn record(log: &Rc<RefCell<Vec<Vec<u8>>>>) -> Link {
    let log = log.clone();
    Link::new(move |_, datagram| {
        log.borrow_mut().push(datagram.to_vec());
        Fate::Deliver
    })
}

/// A client and server limited to `versions`.
fn pair_with(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
    versions: dtls::Versions,
) -> Pair {
    Pair {
        client: dtls::ClientConnection::new_with_versions(client.clone(), server_name(), versions)
            .unwrap(),
        server: dtls::ServerConnection::new_with_versions(server.clone(), PEER, versions).unwrap(),
    }
}

/// The version both sides of `pair` negotiated.
fn negotiated(pair: &Pair) -> ProtocolVersion {
    let version = pair.client.protocol_version().unwrap();
    assert_eq!(pair.server.protocol_version(), Some(version));
    version
}

/// Runs a handshake that must fail. Returns the error of the side that
/// detects the problem (the server when `server_detects`) and what the
/// other side makes of the alert that the detecting side then sends.
fn failed_handshake(pair: &mut Pair, server_detects: bool) -> (Error, Result<(), Error>) {
    let mut sim = Sim::perfect();
    let detected = match (pair.handshake(&mut sim).unwrap_err(), server_detects) {
        (Failure::Server(err), true) | (Failure::Client(err), false) => err,
        (other, _) => panic!("the wrong side failed: {other:?}"),
    };
    let mut out = Vec::new();
    let other = if server_detects {
        assert!(pair.server.write_datagram(&mut out, sim.now).unwrap());
        pair.client.read_datagram(&mut out, sim.now).map(|_| ())
    } else {
        assert!(pair.client.write_datagram(&mut out, sim.now).unwrap());
        pair.server.read_datagram(&mut out, sim.now).map(|_| ())
    };
    (detected, other)
}

/// The server's first flight at epoch 0 (type and body), answering the
/// first ClientHello of a `client` limited to `versions` to which `extra`
/// extensions were added on the way. The server skips the cookie exchange.
#[cfg(feature = "tls12")]
fn first_flight_with(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
    versions: dtls::Versions,
    extra: &[(u16, &[u8])],
) -> Vec<(u8, Vec<u8>)> {
    let now = Duration::from_secs(1);
    let mut client =
        dtls::ClientConnection::new_with_versions(client.clone(), server_name(), versions).unwrap();
    let mut server = dtls::ServerConnection::new_without_cookie_exchange_with_settings(
        server.clone(),
        PEER,
        dtls::Settings::default().with_versions(versions),
    )
    .unwrap();
    let mut hello = client_datagrams(&mut client, now);
    assert_eq!(hello.len(), 1);
    for (typ, body) in extra {
        add_client_hello_extension(&mut hello[0], *typ, body);
    }
    server.read_datagram(&mut hello[0], now).unwrap();
    let mut flight = Vec::new();
    let mut out = Vec::new();
    while server.write_datagram(&mut out, now).unwrap() {
        flight.push(std::mem::take(&mut out));
    }
    epoch0_messages(flight.iter())
}

/// The extensions of the ServerHello among `messages`.
#[cfg(feature = "tls12")]
fn server_hello_of(messages: &[(u8, Vec<u8>)]) -> Vec<(u16, Vec<u8>)> {
    server_hello_extensions(bodies_of(messages, 2)[0])
}

#[cfg(feature = "tls12")]
#[path = "ext_cached_info.rs"]
mod cached_info;

#[cfg(feature = "tls12")]
#[path = "ext_certificate_url.rs"]
mod certificate_url;

#[cfg(feature = "tls12")]
#[path = "ext_trusted_ca_keys.rs"]
mod trusted_ca_keys;

#[path = "ext_external_binding.rs"]
mod external_binding;

#[path = "ext_ticket_request.rs"]
mod ticket_request;

#[path = "ext_importer.rs"]
mod importer;

#[path = "ext_raw_public_keys.rs"]
mod raw_public_keys;

#[path = "ext_grease.rs"]
mod grease;
