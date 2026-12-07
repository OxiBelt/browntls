//! OpenPGP certificates (RFC 6091) without the `openpgp` feature, the
//! default: the wire is that of an X.509-only TLS 1.2 peer. A client never
//! offers `cert_type` and refuses an answer it did not ask for; a server
//! ignores the extension, malformed or not, and answers none (§3.2 lets an
//! X.509-only server ignore it).
//!
//! The `openpgp` feature replaces this behaviour, so this target is built
//! only without it; CI runs it with the default features.

#![cfg(all(feature = "native", feature = "tls12", not(feature = "openpgp")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

use std::sync::Arc;

use browntls_core::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, version};
use common::hello_wire::*;
use common::*;

/// `cert_type` (RFC 6091).
const EXT_CERT_TYPE: u16 = 9;
const ALERT_UNSUPPORTED_EXTENSION: u8 = 110;

fn configs() -> (ClientConfig, ServerConfig) {
    let chain = server_chain(KeyType::EcdsaP256);
    let client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    (client, server)
}

fn connect() -> (ClientConnection, ServerConnection) {
    let (client, server) = configs();
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

#[test]
fn client_never_offers_cert_type() {
    init_logging();
    let (mut client, _) = connect();
    let hello = take_flight(&mut client);
    assert!(!hello_extension_types(&hello, true).contains(&EXT_CERT_TYPE));
}

#[test]
fn server_ignores_cert_type() {
    init_logging();
    // OpenPGP only, OpenPGP first, and malformed bodies: no error, and a
    // ServerHello without an answer.
    let bodies: [&[u8]; 7] = [&[1, 1], &[2, 1, 0], &[], &[0], &[1], &[2, 0], &[1, 1, 0]];
    for body in bodies {
        let (mut client, mut server) = connect();
        let mut hello = take_flight(&mut client);
        add_hello_extension(&mut hello, true, EXT_CERT_TYPE, body);
        give(&mut server, &hello);
        server.process_new_packets().unwrap();
        let flight = take_flight(&mut server);
        assert!(
            !hello_extension_types(&flight, false).contains(&EXT_CERT_TYPE),
            "{body:?}"
        );
    }
}

#[test]
fn unsolicited_cert_type_is_refused() {
    init_logging();
    for answer in [&[0u8][..], &[1], &[], &[0, 1], &[7]] {
        let (mut client, mut server) = connect();
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        let mut flight = take_flight(&mut server);
        add_hello_extension(&mut flight, false, EXT_CERT_TYPE, answer);
        give(&mut client, &flight);
        assert!(client.process_new_packets().is_err());
        assert_eq!(
            fatal_alert(&take_flight(&mut client)),
            Some(ALERT_UNSUPPORTED_EXTENSION)
        );
    }
}

#[test]
fn x509_handshake_completes() {
    init_logging();
    let (mut client, mut server) = connect();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(
        client.protocol_version(),
        Some(browntls_core::ProtocolVersion::TLSv1_2)
    );
    assert!(client.peer_certificates().is_some());
}
