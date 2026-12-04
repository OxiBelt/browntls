// Shared cases, included by `tests/srtp_stream.rs` (RustCrypto provider)
// and `tests/srtp_stream_native.rs` (native provider): stream TLS is
// unaffected by DTLS-SRTP (RFC 5764). A client never sends `use_srtp`, a
// server ignores it as it always did, even malformed, and a client
// refuses it in a ServerHello as an unsolicited extension. Provider items
// are reached through the including target's `prov` module.

use std::sync::Arc;

use browntls_core::{
    ClientConfig, ClientConnection, Error, PeerMisbehaved, ServerConfig, ServerConnection,
    SupportedProtocolVersion, version,
};
use common::hello_wire::*;
use common::*;

const EXT_USE_SRTP: u16 = 0x000e;
const ALERT_ILLEGAL_PARAMETER: u8 = 47;
#[cfg(feature = "tls12")]
const ALERT_UNSUPPORTED_EXTENSION: u8 = 110;

fn versions() -> Vec<&'static SupportedProtocolVersion> {
    [
        &version::TLS13,
        #[cfg(feature = "tls12")]
        &version::TLS12,
    ]
    .to_vec()
}

fn connect(
    chain: &Chain,
    version: &'static SupportedProtocolVersion,
) -> (ClientConnection, ServerConnection) {
    let client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

#[test]
fn a_stream_client_never_offers_use_srtp() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut clients =
        vec![ClientConnection::new(Arc::new(client_config(&chain)), server_name()).unwrap()];
    for version in versions() {
        clients.push(connect(&chain, version).0);
    }
    for mut client in clients {
        let types = hello_extension_types(&take_flight(&mut client), true);
        assert!(!types.contains(&EXT_USE_SRTP), "{types:x?}");
    }
}

#[test]
fn a_stream_server_ignores_use_srtp_even_malformed() {
    let chain = server_chain(KeyType::EcdsaP256);
    for version in versions() {
        for body in [&[0, 2, 0, 1, 0][..], &[0, 3, 0, 1, 0], &[], &[0, 0, 0]] {
            let (mut client, mut server) = connect(&chain, version);
            let mut hello = take_flight(&mut client);
            add_hello_extension(&mut hello, true, EXT_USE_SRTP, body);
            give(&mut server, &hello);
            server.process_new_packets().unwrap();
            let types = hello_extension_types(&take_flight(&mut server), false);
            assert!(!types.contains(&EXT_USE_SRTP), "{version:?} {body:x?}");
        }
    }
}

/// The client's error and alert when the ServerHello carries `use_srtp`.
fn client_error_for_server_hello_srtp(
    chain: &Chain,
    version: &'static SupportedProtocolVersion,
) -> (Error, Option<u8>) {
    let (mut client, mut server) = connect(chain, version);
    let hello = take_flight(&mut client);
    give(&mut server, &hello);
    server.process_new_packets().unwrap();
    let mut flight = take_flight(&mut server);
    add_hello_extension(&mut flight, false, EXT_USE_SRTP, &[0, 2, 0, 1, 0]);
    give(&mut client, &flight);
    let err = client.process_new_packets().unwrap_err();
    (err, fatal_alert(&take_flight(&mut client)))
}

#[test]
fn a_stream_client_refuses_use_srtp_in_a_server_hello() {
    let chain = server_chain(KeyType::EcdsaP256);
    // RFC 9846 §4.3: not allowed in a TLS 1.3 ServerHello.
    assert_eq!(
        client_error_for_server_hello_srtp(&chain, &version::TLS13),
        (
            Error::PeerMisbehaved(PeerMisbehaved::UnexpectedCleartextExtension),
            Some(ALERT_ILLEGAL_PARAMETER)
        )
    );
    // TLS 1.2: never offered, so unsolicited.
    #[cfg(feature = "tls12")]
    assert_eq!(
        client_error_for_server_hello_srtp(&chain, &version::TLS12),
        (
            Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedServerHelloExtension),
            Some(ALERT_UNSUPPORTED_EXTENSION)
        )
    );
}
