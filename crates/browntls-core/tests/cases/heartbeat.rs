// Shared cases, included by `tests/heartbeat.rs` (RustCrypto provider) and
// `tests/heartbeat_native.rs` (native provider): the Heartbeat extension
// (RFC 6520) over TLS 1.2 and TLS 1.3, buffered, unbuffered and through
// kernel offload. Provider items are reached through the including
// target's `prov` module.

use std::sync::Arc;

use browntls_core::heartbeat::{HeartbeatError, HeartbeatMode};
use browntls_core::{
    ClientConfig, ClientConnection, Error, PeerMisbehaved, ServerConfig, ServerConnection,
    SupportedProtocolVersion, version,
};
use common::hello_wire::*;
use common::*;

const EXT_HEARTBEAT: u16 = 0x000f;
const CONTENT_HEARTBEAT: u8 = 24;
#[cfg(feature = "tls12")]
const ALERT_UNEXPECTED_MESSAGE: u8 = 10;
const ALERT_ILLEGAL_PARAMETER: u8 = 47;
#[cfg(feature = "tls12")]
const ALERT_UNSUPPORTED_EXTENSION: u8 = 110;

const ALLOWED: HeartbeatMode = HeartbeatMode::PeerAllowedToSend;
const NOT_ALLOWED: HeartbeatMode = HeartbeatMode::PeerNotAllowedToSend;

fn versions() -> Vec<&'static SupportedProtocolVersion> {
    [
        &version::TLS13,
        #[cfg(feature = "tls12")]
        &version::TLS12,
    ]
    .to_vec()
}

fn client_for(
    chain: &Chain,
    version: &'static SupportedProtocolVersion,
    mode: Option<HeartbeatMode>,
) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    config.heartbeat = mode;
    config
}

fn server_for(
    chain: &Chain,
    version: &'static SupportedProtocolVersion,
    mode: Option<HeartbeatMode>,
) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    config.heartbeat = mode;
    config
}

fn connect(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn handshaken(
    version: &'static SupportedProtocolVersion,
    client: Option<HeartbeatMode>,
    server: Option<HeartbeatMode>,
) -> (ClientConnection, ServerConnection) {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut c, mut s) = connect(
        client_for(&chain, version, client),
        server_for(&chain, version, server),
    );
    do_handshake(&mut c, &mut s).unwrap();
    (c, s)
}

/// A plaintext heartbeat record carrying `message`.
fn heartbeat_record(message: &[u8]) -> Vec<u8> {
    let mut v = vec![CONTENT_HEARTBEAT, 3, 3];
    v.extend_from_slice(&(message.len() as u16).to_be_bytes());
    v.extend_from_slice(message);
    v
}

/// A HeartbeatMessage: `typ`, the given `payload_length`, `payload` and
/// `padding` bytes of padding.
fn message(typ: u8, payload_length: u16, payload: &[u8], padding: usize) -> Vec<u8> {
    let mut v = vec![typ];
    v.extend_from_slice(&payload_length.to_be_bytes());
    v.extend_from_slice(payload);
    v.resize(v.len() + padding, 0x77);
    v
}

/// The client's hello carries the extension, with our mode, only when
/// configured.
#[test]
fn the_client_offers_its_mode_only_when_configured() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for version in versions() {
        for mode in [None, Some(ALLOWED), Some(NOT_ALLOWED)] {
            let mut client =
                ClientConnection::new(Arc::new(client_for(&chain, version, mode)), server_name())
                    .unwrap();
            let hello = take_flight(&mut client);
            let ext = hello_extensions(&hello, true)
                .into_iter()
                .find(|(typ, _)| *typ == EXT_HEARTBEAT);
            let expected = mode.map(|m| match m {
                HeartbeatMode::PeerAllowedToSend => vec![1],
                _ => vec![2],
            });
            assert_eq!(ext.map(|(_, body)| body), expected, "{version:?} {mode:?}");
        }
    }
    // The default configuration sends nothing.
    let mut client = ClientConnection::new(Arc::new(client_config(&chain)), server_name()).unwrap();
    let hello = take_flight(&mut client);
    assert!(!hello_extension_types(&hello, true).contains(&EXT_HEARTBEAT));
}

/// Negotiated only when both sides are configured; each side learns the
/// other's mode.
#[test]
fn negotiation_matrix() {
    init_logging();
    let modes = [None, Some(ALLOWED), Some(NOT_ALLOWED)];
    for version in versions() {
        for client_mode in modes {
            for server_mode in modes {
                let (client, server) = handshaken(version, client_mode, server_mode);
                let both = client_mode.is_some() && server_mode.is_some();
                assert_eq!(
                    client.peer_heartbeat_mode(),
                    server_mode.filter(|_| both),
                    "{version:?} {client_mode:?} {server_mode:?}"
                );
                assert_eq!(
                    server.peer_heartbeat_mode(),
                    client_mode.filter(|_| both),
                    "{version:?} {client_mode:?} {server_mode:?}"
                );
            }
        }
    }
}

/// A request goes out, is answered automatically, and its payload comes
/// back to the sender, in both directions.
#[test]
fn requests_are_answered_in_both_directions() {
    init_logging();
    for version in versions() {
        let (mut client, mut server) = handshaken(version, Some(ALLOWED), Some(ALLOWED));
        client
            .send_heartbeat_request(b"from the client", 16)
            .unwrap();
        assert!(client.heartbeat_request_in_flight());
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_heartbeat_response(), None);
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        assert!(!client.heartbeat_request_in_flight());
        assert_eq!(
            client.take_heartbeat_response().as_deref(),
            Some(&b"from the client"[..])
        );
        assert_eq!(client.take_heartbeat_response(), None);

        // The server sends one with a lot of padding, and an empty payload.
        server.send_heartbeat_request(b"", 4000).unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_heartbeat_response().as_deref(), Some(&b""[..]));

        // Application data still flows.
        assert_eq!(send_and_receive(&mut client, &mut server, b"data"), b"data");
    }
}

/// RFC 6520 §3: one request in flight at a time.
#[test]
fn a_second_request_waits_for_the_first_response() {
    init_logging();
    for version in versions() {
        let (mut client, mut server) = handshaken(version, Some(ALLOWED), Some(ALLOWED));
        client.send_heartbeat_request(b"one", 16).unwrap();
        assert_eq!(
            client.send_heartbeat_request(b"two", 16),
            Err(Error::Heartbeat(HeartbeatError::RequestInFlight))
        );
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        // The response need not be taken before the next request.
        client.send_heartbeat_request(b"two", 16).unwrap();
        assert_eq!(
            client.take_heartbeat_response().as_deref(),
            Some(&b"one"[..])
        );
    }
}

/// What refuses a request: the handshake, the negotiation, the peer's mode,
/// the padding, the record size, closure.
#[test]
fn requests_are_checked() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for version in versions() {
        let (mut client, _server) = connect(
            client_for(&chain, version, Some(ALLOWED)),
            server_for(&chain, version, Some(ALLOWED)),
        );
        assert_eq!(
            client.send_heartbeat_request(b"early", 16),
            Err(Error::HandshakeNotComplete)
        );

        let (mut client, mut server) = handshaken(version, Some(ALLOWED), None);
        assert_eq!(
            client.send_heartbeat_request(b"x", 16),
            Err(Error::Heartbeat(HeartbeatError::NotNegotiated))
        );
        assert_eq!(
            server.send_heartbeat_request(b"x", 16),
            Err(Error::Heartbeat(HeartbeatError::NotNegotiated))
        );

        // The client said peer_not_allowed_to_send: the server may not
        // send, the client may.
        let (mut client, mut server) = handshaken(version, Some(NOT_ALLOWED), Some(ALLOWED));
        assert_eq!(
            server.send_heartbeat_request(b"x", 16),
            Err(Error::Heartbeat(HeartbeatError::PeerRefusesRequests))
        );
        assert_eq!(
            client.send_heartbeat_request(b"x", 15),
            Err(Error::Heartbeat(HeartbeatError::PaddingTooShort))
        );
        assert_eq!(
            client.send_heartbeat_request(&[0; 16_000], 382),
            Err(Error::Heartbeat(HeartbeatError::MessageTooLarge))
        );
        assert!(!client.heartbeat_request_in_flight());
        client.send_heartbeat_request(&[0; 16_000], 381).unwrap();
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_heartbeat_response().unwrap().len(), 16_000);

        client.send_close_notify();
        assert_eq!(
            client.send_heartbeat_request(b"x", 16),
            Err(Error::Heartbeat(HeartbeatError::Closed))
        );
    }
}

/// `max_fragment_size` bounds a request, which never spans records.
#[test]
fn the_fragment_size_bounds_a_request() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for version in versions() {
        let mut config = client_for(&chain, version, Some(ALLOWED));
        config.max_fragment_size = Some(512);
        let (mut client, mut server) = connect(config, server_for(&chain, version, Some(ALLOWED)));
        do_handshake(&mut client, &mut server).unwrap();
        let err = client.send_heartbeat_request(&[], 600).unwrap_err();
        assert_eq!(err, Error::Heartbeat(HeartbeatError::MessageTooLarge));
        client.send_heartbeat_request(&[7; 100], 16).unwrap();
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_heartbeat_response(), Some(vec![7; 100]));
    }
}

/// The description of the last record of `buf`, when that is a fatal
/// alert.
fn last_fatal_alert(mut buf: &[u8]) -> Option<u8> {
    let mut last = None;
    while let Some((typ, body)) = first_record(buf) {
        last = match (typ, body) {
            (21, [2, description]) => Some(*description),
            _ => None,
        };
        buf = &buf[5 + body.len()..];
    }
    last
}

/// Without the feature, a heartbeat record is what it always was (TLS 1.2:
/// an unexpected message), and so it is for a configured server when the
/// client did not offer the extension.
#[test]
fn a_heartbeat_record_is_unexpected_unless_negotiated() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for version in versions() {
        let outcomes: Vec<_> = [None, Some(ALLOWED)]
            .into_iter()
            .map(|server_mode| {
                let (mut client, mut server) = connect(
                    client_for(&chain, version, None),
                    server_for(&chain, version, server_mode),
                );
                let mut hello = take_flight(&mut client);
                hello.extend(heartbeat_record(&message(1, 1, b"a", 16)));
                give(&mut server, &hello);
                let err = server.process_new_packets().unwrap_err();
                (err, last_fatal_alert(&take_flight(&mut server)))
            })
            .collect();
        assert_eq!(outcomes[0], outcomes[1], "{version:?}");
        #[cfg(feature = "tls12")]
        if version == &version::TLS12 {
            assert_eq!(outcomes[0].1, Some(ALERT_UNEXPECTED_MESSAGE));
        }
    }
}

/// RFC 6520 §2: an unknown mode, or a body that is not one mode byte, is
/// `illegal_parameter` for a configured server, and ignored by one that is
/// not configured.
#[test]
fn a_malformed_client_extension_is_illegal_when_configured() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for version in versions() {
        for body in [&[][..], &[0], &[3], &[255], &[1, 1]] {
            for server_mode in [None, Some(ALLOWED)] {
                let (mut client, mut server) = connect(
                    client_for(&chain, version, None),
                    server_for(&chain, version, server_mode),
                );
                let mut hello = take_flight(&mut client);
                add_hello_extension(&mut hello, true, EXT_HEARTBEAT, body);
                give(&mut server, &hello);
                let result = server.process_new_packets();
                if server_mode.is_none() {
                    result.unwrap();
                    continue;
                }
                assert_eq!(
                    result.unwrap_err(),
                    Error::PeerMisbehaved(PeerMisbehaved::IllegalHeartbeatMode),
                    "{version:?} {body:?}"
                );
                assert_eq!(
                    fatal_alert(&take_flight(&mut server)),
                    Some(ALERT_ILLEGAL_PARAMETER)
                );
            }
        }
    }
}

/// TLS 1.2: a client that did not offer the extension refuses it in the
/// ServerHello; one that did refuses a malformed answer.
#[cfg(feature = "tls12")]
#[test]
fn the_tls12_client_checks_the_server_hello() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let tls12 = &version::TLS12;

    let (mut client, mut server) = connect(
        client_for(&chain, tls12, None),
        server_for(&chain, tls12, Some(ALLOWED)),
    );
    give(&mut server, &take_flight(&mut client));
    server.process_new_packets().unwrap();
    let mut flight = take_flight(&mut server);
    add_hello_extension(&mut flight, false, EXT_HEARTBEAT, &[1]);
    give(&mut client, &flight);
    assert_eq!(
        client.process_new_packets().unwrap_err(),
        Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedServerHelloExtension)
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut client)),
        Some(ALERT_UNSUPPORTED_EXTENSION)
    );

    let (mut client, mut server) = connect(
        client_for(&chain, tls12, Some(ALLOWED)),
        server_for(&chain, tls12, Some(ALLOWED)),
    );
    give(&mut server, &take_flight(&mut client));
    server.process_new_packets().unwrap();
    let mut flight = take_flight(&mut server);
    assert!(remove_hello_extension(&mut flight, false, EXT_HEARTBEAT));
    add_hello_extension(&mut flight, false, EXT_HEARTBEAT, &[9]);
    give(&mut client, &flight);
    assert_eq!(
        client.process_new_packets().unwrap_err(),
        Error::PeerMisbehaved(PeerMisbehaved::IllegalHeartbeatMode)
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut client)),
        Some(ALERT_ILLEGAL_PARAMETER)
    );
}

/// RFC 6520 §3: a request that arrives during the handshake, once the
/// extension is negotiated, is dropped silently; so is a Heartbleed
/// request. The handshake completes.
#[cfg(feature = "tls12")]
#[test]
fn requests_during_the_handshake_are_dropped() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let tls12 = &version::TLS12;
    let (mut client, mut server) = connect(
        client_for(&chain, tls12, Some(ALLOWED)),
        server_for(&chain, tls12, Some(ALLOWED)),
    );
    give(&mut server, &take_flight(&mut client));
    server.process_new_packets().unwrap();
    let mut flight = take_flight(&mut server);
    flight.extend(heartbeat_record(&message(1, 4, b"ping", 16)));
    flight.extend(heartbeat_record(&message(1, 0x4000, b"bleed", 16)));
    give(&mut client, &flight);
    client.process_new_packets().unwrap();
    let answer = take_flight(&mut client);
    let mut records = &answer[..];
    while let Some((typ, body)) = first_record(records) {
        assert_ne!(typ, CONTENT_HEARTBEAT, "a heartbeat was answered");
        records = &records[5 + body.len()..];
    }
    give(&mut server, &answer);
    server.process_new_packets().unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.peer_heartbeat_mode(), Some(ALLOWED));
}

/// Never over QUIC, which has no record layer.
#[test]
fn quic_clients_never_offer_heartbeats() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let mut config = client_for(&chain, &version::TLS13, Some(ALLOWED));
    config.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = browntls_core::quic::ClientConnection::new(
        Arc::new(config),
        browntls_core::quic::Version::V1,
        server_name(),
        vec![0x0f, 0x00],
    )
    .unwrap();
    let mut hello = Vec::new();
    client.write_hs(&mut hello);
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&hello);
    assert!(!hello_extension_types(&record, true).contains(&EXT_HEARTBEAT));
}

include!("heartbeat/kernel.rs");
include!("heartbeat/unbuffered.rs");
