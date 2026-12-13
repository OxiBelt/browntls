//! Integration coverage for the protected ECH split back-end DTLS tunnel.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::RootCertStore;
use browntls_core::ech::split::dtls::{
    BackendTunnel, BackendTunnelAccepted, BackendTunnelAcceptor, BackendTunnelClientConfig,
    BackendTunnelServerConfig,
};
use browntls_core::pki_types::{CertificateDer, DnsName};
use browntls_core::server::ProducesTickets;
use rcgen::ExtendedKeyUsagePurpose;

const PEER: &[u8] = b"127.0.0.1:4433";
const RELAY_NAME: &str = "relay.example";
const PSK_IDENTITY: &[u8] = b"backend-tunnel-test";
const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
const WRONG_PSK: &[u8] = b"fedcba9876543210fedcba9876543210";

fn provider() -> Arc<browntls_core::crypto::CryptoProvider> {
    Arc::new(browntls_core::crypto::native::default_provider())
}

fn relay_name() -> DnsName<'static> {
    DnsName::try_from(RELAY_NAME).unwrap().to_owned()
}

fn roots(chain: &[CertificateDer<'static>]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(chain.last().unwrap().clone()).unwrap();
    roots
}

fn cookie_sealer() -> Arc<dyn ProducesTickets> {
    prov::Ticketer::new().unwrap()
}

fn psk_configs(client_key: &[u8]) -> (BackendTunnelClientConfig, BackendTunnelServerConfig) {
    let client = BackendTunnelClientConfig::with_psk(
        provider(),
        relay_name(),
        PSK_IDENTITY.to_vec(),
        client_key.to_vec(),
    )
    .unwrap();
    let server = BackendTunnelServerConfig::with_psks(
        provider(),
        relay_name(),
        vec![(PSK_IDENTITY.to_vec(), PSK.to_vec())],
        cookie_sealer(),
    )
    .unwrap();
    (client, server)
}

fn mutual_certificate_configs(
    client_chain: &[CertificateDer<'static>],
    client_key: browntls_core::pki_types::PrivateKeyDer<'static>,
    trusted_server_chain: &[CertificateDer<'static>],
    server_chain: &[CertificateDer<'static>],
    server_key: browntls_core::pki_types::PrivateKeyDer<'static>,
    trusted_client_chain: &[CertificateDer<'static>],
) -> (BackendTunnelClientConfig, BackendTunnelServerConfig) {
    let client = BackendTunnelClientConfig::with_mutual_certificate(
        provider(),
        relay_name(),
        roots(trusted_server_chain),
        client_chain.to_vec(),
        client_key,
    )
    .unwrap();
    let server = BackendTunnelServerConfig::with_mutual_certificate(
        provider(),
        relay_name(),
        roots(trusted_client_chain),
        server_chain.to_vec(),
        server_key,
        cookie_sealer(),
    )
    .unwrap();
    (client, server)
}

/// Delivers the client's first ClientHello through the real stateless cookie
/// gate before retaining a connection for the tunnel.
fn admit(
    client: &mut BackendTunnel,
    server_config: &BackendTunnelServerConfig,
    now: Duration,
) -> (BackendTunnelAcceptor, BackendTunnel) {
    let acceptor = server_config.acceptor().unwrap();
    let first = client.take_outer_datagram(now).unwrap().unwrap();
    let mut first = first;
    let mut retry = Vec::new();
    let first_result = acceptor.accept(&mut first, PEER, &mut retry, now).unwrap();
    assert!(
        matches!(first_result, BackendTunnelAccepted::Retry),
        "{first_result:?}"
    );
    assert!(!retry.is_empty());
    client.read_outer_datagram(&retry, now).unwrap();

    let second = client.take_outer_datagram(now).unwrap().unwrap();
    let mut second = second;
    let mut output = Vec::new();
    let tunnel = match acceptor
        .accept(&mut second, PEER, &mut output, now)
        .unwrap()
    {
        BackendTunnelAccepted::Connection(tunnel) => *tunnel,
        other => panic!("expected cookie-validated connection, got {other:?}"),
    };
    assert!(output.is_empty());
    (acceptor, tunnel)
}

fn deliver(
    sender: &mut BackendTunnel,
    receiver: &mut BackendTunnel,
    now: Duration,
) -> Result<(), browntls_core::Error> {
    while let Some(datagram) = sender.take_outer_datagram(now)? {
        receiver.read_outer_datagram(&datagram, now)?;
    }
    Ok(())
}

fn drive_handshake(
    client: &mut BackendTunnel,
    server: &mut BackendTunnel,
    now: &mut Duration,
) -> Result<(), String> {
    for _ in 0..128 {
        *now += Duration::from_millis(1);
        deliver(client, server, *now).map_err(|error| format!("{error:?}"))?;
        deliver(server, client, *now).map_err(|error| format!("{error:?}"))?;
        if client.is_authenticated() && server.is_authenticated() {
            return Ok(());
        }
    }
    Err(String::from(
        "handshake did not finish in 128 datagram turns",
    ))
}

fn authenticated_pair(
    client_config: &BackendTunnelClientConfig,
    server_config: &BackendTunnelServerConfig,
) -> (BackendTunnel, BackendTunnel, Duration) {
    let mut client = BackendTunnel::client(client_config).unwrap();
    let mut now = Duration::from_secs(10);
    let (_acceptor, mut server) = admit(&mut client, server_config, now);
    drive_handshake(&mut client, &mut server, &mut now).unwrap();
    assert!(client.is_authenticated());
    assert!(server.is_authenticated());
    (client, server, now)
}

fn exchange(
    client: &mut BackendTunnel,
    server: &mut BackendTunnel,
    now: &mut Duration,
    from_client: &[u8],
    from_server: &[u8],
) {
    client.send_inner_datagram(from_client).unwrap();
    server.send_inner_datagram(from_server).unwrap();
    *now += Duration::from_millis(1);
    deliver(client, server, *now).unwrap();
    deliver(server, client, *now).unwrap();
    assert_eq!(server.take_inner_datagram().as_deref(), Some(from_client));
    assert_eq!(client.take_inner_datagram().as_deref(), Some(from_server));
    assert_eq!(server.take_inner_datagram(), None);
    assert_eq!(client.take_inner_datagram(), None);
}

#[test]
fn psk_tunnel_authenticates_after_cookie_and_exchanges_inner_datagrams() {
    let (client_config, server_config) = psk_configs(PSK);
    let mut client = BackendTunnel::client(&client_config).unwrap();
    let mut now = Duration::from_secs(10);
    let (_acceptor, mut server) = admit(&mut client, &server_config, now);

    // Queued application data stays unavailable until the authenticated
    // handshake completes; no early-data path is exposed by the API.
    client
        .send_inner_datagram(b"queued before authentication")
        .unwrap();
    assert!(!client.is_authenticated());
    assert!(!server.is_authenticated());
    assert_eq!(client.take_inner_datagram(), None);
    assert_eq!(server.take_inner_datagram(), None);

    drive_handshake(&mut client, &mut server, &mut now).unwrap();
    assert_eq!(
        server.take_inner_datagram().as_deref(),
        Some(b"queued before authentication".as_slice())
    );
    assert_eq!(server.take_inner_datagram(), None);
    exchange(
        &mut client,
        &mut server,
        &mut now,
        b"client after authentication",
        &[0x5a; 4096],
    );
}

#[test]
fn mutual_certificate_tunnel_verifies_both_chains_and_exchanges_datagrams() {
    let client_chain = common::client_chain(common::KeyType::EcdsaP256);
    let server_chain = common::gen_chain(
        common::KeyType::EcdsaP256,
        &[RELAY_NAME],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_config, server_config) = mutual_certificate_configs(
        &client_chain.cert_chain(),
        client_chain.private_key(),
        &server_chain.cert_chain(),
        &server_chain.cert_chain(),
        server_chain.private_key(),
        &client_chain.cert_chain(),
    );
    let (mut client, mut server, mut now) = authenticated_pair(&client_config, &server_config);
    exchange(
        &mut client,
        &mut server,
        &mut now,
        b"client certificate path",
        b"server certificate path",
    );
}

#[test]
fn psk_mismatch_fails_closed_without_releasing_inner_data() {
    let (client_config, server_config) = psk_configs(WRONG_PSK);
    let mut client = BackendTunnel::client(&client_config).unwrap();
    let now = Duration::from_secs(10);
    let acceptor = server_config.acceptor().unwrap();
    let mut first = client.take_outer_datagram(now).unwrap().unwrap();
    let mut output = Vec::new();
    assert!(matches!(
        acceptor.accept(&mut first, PEER, &mut output, now).unwrap(),
        BackendTunnelAccepted::Ignored
    ));
    assert!(output.is_empty());
    client.send_inner_datagram(b"must remain private").unwrap();
    assert!(!client.is_authenticated());
    assert_eq!(client.take_inner_datagram(), None);
}

#[test]
fn psk_rotation_accepts_either_configured_identity() {
    let newer_identity = b"backend-tunnel-next";
    let server = BackendTunnelServerConfig::with_psks(
        provider(),
        relay_name(),
        vec![
            (PSK_IDENTITY.to_vec(), PSK.to_vec()),
            (newer_identity.to_vec(), WRONG_PSK.to_vec()),
        ],
        cookie_sealer(),
    )
    .unwrap();
    for (identity, key) in [(PSK_IDENTITY, PSK), (newer_identity.as_slice(), WRONG_PSK)] {
        let client = BackendTunnelClientConfig::with_psk(
            provider(),
            relay_name(),
            identity.to_vec(),
            key.to_vec(),
        )
        .unwrap();
        let (mut client, mut backend, mut now) = authenticated_pair(&client, &server);
        exchange(&mut client, &mut backend, &mut now, b"rotated", b"accepted");
    }
}

#[test]
fn untrusted_client_certificate_fails_closed_without_inner_data() {
    let client_chain = common::client_chain(common::KeyType::EcdsaP256);
    let untrusted_chain = common::client_chain(common::KeyType::EcdsaP256);
    let server_chain = common::gen_chain(
        common::KeyType::EcdsaP256,
        &[RELAY_NAME],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_config, server_config) = mutual_certificate_configs(
        &untrusted_chain.cert_chain(),
        untrusted_chain.private_key(),
        &server_chain.cert_chain(),
        &server_chain.cert_chain(),
        server_chain.private_key(),
        &client_chain.cert_chain(),
    );
    let mut client = BackendTunnel::client(&client_config).unwrap();
    let mut now = Duration::from_secs(10);
    let (_acceptor, mut server) = admit(&mut client, &server_config, now);
    client.send_inner_datagram(b"must remain private").unwrap();

    let result = drive_handshake(&mut client, &mut server, &mut now);
    assert!(result.is_err(), "untrusted client certificate must fail");
    assert!(!server.is_authenticated());
    assert_eq!(client.take_inner_datagram(), None);
    assert_eq!(server.take_inner_datagram(), None);
}

#[test]
fn untrusted_server_certificate_fails_closed_without_inner_data() {
    let client_chain = common::client_chain(common::KeyType::EcdsaP256);
    let trusted_server = common::gen_chain(
        common::KeyType::EcdsaP256,
        &[RELAY_NAME],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let actual_server = common::gen_chain(
        common::KeyType::EcdsaP256,
        &[RELAY_NAME],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_config, server_config) = mutual_certificate_configs(
        &client_chain.cert_chain(),
        client_chain.private_key(),
        &trusted_server.cert_chain(),
        &actual_server.cert_chain(),
        actual_server.private_key(),
        &client_chain.cert_chain(),
    );
    let mut client = BackendTunnel::client(&client_config).unwrap();
    let mut now = Duration::from_secs(10);
    let (_acceptor, mut server) = admit(&mut client, &server_config, now);
    client.send_inner_datagram(b"must remain private").unwrap();

    assert!(drive_handshake(&mut client, &mut server, &mut now).is_err());
    assert!(!client.is_authenticated());
    assert_eq!(client.take_inner_datagram(), None);
    assert_eq!(server.take_inner_datagram(), None);
}

#[test]
fn inner_udp_payload_larger_than_outer_mtu_is_fragmented_and_reassembled() {
    let (client_config, server_config) = psk_configs(PSK);
    let (mut client, mut server, mut now) = authenticated_pair(&client_config, &server_config);
    let payload: Vec<u8> = (0..4097).map(|n| (n % 251) as u8).collect();
    client.send_inner_datagram(&payload).unwrap();

    let mut outer_sizes = Vec::new();
    let mut received = None;
    for _ in 0..32 {
        now += Duration::from_millis(1);
        let Some(datagram) = client.take_outer_datagram(now).unwrap() else {
            break;
        };
        outer_sizes.push(datagram.len());
        server.read_outer_datagram(&datagram, now).unwrap();
        if let Some(inner) = server.take_inner_datagram() {
            received = Some(inner);
        }
    }
    assert!(outer_sizes.len() > 1, "inner payload must span records");
    assert!(outer_sizes.iter().all(|size| *size <= 1200));
    assert_eq!(received.as_deref(), Some(payload.as_slice()));
}
