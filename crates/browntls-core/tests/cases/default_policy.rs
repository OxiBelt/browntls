// Shared cases, included by `tests/default_policy.rs` (RustCrypto provider)
// and `tests/default_policy_native.rs` (native provider). Provider items are
// reached through the including target's `prov` module.
//
// The library defaults: TLS 1.3 alone (`DEFAULT_VERSIONS`), the three TLS
// 1.3 AEAD suites (`DEFAULT_CIPHER_SUITES`) and X25519MLKEM768 alone
// (`DEFAULT_KX_GROUPS`, RFC 10024), for TLS and DTLS 1.3 with and without
// client certificates; what they refuse; and the opt-ins.

use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::CryptoProvider;
use browntls_core::{
    AlertDescription, CipherSuite, ClientConfig, ClientConnection, CommonState, Error,
    HandshakeKind, NamedGroup, PeerIncompatible, ProtocolVersion, ServerConfig, ServerConnection,
    dtls,
};
use common::hello_wire::*;
use common::*;

/// `supported_groups` (RFC 8422 §5.1.1, RFC 9846 §4.3.7).
const EXT_SUPPORTED_GROUPS: u16 = 10;
/// `key_share` (RFC 9846 §4.3.8).
const EXT_KEY_SHARE: u16 = 51;
/// X25519MLKEM768 (RFC 10024 §7.1).
const X25519MLKEM768: u16 = 0x11ec;
/// The size of an X25519MLKEM768 client share (RFC 10024 §4.1).
const X25519MLKEM768_CLIENT_SHARE: usize = 1216;

/// The suites of `DEFAULT_CIPHER_SUITES`, in their order.
const DEFAULT_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS13_AES_128_GCM_SHA256,
];

/// The provider's defaults, untouched.
fn defaults() -> Arc<CryptoProvider> {
    Arc::new(prov::library_default_provider())
}

/// The provider's defaults with `groups` as the key exchange groups.
fn with_groups(groups: &[NamedGroup]) -> Arc<CryptoProvider> {
    let mut provider = prov::library_default_provider();
    provider.kx_groups = prov::ALL_KX_GROUPS
        .iter()
        .copied()
        .filter(|g| groups.contains(&g.name()))
        .collect();
    assert_eq!(provider.kx_groups.len(), groups.len());
    Arc::new(provider)
}

/// A client on `provider` and the default version list, trusting `chain`,
/// with `client_auth` as its own certificate.
fn client(
    provider: Arc<CryptoProvider>,
    chain: &Chain,
    client_auth: Option<&Chain>,
) -> ClientConfig {
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain));
    match client_auth {
        Some(own) => builder
            .with_client_auth_cert(own.cert_chain(), own.private_key())
            .unwrap(),
        None => builder.with_no_client_auth(),
    }
}

/// A server on `provider` and the default version list, serving `chain`
/// and requiring `client_auth`'s certificate when given.
fn server(
    provider: Arc<CryptoProvider>,
    chain: &Chain,
    client_auth: Option<&Chain>,
) -> ServerConfig {
    let builder = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = match client_auth {
        Some(peer) => builder.with_client_cert_verifier(PinnedClientVerifier::new(peer, true)),
        None => builder.with_no_client_auth(),
    };
    builder
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap()
}

fn connections(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

/// What both sides negotiated.
fn negotiated(
    conn: &CommonState,
) -> (
    Option<ProtocolVersion>,
    Option<CipherSuite>,
    Option<NamedGroup>,
) {
    (
        conn.protocol_version(),
        conn.negotiated_cipher_suite().map(|s| s.suite()),
        conn.negotiated_key_exchange_group().map(|g| g.name()),
    )
}

/// The named groups of a `supported_groups` or `key_share` body.
fn named_groups(body: &[u8]) -> Vec<u16> {
    body[2..]
        .chunks(2)
        .map(|g| u16::from_be_bytes([g[0], g[1]]))
        .collect()
}

/// The `(group, share length)` entries of a ClientHello `key_share` body.
fn key_shares(body: &[u8]) -> Vec<(u16, usize)> {
    let mut rest = &body[2..];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let group = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        out.push((group, len));
        rest = &rest[4 + len..];
    }
    out
}

// ------------------------------------------------------------- the lists

#[test]
fn the_defaults_are_tls13_three_aead_suites_and_x25519mlkem768() {
    let versions: Vec<_> = browntls_core::DEFAULT_VERSIONS
        .iter()
        .map(|v| v.version)
        .collect();
    assert_eq!(versions, [ProtocolVersion::TLSv1_3]);

    let provider = prov::library_default_provider();
    let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(suites, DEFAULT_SUITES);
    assert_eq!(
        prov::DEFAULT_CIPHER_SUITES
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>(),
        DEFAULT_SUITES
    );
    let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
    assert_eq!(prov::DEFAULT_KX_GROUPS.len(), 1);

    // The opt-in group list keeps classical groups available.
    let compat: Vec<_> = prov::COMPAT_KX_GROUPS.iter().map(|g| g.name()).collect();
    assert_eq!(
        compat[..4],
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );
    let all_suites: Vec<_> = prov::ALL_CIPHER_SUITES.iter().map(|s| s.suite()).collect();
    assert!(all_suites.starts_with(&DEFAULT_SUITES));
    if cfg!(feature = "tls12") {
        assert!(all_suites.len() > DEFAULT_SUITES.len());
    }
}

// -------------------------------------------------------- what is sent

#[test]
fn a_default_client_hello_offers_tls13_the_three_suites_and_one_hybrid_share() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut conn =
        ClientConnection::new(Arc::new(client(defaults(), &chain, None)), server_name()).unwrap();
    let hello = take_flight(&mut conn);

    let suites = client_hello_cipher_suites(&hello);
    assert_eq!(suites, DEFAULT_SUITES.map(u16::from));

    let extensions = hello_extensions(&hello, true);
    let body = |typ: u16| {
        extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, body)| body.clone())
            .unwrap()
    };
    assert_eq!(body(43), [2, 0x03, 0x04]);
    assert_eq!(named_groups(&body(EXT_SUPPORTED_GROUPS)), [X25519MLKEM768]);
    assert_eq!(
        key_shares(&body(EXT_KEY_SHARE)),
        [(X25519MLKEM768, X25519MLKEM768_CLIENT_SHARE)]
    );
}

// --------------------------------------------------- what is negotiated

#[test]
fn default_tls_configurations_negotiate_the_defaults_with_and_without_client_auth() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let own = client_chain(KeyType::EcdsaP256);
    for client_auth in [None, Some(&own)] {
        let (mut c, mut s) = connections(
            client(defaults(), &chain, client_auth),
            server(defaults(), &chain, client_auth),
        );
        do_handshake(&mut c, &mut s).unwrap();
        let want = (
            Some(ProtocolVersion::TLSv1_3),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
            Some(NamedGroup::X25519MLKEM768),
        );
        assert_eq!(
            negotiated(&c),
            want,
            "client auth {}",
            client_auth.is_some()
        );
        assert_eq!(
            negotiated(&s),
            want,
            "client auth {}",
            client_auth.is_some()
        );
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(s.peer_certificates().is_some(), client_auth.is_some());
        assert_eq!(send_and_receive(&mut c, &mut s, b"ping"), b"ping");
        assert_eq!(send_and_receive(&mut s, &mut c, b"pong"), b"pong");
    }
}

#[test]
fn each_default_suite_is_negotiated_with_a_client_that_offers_it_alone() {
    let chain = server_chain(KeyType::EcdsaP256);
    for suite in DEFAULT_SUITES {
        let mut provider = prov::library_default_provider();
        provider.cipher_suites.retain(|s| s.suite() == suite);
        let (mut c, mut s) = connections(
            client(Arc::new(provider), &chain, None),
            server(defaults(), &chain, None),
        );
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.negotiated_cipher_suite().map(|s| s.suite()), Some(suite));
    }
}

// ------------------------------------------------------ what is refused

#[test]
fn a_peer_without_x25519mlkem768_shares_no_group_with_the_defaults() {
    let chain = server_chain(KeyType::EcdsaP256);
    let classical = || with_groups(&[NamedGroup::X25519, NamedGroup::secp256r1]);

    // A classical client and a default server.
    let (mut c, mut s) = connections(
        client(classical(), &chain, None),
        server(defaults(), &chain, None),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(server_res, Err(PeerIncompatible::NoKxGroupsInCommon.into()));
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );

    // A default client and a classical server.
    let (mut c, mut s) = connections(
        client(defaults(), &chain, None),
        server(classical(), &chain, None),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(server_res, Err(PeerIncompatible::NoKxGroupsInCommon.into()));
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
}

#[cfg(feature = "tls12")]
#[test]
fn a_tls12_peer_is_refused_by_the_default_versions() {
    let chain = server_chain(KeyType::EcdsaP256);
    let tls12: &[&browntls_core::SupportedProtocolVersion] = &[&browntls_core::version::TLS12];
    // A TLS 1.2 client opts in with TLS 1.2 suites and a classical group.
    let old = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(tls12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_no_client_auth();
    let (mut c, mut s) = connections(old, server(defaults(), &chain, None));
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        server_res,
        Err(PeerIncompatible::Tls12NotOfferedOrEnabled.into())
    );
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::ProtocolVersion))
    );
}

// ------------------------------------------------------------ the opt-ins

#[test]
fn the_compat_groups_reach_a_classical_peer_without_a_retry() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut compat = prov::library_default_provider();
    compat.kx_groups = prov::COMPAT_KX_GROUPS.to_vec();
    let (mut c, mut s) = connections(
        client(Arc::new(compat), &chain, None),
        server(with_groups(&[NamedGroup::X25519]), &chain, None),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
}

// ------------------------------------------------------------------- DTLS

/// Runs a DTLS handshake between `client` and `server` over a lossless
/// exchange of datagrams; returns how many datagrams the client sent
/// before it received its first one.
fn dtls_handshake(
    client: &mut dtls::ClientConnection,
    server: &mut dtls::ServerConnection,
) -> usize {
    let now = Duration::from_secs(1000);
    let mut first_flight = None;
    let mut sent = 0;
    for _ in 0..100 {
        let mut progressed = false;
        let mut datagram = Vec::new();
        while client.write_datagram(&mut datagram, now).unwrap() {
            sent += 1;
            server.read_datagram(&mut datagram, now).unwrap();
            datagram.clear();
            progressed = true;
        }
        while server.write_datagram(&mut datagram, now).unwrap() {
            first_flight.get_or_insert(sent);
            client.read_datagram(&mut datagram, now).unwrap();
            datagram.clear();
            progressed = true;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        assert!(progressed, "DTLS handshake stalled");
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    first_flight.unwrap()
}

#[test]
fn default_dtls13_configurations_negotiate_x25519mlkem768_with_and_without_client_auth() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let own = client_chain(KeyType::EcdsaP256);
    for client_auth in [None, Some(&own)] {
        let mut server_config = server(defaults(), &chain, client_auth);
        server_config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        let mut c = dtls::ClientConnection::new(
            Arc::new(client(defaults(), &chain, client_auth)),
            server_name(),
        )
        .unwrap();
        let mut s =
            dtls::ServerConnection::new(Arc::new(server_config), b"127.0.0.1:4433").unwrap();
        // The 1216-byte share does not fit the first datagram: the client
        // offers the group without a share, and sends the share, after the
        // HelloRetryRequest with the cookie, in a fragmented ClientHello.
        let first = dtls_handshake(&mut c, &mut s);
        assert_eq!(first, 1, "the first ClientHello is one datagram");
        let want = (
            Some(ProtocolVersion::DTLSv1_3),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
            Some(NamedGroup::X25519MLKEM768),
        );
        assert_eq!(
            negotiated(&c),
            want,
            "client auth {}",
            client_auth.is_some()
        );
        assert_eq!(
            negotiated(&s),
            want,
            "client auth {}",
            client_auth.is_some()
        );
        assert_eq!(
            c.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!(s.peer_certificates().is_some(), client_auth.is_some());
    }
}
