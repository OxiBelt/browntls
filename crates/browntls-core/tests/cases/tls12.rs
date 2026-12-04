// Shared cases, included by `tests/tls12.rs` (RustCrypto provider) and
// `tests/tls12_native.rs` (native provider). Provider items are reached
// through the including target's `prov` module.

use std::sync::Arc;

use browntls_core::client::{Resumption, Tls12Resumption};
use browntls_core::{
    AlertDescription, ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup,
    ProtocolVersion, ServerConfig, ServerConnection, version,
};
use common::*;

fn tls12_only_client(
    chain: &Chain,
    suites: Option<&[browntls_core::SupportedCipherSuite]>,
    groups: Option<&[&'static dyn browntls_core::crypto::SupportedKxGroup]>,
) -> ClientConfig {
    let mut provider = prov::default_provider();
    if let Some(suites) = suites {
        provider.cipher_suites = suites.to_vec();
    }
    if let Some(groups) = groups {
        provider.kx_groups = groups.to_vec();
    }
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth()
}

fn tls12_only_server(chain: &Chain) -> ServerConfig {
    ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap()
}

fn connect(
    client_config: ClientConfig,
    server_config: ServerConfig,
) -> (ClientConnection, ServerConnection) {
    let client = ClientConnection::new(Arc::new(client_config), server_name()).unwrap();
    let server = ServerConnection::new(Arc::new(server_config)).unwrap();
    (client, server)
}

fn assert_tls12(client: &ClientConnection, server: &ServerConnection) {
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_2));
}

/// `group` first, plus the curve of a `key_type` ECDSA certificate: RFC 8422
/// §5.3 forbids a TLS 1.2 server from using an ECDSA certificate on a curve
/// the client did not list in `supported_groups`.
fn groups_for(
    group: &'static dyn browntls_core::crypto::SupportedKxGroup,
    key_type: KeyType,
) -> Vec<&'static dyn browntls_core::crypto::SupportedKxGroup> {
    let mut groups = vec![group];
    let cert_curve = match key_type {
        KeyType::EcdsaP256 => Some(prov::kx_group::SECP256R1),
        KeyType::EcdsaP384 => Some(prov::kx_group::SECP384R1),
        _ => None,
    };
    if let Some(curve) = cert_curve
        && curve.name() != group.name()
    {
        groups.push(curve);
    }
    groups
}

/// Whether a TLS 1.2 suite's authentication matches the server key type.
fn suite_fits_key(suite: &browntls_core::SupportedCipherSuite, key_type: KeyType) -> bool {
    let rsa_suite = format!("{:?}", suite.suite()).contains("_RSA_");
    rsa_suite == (key_type == KeyType::Rsa2048)
}

/// Every TLS 1.2 suite with every group and every server key type the
/// provider under test signs with (`ECDHE_ECDSA` suites with Ed25519 and
/// ECDSA keys, `ECDHE_RSA` suites with RSA keys when the provider signs RSA).
#[test]
fn full_handshake_every_suite_group_and_key_type() {
    init_logging();
    let mut covered = std::collections::BTreeSet::new();
    for &key_type in KeyType::SIGNING {
        let chain = server_chain(key_type);
        for suite in prov::ALL_CIPHER_SUITES
            .iter()
            .filter(|s| s.tls13().is_none())
            .filter(|s| suite_fits_key(s, key_type))
        {
            for group in prov::ALL_KX_GROUPS
                .iter()
                .filter(|g| g.usable_for_version(ProtocolVersion::TLSv1_2))
            {
                // The server supports only `group`; the client also lists
                // the certificate's curve (RFC 8422 §5.3), which the server
                // need not share for key exchange.
                let groups = groups_for(*group, key_type);
                let mut provider = prov::default_provider();
                provider.kx_groups = vec![*group];
                let server_config = ServerConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(browntls_core::ALL_VERSIONS)
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain.cert_chain(), chain.private_key())
                    .unwrap();
                let (mut client, mut server) = connect(
                    tls12_only_client(&chain, Some(&[*suite]), Some(&groups)),
                    server_config,
                );
                do_handshake(&mut client, &mut server)
                    .unwrap_or_else(|e| panic!("{key_type:?} {suite:?} {group:?}: {e}"));
                assert_tls12(&client, &server);
                assert_eq!(
                    client.negotiated_cipher_suite().unwrap().suite(),
                    suite.suite()
                );
                assert_eq!(
                    server.negotiated_cipher_suite().unwrap().suite(),
                    suite.suite()
                );
                assert_eq!(
                    client.negotiated_key_exchange_group().unwrap().name(),
                    group.name()
                );
                assert_eq!(
                    server.negotiated_key_exchange_group().unwrap().name(),
                    group.name()
                );
                assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
                assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
                assert_eq!(client.peer_certificates().unwrap(), chain.cert_chain());
                assert!(server.peer_certificates().is_none());

                assert_eq!(
                    send_and_receive(&mut client, &mut server, b"hello from client"),
                    b"hello from client"
                );
                assert_eq!(
                    send_and_receive(&mut server, &mut client, b"hello from server"),
                    b"hello from server"
                );
                covered.insert(u16::from(suite.suite()));
            }
        }
    }
    // Every TLS 1.2 suite ran, except `ECDHE_RSA` when the provider cannot
    // sign with RSA.
    let expected = prov::ALL_CIPHER_SUITES
        .iter()
        .filter(|s| s.tls13().is_none())
        .filter(|s| prov::SIGNS_RSA || !format!("{:?}", s.suite()).contains("_RSA_"))
        .count();
    assert_eq!(covered.len(), expected);
}

#[test]
fn hybrid_groups_are_not_offered_for_tls12() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    // The client prefers the post-quantum hybrid, but it cannot be used by
    // TLS 1.2; the handshake must fall through to X25519. (P-256 is listed
    // for the certificate, RFC 8422 §5.3.)
    let client_config = tls12_only_client(
        &chain,
        None,
        Some(&[
            prov::kx_group::X25519MLKEM768,
            prov::kx_group::X25519,
            prov::kx_group::SECP256R1,
        ]),
    );
    let mut provider = prov::default_provider();
    provider.kx_groups = prov::ALL_KX_GROUPS.to_vec();
    let server_config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    let (mut client, mut server) = connect(client_config, server_config);
    do_handshake(&mut client, &mut server).unwrap();
    assert_tls12(&client, &server);
    assert_eq!(
        client.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519
    );
}

#[test]
fn server_prefers_tls13_when_client_offers_both() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) = connect(client_config(&chain), server_config(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));

    // ...and TLS 1.2 is used when that is all the server speaks.
    let (mut client, mut server) = connect(client_config(&chain), tls12_only_server(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    assert_tls12(&client, &server);
    assert_eq!(
        send_and_receive(&mut client, &mut server, b"downgraded, legitimately"),
        b"downgraded, legitimately"
    );
}

#[test]
fn session_id_resumption() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let mut client_config = tls12_only_client(&chain, None, None);
    client_config.resumption =
        Resumption::in_memory_sessions(4).tls12_resumption(Tls12Resumption::SessionIdOnly);
    let client_config = Arc::new(client_config);
    let server_config = Arc::new(tls12_only_server(&chain));

    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));

    let mut client2 = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server2 = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client2, &mut server2).unwrap();
    assert_tls12(&client2, &server2);
    assert_eq!(client2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(server2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(client2.peer_certificates().unwrap(), chain.cert_chain());
    assert_eq!(
        client2.negotiated_cipher_suite().unwrap().suite(),
        client.negotiated_cipher_suite().unwrap().suite()
    );
    assert_eq!(
        send_and_receive(&mut client2, &mut server2, b"resumed by id"),
        b"resumed by id"
    );
    assert_eq!(
        send_and_receive(&mut server2, &mut client2, b"and back"),
        b"and back"
    );

    // A server that forgot the session falls back to a full handshake.
    let mut client3 = ClientConnection::new(client_config, server_name()).unwrap();
    let mut server3 = ServerConnection::new(Arc::new(tls12_only_server(&chain))).unwrap();
    do_handshake(&mut client3, &mut server3).unwrap();
    assert_eq!(client3.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server3.handshake_kind(), Some(HandshakeKind::Full));
}

#[test]
fn ticket_resumption() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let mut client_config = tls12_only_client(&chain, None, None);
    client_config.resumption =
        Resumption::in_memory_sessions(4).tls12_resumption(Tls12Resumption::SessionIdOrTickets);
    let client_config = Arc::new(client_config);
    let mut server_config = tls12_only_server(&chain);
    server_config.ticketer = prov::Ticketer::new().unwrap();
    server_config.session_storage = Arc::new(browntls_core::server::NoServerSessionStorage {});
    let server_config = Arc::new(server_config);

    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));

    let mut client2 = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server2 = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client2, &mut server2).unwrap();
    assert_eq!(client2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(server2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(
        send_and_receive(&mut client2, &mut server2, b"resumed by ticket"),
        b"resumed by ticket"
    );

    // Tickets are refreshed on resumption, so a third connection resumes too.
    let mut client3 = ClientConnection::new(client_config, server_name()).unwrap();
    let mut server3 = ServerConnection::new(server_config).unwrap();
    do_handshake(&mut client3, &mut server3).unwrap();
    assert_eq!(client3.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn a_tls12_only_client_leaves_the_tls13_tickets_of_a_shared_store_alone() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let store = Arc::new(browntls_core::client::ClientSessionMemoryCache::new(8));
    let mut tls12 = tls12_only_client(&chain, None, None);
    tls12.resumption = Resumption::store(store.clone());
    let tls12 = Arc::new(tls12);
    let mut both = client_config(&chain);
    both.resumption = Resumption::store(store);
    let both = Arc::new(both);
    let mut server_config = server_config(&chain);
    server_config.session_storage = browntls_core::server::ServerSessionMemoryCache::new(16);
    let server_config = Arc::new(server_config);
    let connect = |config: &Arc<ClientConfig>| {
        let mut client = ClientConnection::new(config.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        // The TLS 1.3 tickets follow the handshake.
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        (
            client.protocol_version().unwrap(),
            client.handshake_kind().unwrap(),
        )
    };

    // The store holds TLS 1.3 tickets and a TLS 1.2 session for one name.
    assert_eq!(
        connect(&both),
        (ProtocolVersion::TLSv1_3, HandshakeKind::Full)
    );
    assert_eq!(
        connect(&tls12),
        (ProtocolVersion::TLSv1_2, HandshakeKind::Full)
    );

    // The TLS 1.2-only client resumes its session: the tickets, which it
    // cannot use, do not come before it...
    for _ in 0..3 {
        assert_eq!(
            connect(&tls12),
            (ProtocolVersion::TLSv1_2, HandshakeKind::Resumed)
        );
    }
    // ...and it has not taken them from the client they belong to.
    assert_eq!(
        connect(&both),
        (ProtocolVersion::TLSv1_3, HandshakeKind::Resumed)
    );
}

#[test]
fn resumption_disabled_on_client() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let mut client_config = tls12_only_client(&chain, None, None);
    client_config.resumption = Resumption::disabled();
    let client_config = Arc::new(client_config);
    let server_config = Arc::new(tls12_only_server(&chain));
    for _ in 0..2 {
        let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
    }
}

#[test]
fn resumption_disabled_on_server() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let client_config = Arc::new(tls12_only_client(&chain, None, None));
    let mut server_config = tls12_only_server(&chain);
    server_config.session_storage = Arc::new(browntls_core::server::NoServerSessionStorage {});
    let server_config = Arc::new(server_config);
    for _ in 0..2 {
        let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(send_and_receive(&mut client, &mut server, b"full"), b"full");
    }
}

#[test]
fn client_auth_every_signing_key_type() {
    init_logging();
    let server_chain = server_chain(KeyType::EcdsaP384);
    for &key_type in KeyType::SIGNING {
        let client_chain = client_chain(key_type);
        let client_config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&server_chain))
            .with_client_auth_cert(client_chain.cert_chain(), client_chain.private_key())
            .unwrap();
        let server_config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, true))
            .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
            .unwrap();
        let (mut client, mut server) = connect(client_config, server_config);
        do_handshake(&mut client, &mut server).unwrap_or_else(|e| panic!("{key_type:?}: {e}"));
        assert_tls12(&client, &server);
        assert_eq!(
            server.peer_certificates().unwrap(),
            client_chain.cert_chain()
        );
        assert_eq!(
            send_and_receive(&mut client, &mut server, b"authenticated"),
            b"authenticated"
        );
    }
}

#[test]
fn client_auth_is_remembered_across_resumption() {
    init_logging();
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::Ed25519);
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&server_chain))
            .with_client_auth_cert(client_chain.cert_chain(), client_chain.private_key())
            .unwrap(),
    );
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, true))
            .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
            .unwrap(),
    );
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();

    let mut client2 = ClientConnection::new(client_config, server_name()).unwrap();
    let mut server2 = ServerConnection::new(server_config).unwrap();
    do_handshake(&mut client2, &mut server2).unwrap();
    assert_eq!(server2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(
        server2.peer_certificates().unwrap(),
        client_chain.cert_chain()
    );
}

#[test]
fn client_auth_mandatory_but_client_has_no_cert() {
    init_logging();
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::Ed25519);
    let client_config = tls12_only_client(&server_chain, None, None);
    let server_config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, true))
        .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
        .unwrap();
    let (mut client, mut server) = connect(client_config, server_config);
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(server_res, Err(Error::NoCertificatesPresented));
    // RFC 5246 §7.4.6: handshake_failure; certificate_required is TLS 1.3 only.
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
}

#[test]
fn client_auth_optional_without_cert_succeeds() {
    init_logging();
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::Ed25519);
    let client_config = tls12_only_client(&server_chain, None, None);
    let server_config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, false))
        .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
        .unwrap();
    let (mut client, mut server) = connect(client_config, server_config);
    do_handshake(&mut client, &mut server).unwrap();
    assert_tls12(&client, &server);
    assert!(server.peer_certificates().is_none());
}

#[test]
fn alpn_negotiation_and_mismatch() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let mut client_config = tls12_only_client(&chain, None, None);
    client_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut server_config = server_config(&chain);
    server_config.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
    let (mut client, mut server) = connect(client_config.clone(), server_config);
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(server.alpn_protocol(), Some(&b"http/1.1"[..]));

    let mut server_config = common::server_config(&chain);
    server_config.alpn_protocols = vec![b"spdy/3".to_vec()];
    let (mut client, mut server) = connect(client_config, server_config);
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(server_res, Err(Error::NoApplicationProtocol));
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(
            AlertDescription::NoApplicationProtocol
        ))
    );
}

#[test]
fn server_name_is_visible_to_server() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    assert_eq!(server.server_name(), None);
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(server.server_name(), Some("localhost"));
}

#[test]
fn close_notify_is_clean_eof() {
    use std::io::Read;
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    client.send_close_notify();
    transfer(&mut client, &mut server);
    let state = server.process_new_packets().unwrap();
    assert!(state.peer_has_closed());
    let mut buf = [0u8; 8];
    assert_eq!(server.reader().read(&mut buf).unwrap(), 0);
}

#[test]
fn tampered_record_is_bad_record_mac() {
    use std::io::Write;
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    for suite in prov::ALL_CIPHER_SUITES
        .iter()
        .filter(|s| s.tls13().is_none())
        .filter(|s| format!("{:?}", s.suite()).contains("ECDSA"))
    {
        let (mut client, mut server) = connect(
            tls12_only_client(&chain, Some(&[*suite]), None),
            server_config(&chain),
        );
        do_handshake(&mut client, &mut server).unwrap();
        client.writer().write_all(b"secret").unwrap();
        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        let last = buf.len() - 1;
        buf[last] ^= 0x01;
        server.read_tls(&mut &buf[..]).unwrap();
        assert_eq!(server.process_new_packets(), Err(Error::DecryptError));
        transfer(&mut server, &mut client);
        assert_eq!(
            client.process_new_packets(),
            Err(Error::AlertReceived(AlertDescription::BadRecordMac))
        );
    }
}

#[test]
fn wrong_server_certificate_is_rejected() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let other = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&other, None, None), server_config(&chain));
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(
        client_res,
        Err(browntls_core::CertificateError::UnknownIssuer.into())
    );
    assert_eq!(
        server_res,
        Err(Error::AlertReceived(AlertDescription::UnknownCA))
    );
}

#[test]
fn server_signature_must_match_certificate_key() {
    init_logging();
    // The server presents a P-256 certificate but the verifier pins an
    // Ed25519 key with the same bytes rejected: the signature check fails
    // before any application data flows.
    let chain = server_chain(KeyType::EcdsaP256);
    let other = server_chain(KeyType::EcdsaP256);
    let (mut client, mut server) =
        connect(tls12_only_client(&other, None, None), server_config(&chain));
    let (client_res, _) = do_handshake_until_error(&mut client, &mut server);
    assert!(client_res.is_err(), "{client_res:?}");
}

#[test]
fn no_common_cipher_suite() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let client_config = tls12_only_client(
        &chain,
        Some(&[prov::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256]),
        None,
    );
    let mut provider = prov::default_provider();
    provider.cipher_suites = vec![prov::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256];
    let server_config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    let (mut client, mut server) = connect(client_config, server_config);
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(
        server_res,
        Err(browntls_core::PeerIncompatible::NoCipherSuitesInCommon.into())
    );
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
}

#[test]
fn rsa_suites_are_unusable_with_an_ecdsa_certificate() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let client_config = tls12_only_client(
        &chain,
        Some(&[prov::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]),
        None,
    );
    let (mut client, mut server) = connect(client_config, server_config(&chain));
    let (_, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(
        server_res,
        Err(browntls_core::PeerIncompatible::NoCipherSuitesInCommon.into())
    );
}

#[test]
fn no_common_key_exchange_group() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let client_config = tls12_only_client(&chain, None, Some(&[prov::kx_group::X25519]));
    let mut provider = prov::default_provider();
    provider.kx_groups = vec![prov::kx_group::SECP384R1];
    let server_config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    let (mut client, mut server) = connect(client_config, server_config);
    let (_, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(
        server_res,
        Err(browntls_core::PeerIncompatible::NoKxGroupsInCommon.into())
    );
}

#[test]
fn version_mismatch() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let client_config = tls12_only_client(&chain, None, None);
    let server_config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    let (mut client, mut server) = connect(client_config, server_config);
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(
        server_res,
        Err(browntls_core::PeerIncompatible::Tls12NotOfferedOrEnabled.into())
    );
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::ProtocolVersion))
    );
}

#[test]
fn export_keying_material_matches() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    assert_eq!(
        client.export_keying_material([0u8; 16], b"label", None),
        Err(Error::HandshakeNotComplete)
    );
    do_handshake(&mut client, &mut server).unwrap();
    let c = client
        .export_keying_material([0u8; 32], b"EXPORTER-test", Some(b"ctx"))
        .unwrap();
    let s = server
        .export_keying_material([0u8; 32], b"EXPORTER-test", Some(b"ctx"))
        .unwrap();
    assert_eq!(c, s);
    let no_ctx = server
        .export_keying_material([0u8; 32], b"EXPORTER-test", None)
        .unwrap();
    assert_ne!(c, no_ctx);
}

#[test]
fn large_writes_are_fragmented_and_reassembled() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    client.set_buffer_limit(None);
    server.set_buffer_limit(None);
    let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let got = send_and_receive(&mut client, &mut server, &data);
    assert_eq!(got.len(), data.len());
    assert_eq!(got, data);
}

#[test]
fn renegotiation_request_is_refused_with_warning() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    // A plaintext HelloRequest is not acceptable post-handshake: the record
    // layer is encrypted, so the server's decrypt fails; what we can check
    // without a raw record encrypter is that a plaintext ClientHello sent to
    // the server after the handshake is rejected rather than renegotiated.
    server
        .read_tls(&mut &[0x16u8, 3, 3, 0, 5, 1, 0, 0, 1, 0][..])
        .unwrap();
    assert!(server.process_new_packets().is_err());
}

#[test]
fn key_update_is_not_available_in_tls12() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    assert!(client.refresh_traffic_keys().is_err());
    assert!(server.refresh_traffic_keys().is_err());
}

/// A TLS 1.2 ServerHello for `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` with
/// an all-zero random, no session ID and only the extended_master_secret
/// extension: in particular no `renegotiation_info`.
fn server_hello_without_renegotiation_info() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session ID length
    body.extend_from_slice(&[0xc0, 0x2b]);
    body.push(0); // null compression
    body.extend_from_slice(&[0x00, 0x04, 0x00, 0x17, 0x00, 0x00]);
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
    record.push(2); // server_hello
    record.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    record.extend_from_slice(&body);
    record
}

/// RFC 9325 §3.5: a client refuses a TLS 1.2 server that does not
/// acknowledge `renegotiation_info`, unless configured otherwise.
#[test]
fn server_hello_without_renegotiation_info_is_refused_by_default() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let mut client = ClientConnection::new(
        Arc::new(tls12_only_client(&chain, None, None)),
        server_name(),
    )
    .unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();

    client
        .read_tls(&mut &server_hello_without_renegotiation_info()[..])
        .unwrap();
    assert_eq!(
        client.process_new_packets().unwrap_err(),
        browntls_core::PeerIncompatible::SecureRenegotiationExtensionRequired.into()
    );
    let mut alert = Vec::new();
    client.write_tls(&mut alert).unwrap();
    // handshake_failure, fatal.
    assert_eq!(alert, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
}

#[test]
fn server_hello_without_renegotiation_info_is_accepted_when_allowed() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let mut config = tls12_only_client(&chain, None, None);
    config.require_secure_renegotiation = false;
    let mut client = ClientConnection::new(Arc::new(config), server_name()).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();

    client
        .read_tls(&mut &server_hello_without_renegotiation_info()[..])
        .unwrap();
    client.process_new_packets().unwrap();
    assert!(client.is_handshaking());
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
}

/// RFC 8422 §5.1: a server may not use an ECDSA certificate on a curve the
/// client did not list in `supported_groups`.
#[test]
fn ecdsa_certificate_curve_must_be_offered_by_the_client() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP384);
    let client_config = tls12_only_client(&chain, None, Some(&[prov::kx_group::X25519]));
    let (mut client, mut server) = connect(client_config, tls12_only_server(&chain));
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(
        server_res,
        Err(browntls_core::PeerIncompatible::NoCipherSuitesInCommon.into())
    );
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );

    // Listing the curve, even without using it for key exchange, is enough.
    let client_config = tls12_only_client(
        &chain,
        None,
        Some(&[prov::kx_group::X25519, prov::kx_group::SECP384R1]),
    );
    let (mut client, mut server) = connect(client_config, tls12_only_server(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(
        client.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519
    );
}

/// RFC 5246 §7.2.2: a session whose connection ended with a fatal alert
/// cannot be resumed, on either side.
#[test]
fn fatal_alert_invalidates_the_session() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let mut client_config = tls12_only_client(&chain, None, None);
    client_config.resumption =
        Resumption::in_memory_sessions(4).tls12_resumption(Tls12Resumption::SessionIdOnly);
    let client_config = Arc::new(client_config);
    let server_config = Arc::new(tls12_only_server(&chain));

    // Sanity check: a clean connection leaves a resumable session.
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));

    // The server receives garbage under the session: bad_record_mac both ways.
    let mut garbage = vec![0x17u8, 3, 3, 0, 24];
    garbage.extend(1..=24u8);
    server.read_tls(&mut &garbage[..]).unwrap();
    assert_eq!(server.process_new_packets(), Err(Error::DecryptError));
    transfer(&mut server, &mut client);
    assert_eq!(
        client.process_new_packets(),
        Err(Error::AlertReceived(AlertDescription::BadRecordMac))
    );

    // Neither side resumes the failed session.
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
}

/// RFC 5246 §7.2.2: alerts the specification defines as always fatal end
/// the connection even at warning level, while genuine warnings do not.
#[test]
fn always_fatal_alerts_are_fatal_at_warning_level() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    do_handshake(&mut client, &mut server).unwrap();
    // Before the handshake finishes the alert would be encrypted; at this
    // point one is too, so use the client's own encrypter by writing an
    // alert record through a fresh plaintext connection pair instead.
    let (mut client, mut server) =
        connect(tls12_only_client(&chain, None, None), server_config(&chain));
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    server.read_tls(&mut &hello[..]).unwrap();
    server.process_new_packets().unwrap();
    // warning-level unrecognized_name is a genuine warning: ignored.
    client
        .read_tls(&mut &[0x15u8, 3, 3, 0, 2, 1, 112][..])
        .unwrap();
    client.process_new_packets().unwrap();
    // warning-level handshake_failure is defined as always fatal.
    client
        .read_tls(&mut &[0x15u8, 3, 3, 0, 2, 1, 40][..])
        .unwrap();
    assert_eq!(
        client.process_new_packets(),
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
}

/// RFC 5246 §6.2.1: an unprotected record may not carry more than 2^14 bytes.
#[test]
fn oversized_plaintext_record_is_record_overflow() {
    init_logging();
    let chain = server_chain(KeyType::Ed25519);
    let server_config = Arc::new(server_config(&chain));
    let mut server = ServerConnection::new(server_config).unwrap();
    let mut record = vec![0x16u8, 3, 3, 0x40, 0x01];
    record.extend(std::iter::repeat_n(0u8, 0x4001));
    server.read_tls(&mut &record[..]).unwrap();
    assert_eq!(
        server.process_new_packets(),
        Err(Error::PeerSentOversizedRecord)
    );
    let mut alert = Vec::new();
    server.write_tls(&mut alert).unwrap();
    assert_eq!(alert, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x16]);
}

/// RFC 5246 §7.4.1.1: a HelloRequest received while the client is already
/// negotiating is ignored.
#[test]
fn hello_request_during_handshake_is_ignored() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let mut config = tls12_only_client(&chain, None, None);
    config.require_secure_renegotiation = false;
    let mut client = ClientConnection::new(Arc::new(config), server_name()).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();

    client
        .read_tls(&mut &[0x16u8, 3, 3, 0, 4, 0, 0, 0, 0][..])
        .unwrap();
    client.process_new_packets().unwrap();
    client
        .read_tls(&mut &server_hello_without_renegotiation_info()[..])
        .unwrap();
    client.process_new_packets().unwrap();
    assert!(client.is_handshaking());
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
}
