// Shared cases, included by `tests/dtls.rs` (RustCrypto provider) and
// `tests/dtls_native.rs` (native provider) after `cases/dtls.rs`,
// `cases/dtls_early_data.rs` and `cases/dtls_post_handshake_auth.rs`,
// whose helpers they use.
//
// Post-handshake client authentication over DTLS 1.3 (RFC 9147 §5.8.4) on
// a resumed connection and after accepted 0-RTT data (§5.6).

#[test]
fn dtls_post_handshake_auth_after_resumption() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let client = pha_dtls_client(&server_chain, &client_chain);
    let server = pha_dtls_server(&server_chain, &client_chain);

    // The first connection authenticates the client after its handshake.
    let mut first = Pair::new(&client, &server);
    let mut sim = Sim::perfect();
    first.handshake(&mut sim).unwrap();
    assert!(first.client.tls13_tickets_received() > 0);
    first.server.request_client_auth().unwrap();
    first.run(&mut sim, settled).unwrap();
    assert_authenticated(&first, &client_chain, 1);

    // The tickets came with the handshake, before the authentication:
    // the resumed connection has no client certificate until it asks.
    let mut pair = Pair::new(&client, &server);
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    assert_dtls13(&pair);
    assert_eq!(pair.server.handshake_kind(), Some(HandshakeKind::Resumed));
    assert!(pair.server.post_handshake_auth_offered());
    assert!(pair.server.peer_certificates().is_none());
    assert_eq!(pair.server.post_handshake_auth_status(), None);

    pair.server.request_client_auth().unwrap();
    pair.run(&mut sim, settled).unwrap();
    assert_authenticated(&pair, &client_chain, 1);
    pair.exchange(&mut sim, "resumed and authenticated");
}

/// A client allowing 0-RTT that offers post-handshake authentication with
/// `client_chain`, and a server with single-use tickets allowing 0-RTT
/// that defers client authentication.
fn pha_early_configs(client_chain: &Chain) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let chain = server_chain(KeyType::Ed25519);
    let mut x25519 = prov::default_provider();
    x25519.kx_groups = vec![prov::kx_group::X25519];
    let mut client = ClientConfig::builder_with_provider(Arc::new(x25519))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_client_auth_cert(client_chain.cert_chain(), client_chain.private_key())
        .unwrap();
    client.enable_early_data = true;
    client.enable_post_handshake_auth = true;
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_client_cert_verifier(PinnedClientVerifier::new(client_chain, true))
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    server.max_early_data_size = EARLY_LIMIT;
    server.request_client_auth_after_handshake = true;
    (Arc::new(client), Arc::new(server))
}

#[test]
fn dtls_post_handshake_auth_after_accepted_early_data() {
    let client_chain = client_chain(KeyType::EcdsaP256);
    let (client, server) = pha_early_configs(&client_chain);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"early, unauthenticated"]);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    );
    let mut sim = Sim::perfect();
    run_early(&mut sim, &mut conn, &mut srv, datagrams);
    assert!(conn.is_early_data_accepted() && srv.conn.skipped_cookie_exchange());
    assert_eq!(srv.early, [b"early, unauthenticated".to_vec()]);

    let mut pair = Pair {
        client: conn,
        server: srv.conn,
    };
    assert_eq!(pair.server.handshake_kind(), Some(HandshakeKind::Resumed));
    assert!(pair.server.post_handshake_auth_offered());
    assert!(pair.server.peer_certificates().is_none());
    pair.server.request_client_auth().unwrap();
    pair.run(&mut sim, settled).unwrap();
    assert_authenticated(&pair, &client_chain, 1);
    pair.exchange(&mut sim, "authenticated after early data");
}
