// Cases included by `cases/external_psk.rs`: a server that needs a PSK
// answers an identity it does not know as a known one with a wrong key
// (RFC 9846 §6.2), unless `reveal_unknown_psk_identities` is set.

/// How a failed handshake ends for the client (the server fails too).
fn client_failure(client: ClientConfig, server: ServerConfig) -> (Error, Option<HandshakeKind>) {
    let (mut client, mut server) = connect(client, server);
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert!(server_res.is_err());
    assert!(client.external_psk_identity().is_none());
    assert!(server.external_psk_identity().is_none());
    (client_res.unwrap_err(), client.handshake_kind())
}

fn stranger() -> ExternalPsk {
    psk(b"stranger", HashAlgorithm::SHA256)
}

fn wrong_key() -> ExternalPsk {
    ExternalPsk::new(b"client-1".to_vec(), vec![7; 32], HashAlgorithm::SHA256).unwrap()
}

/// The servers that need a PSK: without a certificate, and with one under
/// `require_external_psk` or `require_cert_with_extern_psk`.
fn psk_needing_servers(chain: &Chain) -> Vec<(&'static str, ServerConfig)> {
    let known = || vec![psk(b"client-1", HashAlgorithm::SHA256)];
    let mut required = cert_and_psk_server(chain, known());
    required.require_external_psk = true;
    let mut strict = cert_and_psk_server(chain, known());
    strict.require_cert_with_extern_psk = true;
    vec![
        ("psk only", psk_only_server(known())),
        ("require_external_psk", required),
        ("require_cert_with_extern_psk", strict),
    ]
}

/// With or without an RFC 9973 offer, an unknown identity and a wrong key
/// end alike: `decrypt_error`, or `illegal_parameter` (the RFC 9973 alert
/// of a wrong binder).
#[test]
fn unknown_identities_look_like_wrong_keys() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for (name, server) in psk_needing_servers(&chain) {
        for rfc9973 in [false, true] {
            if !rfc9973 && server.require_cert_with_extern_psk {
                continue;
            }
            let client = |key: ExternalPsk| {
                let mut config = client_with(&chain, vec![key]);
                config.cert_with_extern_psk = rfc9973;
                config
            };
            let unknown = client_failure(client(stranger()), server.clone());
            let wrong = client_failure(client(wrong_key()), server.clone());
            assert_eq!(unknown, wrong, "{name} rfc9973={rfc9973}");
            let alert = match rfc9973 {
                true => AlertDescription::IllegalParameter,
                false => AlertDescription::DecryptError,
            };
            assert_eq!(
                unknown.0,
                Error::AlertReceived(alert),
                "{name} rfc9973={rfc9973}"
            );
        }
    }
}

/// A HelloRetryRequest names a suite chosen to suit the first offered PSK
/// the server knows; the server checks that PSK's binder before sending
/// one, and refuses an unknown identity then too, so the retry tells
/// nothing. A client that holds the key still gets the retry.
#[test]
fn a_hello_retry_request_tells_nothing() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    // The client's share is in a group the server does not take, and it
    // prefers a SHA-384 suite the SHA-256 PSK cannot be used with.
    let client_provider = tls13_provider(
        Some(&[
            prov::cipher_suite::TLS13_AES_256_GCM_SHA384,
            prov::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ]),
        Some(&[prov::kx_group::X25519, prov::kx_group::SECP256R1]),
    );
    let server_provider = tls13_provider(None, Some(&[prov::kx_group::SECP256R1]));
    let server = || {
        psk_only_server_with_provider(
            vec![psk(b"client-1", HashAlgorithm::SHA256)],
            server_provider.clone(),
        )
    };
    let client = |key| client_with_provider(&chain, vec![key], client_provider.clone());
    let unknown = client_failure(client(stranger()), server());
    let wrong = client_failure(client(wrong_key()), server());
    assert_eq!(unknown, wrong);
    assert_eq!(
        unknown.0,
        Error::AlertReceived(AlertDescription::DecryptError)
    );
    assert_eq!(unknown.1, None);

    let (mut c, mut s) = connect(client(psk(b"client-1", HashAlgorithm::SHA256)), server());
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(s.external_psk_identity(), Some(&b"client-1"[..]));

    // Revealing, the server answers with the retry first.
    let mut revealing = server();
    revealing.reveal_unknown_psk_identities = true;
    let (error, kind) = client_failure(client(wrong_key()), revealing);
    assert_eq!(error, Error::AlertReceived(AlertDescription::DecryptError));
    assert_eq!(kind, Some(HandshakeKind::FullWithHelloRetryRequest));
}

/// A certificate client that offers only a ticket of an earlier
/// certificate handshake is refused by a server requiring an external PSK
/// with the same alert: the server cannot tell such a ticket from an
/// unknown identity.
#[test]
fn a_ticket_alone_gets_the_hidden_alert() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let client = Arc::new(client_config(&chain));
    let ticketer = prov::Ticketer::new().unwrap();
    let mut plain = cert_and_psk_server(&chain, vec![psk(b"k", HashAlgorithm::SHA256)]);
    plain.ticketer = ticketer.clone();
    let (mut c, mut s) = (
        ClientConnection::new(client.clone(), server_name()).unwrap(),
        ServerConnection::new(Arc::new(plain.clone())).unwrap(),
    );
    do_handshake(&mut c, &mut s).unwrap();
    take_tickets(&mut c, &mut s);
    let mut required = plain;
    required.require_external_psk = true;
    let mut c = ClientConnection::new(client, server_name()).unwrap();
    let mut s = ServerConnection::new(Arc::new(required)).unwrap();
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        server_res.unwrap_err(),
        Error::PeerIncompatible(PeerIncompatible::ExternalPskRequired)
    );
    assert_eq!(
        client_res.unwrap_err(),
        Error::AlertReceived(AlertDescription::DecryptError)
    );
}

/// Providers that force a HelloRetryRequest: the client's share is in a
/// group the server does not take. `server_suites` narrows the server's.
fn retry_providers(
    server_suites: Option<&[browntls_core::SupportedCipherSuite]>,
) -> (
    Arc<browntls_core::crypto::CryptoProvider>,
    Arc<browntls_core::crypto::CryptoProvider>,
) {
    (
        tls13_provider(
            Some(&[
                prov::cipher_suite::TLS13_AES_256_GCM_SHA384,
                prov::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ]),
            Some(&[prov::kx_group::X25519, prov::kx_group::SECP256R1]),
        ),
        tls13_provider(server_suites, Some(&[prov::kx_group::SECP256R1])),
    )
}

/// More binders than identities is refused before any retry, whether or
/// not the identity is known.
#[test]
fn mismatched_binders_are_refused_before_the_retry() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_provider, server_provider) = retry_providers(None);
    let server = Arc::new(psk_only_server_with_provider(
        vec![psk(b"client-1", HashAlgorithm::SHA256)],
        server_provider,
    ));
    let mut alerts = Vec::new();
    for key in [stranger(), wrong_key()] {
        let config = client_with_provider(&chain, vec![key], client_provider.clone());
        let mut client = ClientConnection::new(Arc::new(config), server_name()).unwrap();
        let mut hello = hello_wire::take_flight(&mut client);
        let (_, mut body) = hello_wire::hello_extensions(&hello, true)
            .into_iter()
            .find(|(typ, _)| *typ == 0x0029)
            .unwrap();
        // One more 32-byte binder, and the binders list's length.
        let binders_at = 2 + usize::from(u16::from_be_bytes([body[0], body[1]]));
        let binders_len = u16::from_be_bytes([body[binders_at], body[binders_at + 1]]) + 33;
        body[binders_at..binders_at + 2].copy_from_slice(&binders_len.to_be_bytes());
        body.push(32);
        body.extend_from_slice(&[0; 32]);
        assert!(hello_wire::remove_hello_extension(&mut hello, true, 0x0029));
        hello_wire::add_hello_extension(&mut hello, true, 0x0029, &body);
        let mut server = ServerConnection::new(server.clone()).unwrap();
        hello_wire::give(&mut server, &hello);
        assert!(server.process_new_packets().is_err());
        let reply = hello_wire::take_flight(&mut server);
        alerts.push(hello_wire::fatal_alert(&reply));
    }
    assert_eq!(alerts[0], alerts[1]);
    assert_eq!(
        alerts[0],
        Some(u8::from(AlertDescription::IllegalParameter))
    );
}

/// A ticket the server recognises but will not resume, offered before a
/// guessed identity, does not open the way to a retry that names a suite
/// chosen for the guess.
#[test]
fn a_ticket_does_not_let_a_guess_through_the_retry() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_provider, server_provider) = retry_providers(None);
    let ticketer = prov::Ticketer::new().unwrap();
    // The certificate server takes the client's share, so that the client
    // remembers no other group for the next handshake.
    let builder = |provider| {
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap()
    };
    let mut plain = builder(tls13_provider(None, None));
    plain.ticketer = ticketer.clone();
    let mut required = builder(server_provider);
    required.ticketer = ticketer;
    required.external_psks = Some(Arc::new(vec![Arc::new(psk(
        b"client-1",
        HashAlgorithm::SHA256,
    ))]));
    required.require_external_psk = true;
    let outcome = |guess: ExternalPsk| {
        let client = Arc::new(client_with_provider(
            &chain,
            vec![guess],
            client_provider.clone(),
        ));
        // A certificate handshake (the guess goes unused), for a ticket.
        let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
        let mut s = ServerConnection::new(Arc::new(plain.clone())).unwrap();
        do_handshake(&mut c, &mut s).unwrap();
        take_tickets(&mut c, &mut s);
        let mut c = ClientConnection::new(client, server_name()).unwrap();
        let mut s = ServerConnection::new(Arc::new(required.clone())).unwrap();
        let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
        assert!(server_res.is_err());
        let suite = c.negotiated_cipher_suite().map(|s| s.suite());
        (client_res.unwrap_err(), c.handshake_kind(), suite)
    };
    let unknown = outcome(stranger());
    assert_eq!(unknown, outcome(wrong_key()));
    assert_eq!(
        unknown,
        (
            Error::AlertReceived(AlertDescription::DecryptError),
            None,
            None
        )
    );
}

/// Before the retry the server passes over an imported key it cannot use
/// (no suite of its provider has the key's hash) as it does after it, and
/// selects the next one.
#[test]
fn a_retry_still_selects_past_an_unusable_imported_key() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_provider, server_provider) =
        retry_providers(Some(&[prov::cipher_suite::TLS13_AES_128_GCM_SHA256]));
    let keys = || {
        vec![
            psk(b"a", HashAlgorithm::SHA384)
                .imported(b"ctx".to_vec())
                .unwrap(),
            psk(b"b", HashAlgorithm::SHA256),
        ]
    };
    let (mut client, mut server) = connect(
        client_with_provider(&chain, keys(), client_provider),
        psk_only_server_with_provider(keys(), server_provider),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(server.external_psk_identity(), Some(&b"b"[..]));
}

/// Selection before the retry only looks at a ticket in the session cache:
/// the ticket still resumes after the HelloRetryRequest.
#[test]
fn a_cached_ticket_resumes_across_the_retry() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_provider, server_provider) = retry_providers(None);
    let cache = browntls_core::server::ServerSessionMemoryCache::new(16);
    let server = |provider| {
        let mut config =
            psk_only_server_with_provider(vec![psk(b"client-1", HashAlgorithm::SHA256)], provider);
        config.session_storage = cache.clone();
        Arc::new(config)
    };
    let client = Arc::new(client_with_provider(
        &chain,
        vec![psk(b"client-1", HashAlgorithm::SHA256)],
        client_provider,
    ));
    // The first server takes the client's share, so that the client
    // remembers no other group.
    let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
    let mut s = ServerConnection::new(server(tls13_provider(None, None))).unwrap();
    do_handshake(&mut c, &mut s).unwrap();
    take_tickets(&mut c, &mut s);
    let mut c = ClientConnection::new(client, server_name()).unwrap();
    let mut s = ServerConnection::new(server(server_provider)).unwrap();
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(s.external_psk_identity(), Some(&b"client-1"[..]));
}
