// Cases included by `cases/external_psk.rs`, which holds the imports and the
// shared helpers: tickets and resumption next to external PSKs, and 0-RTT
// data with an external PSK.

// ----------------------------------------------- tickets next to external PSKs

#[test]
fn ticket_and_external_psk_offered_together() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let client_config = Arc::new(client_with(
        &chain,
        vec![psk(b"client-1", HashAlgorithm::SHA256)],
    ));
    let server_config = Arc::new(psk_only_server(vec![psk(
        b"client-1",
        HashAlgorithm::SHA256,
    )]));

    // First connection: external PSK, then a ticket.
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    assert!(client.tls13_tickets_received() > 0);

    // Second connection: the ticket comes first and is taken.
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
    // The ticket came from an external-PSK session and carries its identity.
    assert_eq!(client.external_psk_identity(), Some(&b"client-1"[..]));
    assert_eq!(server.external_psk_identity(), Some(&b"client-1"[..]));
    exchange_data(&mut client, &mut server);

    // Third: a server that does not know the ticket takes the external PSK,
    // the second identity offered.
    transfer(&mut server, &mut client);
    client.process_new_packets().unwrap();
    let mut client = ClientConnection::new(client_config, server_name()).unwrap();
    let mut server = ServerConnection::new(Arc::new(psk_only_server(vec![psk(
        b"client-1",
        HashAlgorithm::SHA256,
    )])))
    .unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(client.external_psk_identity(), Some(&b"client-1"[..]));
    assert_eq!(server.external_psk_identity(), Some(&b"client-1"[..]));
    exchange_data(&mut client, &mut server);
}

// ------------------------------------------------------------------ 0-RTT

fn early_psk() -> ExternalPsk {
    psk(b"early", HashAlgorithm::SHA256)
        .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
        .with_early_data(1024)
}

type ReplayDecision = browntls_core::psk::ExternalPskReplayDecision;
type ReplayKey = browntls_core::psk::ExternalPskReplayKey;

#[derive(Debug, Default)]
struct ReplayFixture {
    seen: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl browntls_core::psk::ExternalPskReplayPolicy for ReplayFixture {
    fn check_and_mark(
        &self,
        key: &ReplayKey,
        _expiry: browntls_core::pki_types::UnixTime,
    ) -> ReplayDecision {
        self.mark(key.as_ref())
    }
}

impl ReplayFixture {
    fn mark(&self, key: &[u8]) -> ReplayDecision {
        use browntls_core::psk::ExternalPskReplayDecision::*;
        let mut seen = self.seen.lock().unwrap();
        if seen.iter().any(|entry| entry == key) {
            return Duplicate;
        }
        if seen.len() == 8 {
            return Unavailable;
        }
        seen.push(key.to_vec());
        FirstUse
    }
}

#[test]
fn shared_replay_fixture_commits_only_one_concurrent_first_use() {
    let store = ReplayFixture::default();
    let gate = std::sync::Barrier::new(2);
    let decisions = std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            gate.wait();
            store.mark(&[42; 32])
        });
        gate.wait();
        [store.mark(&[42; 32]), first.join().unwrap()]
    });
    assert!(decisions.contains(&ReplayDecision::FirstUse));
    assert!(decisions.contains(&ReplayDecision::Duplicate));
}

#[derive(Debug)]
struct DeclineReplay(ReplayDecision);

impl browntls_core::psk::ExternalPskReplayPolicy for DeclineReplay {
    fn check_and_mark(
        &self,
        _key: &ReplayKey,
        _expiry: browntls_core::pki_types::UnixTime,
    ) -> ReplayDecision {
        self.0
    }
}

fn replay_expiry() -> browntls_core::pki_types::UnixTime {
    browntls_core::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(u64::MAX))
}

#[test]
fn early_data_with_an_external_psk_when_allowed() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let configured_psk = || early_psk().with_early_data_record_size_limit(64).unwrap();
    let mut client_config = client_with(&chain, vec![configured_psk()]);
    client_config.enable_early_data = true;
    let replay = Arc::new(ReplayFixture::default());
    let mut server_config = psk_only_server(vec![
        configured_psk().with_early_data_expiry(replay_expiry()),
    ]);
    server_config.record_size_limit = Some(256);
    server_config.external_psk_replay_policy = Some(replay.clone());
    let (mut client, mut server) = connect(client_config, server_config);
    let request = [b'a'; 512];
    {
        let mut early = client.early_data().expect("PSK allows early data");
        assert_eq!(early.bytes_left(), 1024);
        early.write_all(&request).unwrap();
    }
    do_handshake(&mut client, &mut server).unwrap();
    assert!(client.is_early_data_accepted());
    let mut got = Vec::new();
    server
        .early_data()
        .expect("server accepted early data")
        .read_to_end(&mut got)
        .unwrap();
    assert_eq!(got, request);
    assert_eq!(replay.seen.lock().unwrap().len(), 1);
    exchange_data(&mut client, &mut server);
}

#[test]
fn early_data_with_an_external_psk_is_off_by_default() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);

    // Client side: no early data unless the PSK allows it.
    let mut client_config = client_with(
        &chain,
        vec![
            psk(b"early", HashAlgorithm::SHA256)
                .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
        ],
    );
    client_config.enable_early_data = true;
    let mut client = ClientConnection::new(Arc::new(client_config), server_name()).unwrap();
    assert!(client.early_data().is_none());

    // Without a provisioned suite, neither.
    let mut client_config = client_with(
        &chain,
        vec![psk(b"early", HashAlgorithm::SHA256).with_early_data(1024)],
    );
    client_config.enable_early_data = true;
    let mut client = ClientConnection::new(Arc::new(client_config), server_name()).unwrap();
    assert!(client.early_data().is_none());

    // Server side: a server whose PSK does not allow it rejects the data
    // and the handshake still completes.
    let mut client_config = client_with(&chain, vec![early_psk()]);
    client_config.enable_early_data = true;
    let (mut client, mut server) = connect(
        client_config,
        psk_only_server(vec![
            psk(b"early", HashAlgorithm::SHA256)
                .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
        ]),
    );
    client
        .early_data()
        .unwrap()
        .write_all(b"GET /idempotent")
        .unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert!(!client.is_early_data_accepted());
    assert!(server.early_data().is_none());
    assert_eq!(server.external_psk_identity(), Some(&b"early"[..]));
    exchange_data(&mut client, &mut server);
}

/// The early data went out under the ticket, the first PSK offered. A
/// server that takes the second one refuses it, and the client's early
/// exporter goes with it.
#[test]
fn selecting_the_second_psk_withdraws_early_data() {
    let chain = server_chain(KeyType::EcdsaP256);
    let external = || psk(b"client-1", HashAlgorithm::SHA256);
    let mut client_config = client_with(&chain, vec![external()]);
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);
    let mut server_config = psk_only_server(vec![external()]);
    server_config.max_early_data_size = 1024;
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    take_tickets(&mut client, &mut server);

    let export = |client: &ClientConnection| {
        client.export_early_keying_material([0u8; 32], b"EXPORTER-early-test", None)
    };
    let mut client = ClientConnection::new(client_config, server_name()).unwrap();
    client.early_data().unwrap().write_all(b"early").unwrap();
    assert!(export(&client).is_ok());
    // Same PSK, but not the first server's session cache.
    let mut server = ServerConnection::new(Arc::new(psk_only_server(vec![external()]))).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(client.external_psk_identity(), Some(&b"client-1"[..]));
    assert!(!client.is_early_data_accepted());
    assert!(server.early_data().is_none());
    assert!(export(&client).is_err());
    exchange_data(&mut client, &mut server);
}

#[test]
fn external_psk_early_data_requires_a_live_cutoff_and_committed_mark() {
    use browntls_core::pki_types::UnixTime;
    use browntls_core::psk::ExternalPskReplayPolicy;

    let chain = server_chain(KeyType::EcdsaP256);
    let past = UnixTime::since_unix_epoch(std::time::Duration::ZERO);
    type PolicyCase = (Option<UnixTime>, Option<Arc<dyn ExternalPskReplayPolicy>>);
    let cases: [PolicyCase; 5] = [
        (Some(replay_expiry()), None),
        (
            None,
            Some(Arc::new(DeclineReplay(ReplayDecision::FirstUse))),
        ),
        (
            Some(past),
            Some(Arc::new(DeclineReplay(ReplayDecision::FirstUse))),
        ),
        (
            Some(replay_expiry()),
            Some(Arc::new(DeclineReplay(ReplayDecision::Duplicate))),
        ),
        (
            Some(replay_expiry()),
            Some(Arc::new(DeclineReplay(ReplayDecision::Unavailable))),
        ),
    ];
    for (expiry, policy) in cases {
        let mut client_config = client_with(&chain, vec![early_psk()]);
        client_config.enable_early_data = true;
        let psk = match expiry {
            Some(expiry) => early_psk().with_early_data_expiry(expiry),
            None => early_psk(),
        };
        let mut server_config = psk_only_server(vec![psk]);
        server_config.external_psk_replay_policy = policy;
        let (mut client, mut server) = connect(client_config, server_config);
        client.early_data().unwrap().write_all(b"early").unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        assert!(!client.is_early_data_accepted());
        assert!(server.early_data().is_none());
        assert_eq!(server.external_psk_identity(), Some(&b"early"[..]));
        exchange_data(&mut client, &mut server);
    }
}

// ------------------------------------------------------------- resumption

/// The resumption key schedule continues with the negotiated suite, not
/// the ticket's: RFC 9846 §4.3.11 lets the server pick any suite with the
/// ticket's hash.
#[test]
fn resumption_with_another_suite_of_the_same_hash() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let cache: Arc<dyn browntls_core::server::StoresServerSessions> =
        browntls_core::server::ServerSessionMemoryCache::new(8);
    // A server that prefers `suite` over the other one.
    let server = |suite: browntls_core::SupportedCipherSuite| {
        let suites: Vec<_> = [
            prov::cipher_suite::TLS13_AES_128_GCM_SHA256,
            prov::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ]
        .into_iter()
        .filter(|s| *s != suite)
        .collect();
        let mut config = ServerConfig::builder_with_provider(tls13_provider(
            Some(&[&[suite], &suites[..]].concat()),
            None,
        ))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
        config.session_storage = cache.clone();
        config.ignore_client_order = true;
        Arc::new(config)
    };
    let client_config = Arc::new(client_with_provider(
        &chain,
        Vec::new(),
        tls13_provider(
            Some(&[
                prov::cipher_suite::TLS13_AES_128_GCM_SHA256,
                prov::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ]),
            None,
        ),
    ));

    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut first =
        ServerConnection::new(server(prov::cipher_suite::TLS13_AES_128_GCM_SHA256)).unwrap();
    do_handshake(&mut client, &mut first).unwrap();
    transfer(&mut first, &mut client);
    client.process_new_packets().unwrap();
    assert!(client.tls13_tickets_received() > 0);

    let mut client = ClientConnection::new(client_config, server_name()).unwrap();
    let mut second =
        ServerConnection::new(server(prov::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256)).unwrap();
    do_handshake(&mut client, &mut second).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(
        suite_of(&client),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
    exchange_data(&mut client, &mut second);
}

// ------------------------------------------- tickets of external-PSK sessions

#[test]
fn tickets_of_external_psk_sessions_keep_the_psk() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let cache: Arc<dyn browntls_core::server::StoresServerSessions> =
        browntls_core::server::ServerSessionMemoryCache::new(16);
    let server = |psks: Vec<ExternalPsk>, require: bool| {
        let mut config = cert_and_psk_server(&chain, psks);
        config.session_storage = cache.clone();
        config.require_external_psk = require;
        Arc::new(config)
    };
    let mut client_config = client_with(&chain, vec![psk(b"k", HashAlgorithm::SHA256)]);
    client_config.require_external_psk = true;
    let client_config = Arc::new(client_config);

    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut first =
        ServerConnection::new(server(vec![psk(b"k", HashAlgorithm::SHA256)], false)).unwrap();
    do_handshake(&mut client, &mut first).unwrap();
    take_tickets(&mut client, &mut first);

    // Resuming reports the identity, and satisfies `require_external_psk`
    // on both sides.
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut second =
        ServerConnection::new(server(vec![psk(b"k", HashAlgorithm::SHA256)], true)).unwrap();
    do_handshake(&mut client, &mut second).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(second.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(client.external_psk_identity(), Some(&b"k"[..]));
    assert_eq!(second.external_psk_identity(), Some(&b"k"[..]));
    assert!(client.peer_certificates().is_none());
    exchange_data(&mut client, &mut second);
    // Tickets issued on a resumed session carry the PSK forward.
    take_tickets(&mut client, &mut second);

    // A server whose resolver no longer has the key does not resume the
    // session (nor select the key): a certificate handshake follows.
    let mut client_config = (*client_config).clone();
    client_config.require_external_psk = false;
    let mut client = ClientConnection::new(Arc::new(client_config), server_name()).unwrap();
    let mut third = ServerConnection::new(server(Vec::new(), false)).unwrap();
    do_handshake(&mut client, &mut third).unwrap();
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(third.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(client.external_psk_identity(), None);
    assert_eq!(third.external_psk_identity(), None);
    assert_eq!(client.peer_certificates().unwrap(), chain.cert_chain());
}

#[derive(Clone, Copy, Debug)]
enum PskRotation {
    Key,
    Generation,
    ImportedKey,
}

fn rotating_psk(rotation: PskRotation, after: bool) -> ExternalPsk {
    let key = match rotation {
        PskRotation::Key | PskRotation::ImportedKey if after => 0x43,
        _ => 0x42,
    };
    let psk = ExternalPsk::new(b"rotating".to_vec(), vec![key; 32], HashAlgorithm::SHA256).unwrap();
    match rotation {
        PskRotation::Generation => psk
            .with_key_generation(if after { b"two" } else { b"one" }.to_vec())
            .unwrap(),
        PskRotation::ImportedKey => psk.imported(b"application".to_vec()).unwrap(),
        PskRotation::Key => psk,
    }
}

#[test]
fn rotation_invalidates_external_psk_tickets() {
    init_logging();
    for stateless in [false, true] {
        for rotation in [
            PskRotation::Key,
            PskRotation::Generation,
            PskRotation::ImportedKey,
        ] {
            let chain = server_chain(KeyType::EcdsaP256);
            let cache: Arc<dyn browntls_core::server::StoresServerSessions> =
                browntls_core::server::ServerSessionMemoryCache::new(16);
            let ticketer = prov::Ticketer::new().unwrap();
            let server = |psk: ExternalPsk| {
                let mut config = psk_only_server(vec![psk]);
                config.require_external_psk = true;
                if stateless {
                    config.ticketer = ticketer.clone();
                    config.session_storage =
                        Arc::new(browntls_core::server::NoServerSessionStorage {});
                } else {
                    config.session_storage = cache.clone();
                }
                Arc::new(config)
            };

            let mut client_config = client_with(&chain, vec![rotating_psk(rotation, false)]);
            client_config.require_external_psk = true;
            let client_config = Arc::new(client_config);

            // Establish the old external-PSK session and retain its tickets.
            let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
            let mut old = ServerConnection::new(server(rotating_psk(rotation, false))).unwrap();
            do_handshake(&mut client, &mut old).unwrap();
            take_tickets(&mut client, &mut old);

            // A client that still offers an old ticket cannot resume after
            // the server rotates the key or generation. Key rotation also
            // makes its following external-PSK binder invalid; generation is
            // local ticket policy, so the unchanged raw key can authenticate
            // a new full handshake.
            let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
            let mut rotated = ServerConnection::new(server(rotating_psk(rotation, true))).unwrap();
            let result = do_handshake(&mut client, &mut rotated);
            match rotation {
                PskRotation::Generation => {
                    result.unwrap();
                    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
                    assert_eq!(rotated.handshake_kind(), Some(HandshakeKind::Full));
                    assert_eq!(rotated.external_psk_identity(), Some(&b"rotating"[..]));
                }
                PskRotation::Key | PskRotation::ImportedKey => {
                    assert!(
                        result.is_err(),
                        "{rotation:?}, stateless={stateless}: client={:?}, server={:?}",
                        client.handshake_kind(),
                        rotated.handshake_kind()
                    );
                    assert_eq!(rotated.external_psk_identity(), None);
                }
            }

            // Once the client rotates too, it discards the remaining old
            // ticket locally and performs a full handshake under the new key.
            let mut new_client_config = (*client_config).clone();
            new_client_config.external_psks = vec![Arc::new(rotating_psk(rotation, true))];
            let new_client_config = Arc::new(new_client_config);
            let mut client =
                ClientConnection::new(new_client_config.clone(), server_name()).unwrap();
            let mut rotated = ServerConnection::new(server(rotating_psk(rotation, true))).unwrap();
            do_handshake(&mut client, &mut rotated).unwrap();
            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(rotated.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(client.external_psk_identity(), Some(&b"rotating"[..]));
            take_tickets(&mut client, &mut rotated);

            // Fresh tickets resume, and descendants retain the new binding.
            let mut client =
                ClientConnection::new(new_client_config.clone(), server_name()).unwrap();
            let mut rotated = ServerConnection::new(server(rotating_psk(rotation, true))).unwrap();
            do_handshake(&mut client, &mut rotated).unwrap();
            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
            assert_eq!(rotated.handshake_kind(), Some(HandshakeKind::Resumed));
            take_tickets(&mut client, &mut rotated);

            let mut client = ClientConnection::new(new_client_config, server_name()).unwrap();
            let mut rotated = ServerConnection::new(server(rotating_psk(rotation, true))).unwrap();
            do_handshake(&mut client, &mut rotated).unwrap();
            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
            assert_eq!(rotated.handshake_kind(), Some(HandshakeKind::Resumed));
        }
    }
}

#[test]
fn imported_psk_tickets_keep_the_import_context() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let cache: Arc<dyn browntls_core::server::StoresServerSessions> =
        browntls_core::server::ServerSessionMemoryCache::new(16);
    let server = |context: &[u8]| {
        let mut config = cert_and_psk_server(
            &chain,
            vec![imported(b"epsk", HashAlgorithm::SHA256, context)],
        );
        config.session_storage = cache.clone();
        // Only the first server issues tickets: the client then holds those.
        if context != b"ctx" {
            config.send_tls13_tickets = 0;
        }
        Arc::new(config)
    };
    let client_config = Arc::new(client_with(
        &chain,
        vec![imported(b"epsk", HashAlgorithm::SHA256, b"ctx")],
    ));
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut first = ServerConnection::new(server(b"ctx")).unwrap();
    do_handshake(&mut client, &mut first).unwrap();
    take_tickets(&mut client, &mut first);

    // The server now holds the identity with another importer context: the
    // ticket is not resumed, and the key is not selected either.
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut second = ServerConnection::new(server(b"other")).unwrap();
    do_handshake(&mut client, &mut second).unwrap();
    assert_eq!(second.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(second.external_psk_identity(), None);

    let mut client = ClientConnection::new(client_config, server_name()).unwrap();
    let mut third = ServerConnection::new(server(b"ctx")).unwrap();
    do_handshake(&mut client, &mut third).unwrap();
    assert_eq!(third.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(client.external_psk_identity(), Some(&b"epsk"[..]));
    assert_eq!(third.external_psk_identity(), Some(&b"epsk"[..]));
}

#[test]
fn resumption_rechecks_the_alpn_restriction() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let h2 = b"h2".to_vec();
    let http11 = b"http/1.1".to_vec();
    // SHA-384, the hash of the suite the server prefers: without the key,
    // it would still pick a suite the ticket can resume with.
    let cache: Arc<dyn browntls_core::server::StoresServerSessions> =
        browntls_core::server::ServerSessionMemoryCache::new(16);
    let server = |protocols: Vec<Vec<u8>>| {
        let mut config = cert_and_psk_server(
            &chain,
            vec![psk(b"k", HashAlgorithm::SHA384).with_alpn_protocol(b"h2".to_vec())],
        );
        config.session_storage = cache.clone();
        // Only servers that would select the key issue tickets: the client
        // then holds tickets of external-PSK sessions only.
        if !protocols.contains(&b"h2".to_vec()) {
            config.send_tls13_tickets = 0;
        }
        config.alpn_protocols = protocols;
        Arc::new(config)
    };
    let mut client_config = client_with(
        &chain,
        vec![psk(b"k", HashAlgorithm::SHA384).with_alpn_protocol(h2.clone())],
    );
    client_config.alpn_protocols = vec![h2.clone(), http11.clone()];
    let client_config = Arc::new(client_config);

    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut first = ServerConnection::new(server(vec![h2.clone()])).unwrap();
    do_handshake(&mut client, &mut first).unwrap();
    assert_eq!(first.external_psk_identity(), Some(&b"k"[..]));
    take_tickets(&mut client, &mut first);

    // The server now negotiates another protocol: the key's restriction
    // excludes resuming its session as much as selecting it.
    let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut second = ServerConnection::new(server(vec![http11])).unwrap();
    do_handshake(&mut client, &mut second).unwrap();
    assert_eq!(second.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(second.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(client.external_psk_identity(), None);
    assert_eq!(second.external_psk_identity(), None);

    let mut client = ClientConnection::new(client_config, server_name()).unwrap();
    let mut third = ServerConnection::new(server(vec![h2])).unwrap();
    do_handshake(&mut client, &mut third).unwrap();
    assert_eq!(third.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(client.external_psk_identity(), Some(&b"k"[..]));
}

#[test]
fn which_tickets_go_with_external_psks() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    // SHA-384, the hash of the suite the certificate session below uses:
    // its ticket must be usable next to the key.
    let resolver = Arc::new(RecordingResolver {
        keys: vec![Arc::new(psk(b"k", HashAlgorithm::SHA384))],
        ..Default::default()
    });
    let mut server_config = server_config(&chain);
    server_config.external_psks = Some(resolver.clone());
    server_config.cert_with_extern_psk = true;
    let server_config = Arc::new(server_config);
    // How many identities the server was offered.
    let offered = || std::mem::take(&mut *resolver.asked.lock().unwrap()).len();

    // A certificate session, whose tickets go to the client's store.
    let base = client_with(&chain, Vec::new());
    let mut client = ClientConnection::new(Arc::new(base.clone()), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    take_tickets(&mut client, &mut server);
    assert_eq!(offered(), 0);

    // Usually the ticket is offered first, then the external PSK.
    let mut with_psk = base.clone();
    with_psk.external_psks = vec![Arc::new(psk(b"k", HashAlgorithm::SHA384))];
    let mut client = ClientConnection::new(Arc::new(with_psk.clone()), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(offered(), 2);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(client.external_psk_identity(), None);
    take_tickets(&mut client, &mut server);

    // A client that requires an external PSK does not offer the ticket of a
    // certificate session.
    let mut required = with_psk.clone();
    required.require_external_psk = true;
    let mut client = ClientConnection::new(Arc::new(required), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(offered(), 1);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(client.external_psk_identity(), Some(&b"k"[..]));
    take_tickets(&mut client, &mut server);

    // With RFC 8773, no ticket goes along, not even one of an external-PSK
    // session: the server cannot resume instead of authenticating with its
    // certificate.
    let mut cert_with_psk = with_psk;
    cert_with_psk.cert_with_extern_psk = true;
    let mut client = ClientConnection::new(Arc::new(cert_with_psk), server_name()).unwrap();
    let mut server = ServerConnection::new(server_config).unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(offered(), 1);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(client.external_psk_identity(), Some(&b"k"[..]));
    assert_eq!(client.peer_certificates().unwrap(), chain.cert_chain());
}

#[test]
fn server_requiring_an_external_psk_passes_over_other_tickets() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let cache: Arc<dyn browntls_core::server::StoresServerSessions> =
        browntls_core::server::ServerSessionMemoryCache::new(16);
    let server = |require: bool| {
        let mut config = cert_and_psk_server(&chain, vec![psk(b"k", HashAlgorithm::SHA256)]);
        config.session_storage = cache.clone();
        config.require_external_psk = require;
        Arc::new(config)
    };
    let base = client_with(&chain, Vec::new());
    let mut client = ClientConnection::new(Arc::new(base.clone()), server_name()).unwrap();
    let mut first = ServerConnection::new(server(false)).unwrap();
    do_handshake(&mut client, &mut first).unwrap();
    assert_eq!(first.external_psk_identity(), None);
    take_tickets(&mut client, &mut first);

    // The certificate session's ticket comes first, but the server takes
    // the external PSK.
    let mut with_psk = base;
    with_psk.external_psks = vec![Arc::new(psk(b"k", HashAlgorithm::SHA256))];
    let mut client = ClientConnection::new(Arc::new(with_psk), server_name()).unwrap();
    let mut second = ServerConnection::new(server(true)).unwrap();
    do_handshake(&mut client, &mut second).unwrap();
    assert_eq!(second.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(second.external_psk_identity(), Some(&b"k"[..]));
}
