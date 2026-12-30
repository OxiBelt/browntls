// browntls-to-browntls handshakes: every suite, HelloRetryRequest,
// resumption and 0-RTT.
//
// Included by `cases/quic.rs`, which holds the imports and the handshake
// plumbing.

#[test]
fn handshake_every_quic_suite() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let quic_suites: Vec<_> = prov::ALL_CIPHER_SUITES
        .iter()
        .filter(|s| s.usable_for_quic())
        .collect();
    assert!(quic_suites.len() >= 3);
    for suite in quic_suites {
        let mut provider = prov::default_provider();
        provider.cipher_suites = vec![*suite];
        let client_config = Arc::new(b_client_config_with(&chain, provider));
        let mut client = b_client(&client_config);
        let server_config = Arc::new(b_server_config(&chain));
        let mut server = b_server(&server_config);
        v2_run(
            &client_config,
            &server_config,
            bq::Version::V2,
            bq::Version::V2,
        );
        handshake(&mut client, &mut server).unwrap();
        assert_full_handshake(&mut client, &mut server);
        // Nothing of the TLS record layer is used.
        assert!(!client.conn.tls_records_pending());
        assert!(!server.conn.tls_records_pending());
    }
}

#[test]
fn quic_rfc9973_uses_certificate_authentication_with_an_external_psk() {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::psk::ExternalPsk;

    let chain = server_chain(KeyType::EcdsaP256);
    let key = Arc::new(
        ExternalPsk::new(
            b"quic-rfc9973".to_vec(),
            vec![42; 32],
            HashAlgorithm::SHA256,
        )
        .unwrap()
        .imported(b"quic-test".to_vec())
        .unwrap(),
    );
    let mut client_config = b_client_config(&chain);
    client_config.external_psks = vec![key.clone()];
    client_config.cert_with_extern_psk = true;
    client_config.require_cert_with_extern_psk = true;
    client_config.require_external_psk = true;
    client_config.enable_early_data = true;
    let mut server_config = b_server_config(&chain);
    server_config.external_psks = Some(Arc::new(vec![key]));
    server_config.require_cert_with_extern_psk = true;
    server_config.max_early_data_size = u32::MAX;

    let mut client = b_client(&Arc::new(client_config));
    let mut server = b_server(&Arc::new(server_config));
    assert!(!client.conn.cert_with_extern_psk());
    assert!(!server.conn.cert_with_extern_psk());
    handshake(&mut client, &mut server).unwrap();
    assert!(client.conn.cert_with_extern_psk());
    assert!(server.conn.cert_with_extern_psk());
    assert!(client.conn.peer_certified());
    assert!(client.conn.zero_rtt().is_none());
    assert!(server.conn.zero_rtt().is_none());
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn quic_rfc9973_rejects_an_over_limit_offer_without_server_opt_in() {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::psk::ExternalPsk;

    let chain = server_chain(KeyType::EcdsaP256);
    let mut client_config = b_client_config(&chain);
    client_config.cert_with_extern_psk = true;
    client_config.external_psks = (0..17)
        .map(|index| {
            Arc::new(
                ExternalPsk::new(
                    vec![u8::try_from(index).unwrap()],
                    vec![42; 32],
                    HashAlgorithm::SHA256,
                )
                .unwrap(),
            )
        })
        .collect();
    let mut client = bq::ClientConnection::new(
        Arc::new(client_config),
        bq::Version::V1,
        server_name(),
        CLIENT_PARAMS.to_vec(),
    )
    .unwrap();
    let mut server = bq::ServerConnection::new(
        Arc::new(b_server_config(&chain)),
        bq::Version::V1,
        SERVER_PARAMS.to_vec(),
    )
    .unwrap();
    let mut hello = Vec::new();
    assert!(client.write_hs(&mut hello).is_none());
    assert!(!hello.is_empty());
    assert_eq!(
        server.read_hs(&hello).unwrap_err(),
        Error::PeerMisbehaved(PeerMisbehaved::TooManyCertWithExternPskIdentities)
    );
    assert_eq!(server.alert(), Some(AlertDescription::IllegalParameter));
}

#[test]
fn quic_negotiates_each_rfc10024_hybrid_and_pure_ml_kem_group() {
    let chain = server_chain(KeyType::EcdsaP256);
    for group in [
        prov::kx_group::X25519MLKEM768,
        prov::kx_group::SECP256R1MLKEM768,
        prov::kx_group::SECP384R1MLKEM1024,
        // draft-ietf-tls-mlkem, opt-in.
        prov::kx_group::MLKEM512,
        prov::kx_group::MLKEM768,
        prov::kx_group::MLKEM1024,
    ] {
        let mut provider = prov::default_provider();
        provider.kx_groups = vec![group];
        let client_config = Arc::new(b_client_config_with(&chain, provider.clone()));
        let mut server_config =
            browntls_core::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain.cert_chain(), chain.private_key())
                .unwrap();
        server_config.alpn_protocols = vec![ALPN.to_vec()];
        let mut client = b_client(&client_config);
        let server_config = Arc::new(server_config);
        let mut server = b_server(&server_config);
        let (v2, ..) = v2_run(
            &client_config,
            &server_config,
            bq::Version::V2,
            bq::Version::V2,
        );
        assert_eq!(v2.conn.negotiated_group(), Some(group.name()));
        handshake(&mut client, &mut server).unwrap();
        assert_full_handshake(&mut client, &mut server);
        assert_eq!(client.conn.negotiated_group(), Some(group.name()));
        assert_eq!(server.conn.negotiated_group(), Some(group.name()));
    }
}

#[test]
fn handshake_with_hello_retry_request() {
    let chain = server_chain(KeyType::Ed25519);
    let mut client_provider = prov::default_provider();
    client_provider.kx_groups = vec![prov::kx_group::X25519, prov::kx_group::SECP256R1];
    let client_config = Arc::new(b_client_config_with(&chain, client_provider));
    let mut server_provider = prov::default_provider();
    server_provider.kx_groups = vec![prov::kx_group::SECP256R1];
    let mut server_config =
        browntls_core::ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
    server_config.alpn_protocols = vec![ALPN.to_vec()];

    let mut client = b_client(&client_config);
    let mut server = b_server(&Arc::new(server_config));
    handshake(&mut client, &mut server).unwrap();
    // HelloRetryRequest and the second ClientHello stay at Initial.
    assert_eq!(client.sent_at, [INITIAL, INITIAL, HANDSHAKE]);
    assert_eq!(server.sent_at[..3], [INITIAL, INITIAL, HANDSHAKE]);
    client.sent_at.remove(0);
    server.sent_at.remove(0);
    assert_full_handshake(&mut client, &mut server);
}

/// A server allowing 0-RTT and a client that offers it.
fn zero_rtt_configs(
    chain: &Chain,
) -> (
    Arc<browntls_core::ClientConfig>,
    Arc<browntls_core::ServerConfig>,
) {
    let mut client_config = b_client_config(chain);
    client_config.enable_early_data = true;
    let mut server_config = b_server_config(chain);
    server_config.max_early_data_size = u32::MAX;
    (Arc::new(client_config), Arc::new(server_config))
}

#[test]
fn resumption_with_zero_rtt() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, server_config) = zero_rtt_configs(&chain);

    let mut client = b_client(&client_config);
    assert!(client.conn.zero_rtt().is_none(), "no ticket yet");
    let mut server = b_server(&server_config);
    handshake(&mut client, &mut server).unwrap();
    assert!(!client.conn.resumed());

    let mut client = b_client(&client_config);
    let client_early = client.conn.zero_rtt().expect("0-RTT keys from the ticket");
    // Until the server answers, the parameters remembered with the ticket.
    assert_eq!(client.conn.params().as_deref(), Some(SERVER_PARAMS));
    let mut server = b_server(&server_config);
    assert!(pump(&mut client, &mut server).unwrap());
    let server_early = server.conn.zero_rtt().expect("server accepted 0-RTT");
    assert!(server.conn.early_accepted());
    assert_dirs_match(&client_early, &server_early, "0-RTT");

    handshake(&mut client, &mut server).unwrap();
    assert!(client.conn.resumed() && server.conn.resumed());
    assert!(client.conn.early_accepted());
    // No EndOfEarlyData: the client's Handshake flight is Finished alone.
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn external_psk_rotation_invalidates_quic_ticket() {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::psk::ExternalPsk;

    let chain = server_chain(KeyType::EcdsaP256);
    let psk = |key: u8| {
        Arc::new(
            ExternalPsk::new(
                b"quic-rotation".to_vec(),
                vec![key; 32],
                HashAlgorithm::SHA256,
            )
            .unwrap(),
        )
    };
    let cache: Arc<dyn browntls_core::server::StoresServerSessions> =
        browntls_core::server::ServerSessionMemoryCache::new(16);

    let mut old_client_config = b_client_config(&chain);
    old_client_config.external_psks = vec![psk(0x42)];
    old_client_config.require_external_psk = true;
    let old_client_config = Arc::new(old_client_config);
    let mut old_server_config = b_server_config(&chain);
    old_server_config.external_psks = Some(Arc::new(vec![psk(0x42)]));
    old_server_config.require_external_psk = true;
    old_server_config.session_storage = cache.clone();

    let mut client = b_client(&old_client_config);
    let mut server = b_server(&Arc::new(old_server_config));
    handshake(&mut client, &mut server).unwrap();
    assert!(!client.conn.resumed() && !server.conn.resumed());

    // Cloning retains the ticket store. Replacing the EPSK makes the client
    // reject that old ticket and authenticate a full QUIC handshake instead.
    let mut new_client_config = (*old_client_config).clone();
    new_client_config.external_psks = vec![psk(0x43)];
    let new_client_config = Arc::new(new_client_config);
    let mut new_server_config = b_server_config(&chain);
    new_server_config.external_psks = Some(Arc::new(vec![psk(0x43)]));
    new_server_config.require_external_psk = true;
    new_server_config.session_storage = cache;
    let new_server_config = Arc::new(new_server_config);

    let mut client = b_client(&new_client_config);
    let mut server = b_server(&new_server_config);
    handshake(&mut client, &mut server).unwrap();
    assert!(!client.conn.resumed() && !server.conn.resumed());

    // A ticket issued after rotation is still resumable over QUIC.
    let mut client = b_client(&new_client_config);
    let mut server = b_server(&new_server_config);
    handshake(&mut client, &mut server).unwrap();
    assert!(client.conn.resumed() && server.conn.resumed());
}

#[test]
fn server_rejecting_zero_rtt_gives_no_keys() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, server_config) = zero_rtt_configs(&chain);
    let mut client = b_client(&client_config);
    let mut server = b_server(&server_config);
    handshake(&mut client, &mut server).unwrap();

    let mut client = b_client(&client_config);
    assert!(client.conn.zero_rtt().is_some());
    let bq_server = match bq::ServerConnection::new(
        server_config.clone(),
        bq::Version::V1,
        SERVER_PARAMS.to_vec(),
    ) {
        Ok(mut conn) => {
            conn.reject_early_data();
            conn
        }
        Err(e) => panic!("{e:?}"),
    };
    let mut server = Peer::new(bq::Connection::Server(bq_server));
    pump(&mut client, &mut server).unwrap();
    assert!(server.conn.zero_rtt().is_none());
    assert!(!server.conn.early_accepted());
    handshake(&mut client, &mut server).unwrap();
    assert!(client.conn.resumed());
    assert!(!client.conn.early_accepted());
    // The refused 0-RTT keys are gone on the client too.
    assert!(client.conn.zero_rtt().is_none());
    assert_full_handshake(&mut client, &mut server);
}

/// 0-RTT goes under the ticket, the first PSK offered; a server taking the
/// external PSK behind it refuses 0-RTT, and the client drops the keys.
#[test]
fn selecting_the_second_psk_drops_the_zero_rtt_keys() {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::psk::ExternalPsk;

    let chain = server_chain(KeyType::EcdsaP256);
    let psk = Arc::new(
        ExternalPsk::new(b"second".to_vec(), vec![0x42; 32], HashAlgorithm::SHA256).unwrap(),
    );
    let (mut client_config, mut server_config) = zero_rtt_configs(&chain);
    Arc::get_mut(&mut client_config).unwrap().external_psks = vec![psk.clone()];
    let server = Arc::get_mut(&mut server_config).unwrap();
    server.external_psks = Some(Arc::new(vec![psk]));
    let mut other_cache = server.clone();
    other_cache.session_storage = browntls_core::server::ServerSessionMemoryCache::new(8);

    let mut client = b_client(&client_config);
    let mut server = b_server(&server_config);
    handshake(&mut client, &mut server).unwrap();

    let mut client = b_client(&client_config);
    assert!(client.conn.zero_rtt().is_some());
    let mut server = b_server(&Arc::new(other_cache));
    handshake(&mut client, &mut server).unwrap();
    assert!(!client.conn.resumed() && !server.conn.resumed());
    assert!(!client.conn.early_accepted() && !server.conn.early_accepted());
    assert!(client.conn.zero_rtt().is_none() && server.conn.zero_rtt().is_none());
    assert_full_handshake(&mut client, &mut server);
}

/// The protocol 0-RTT data is for is the ticket's, whatever the new
/// connection offers first.
#[test]
fn early_data_alpn_is_the_protocol_of_the_ticket() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, server_config) = zero_rtt_configs(&chain);
    let offering = |alpn: Vec<Vec<u8>>| {
        bq::ClientConnection::new_with_alpn(
            client_config.clone(),
            bq::Version::V1,
            server_name(),
            CLIENT_PARAMS.to_vec(),
            alpn,
        )
        .unwrap()
    };
    assert_eq!(offering(vec![ALPN.to_vec()]).early_data_alpn(), None);
    let mut client = b_client(&client_config);
    let mut server = b_server(&server_config);
    handshake(&mut client, &mut server).unwrap();

    let client = offering(vec![b"hq-interop".to_vec(), ALPN.to_vec()]);
    assert!(client.zero_rtt_keys().is_some());
    assert_eq!(client.alpn_protocol(), None);
    assert_eq!(client.early_data_alpn(), Some(ALPN));
}

#[test]
fn server_without_early_data_offers_no_zero_rtt() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, _) = zero_rtt_configs(&chain);
    let server_config = Arc::new(b_server_config(&chain));
    let mut client = b_client(&client_config);
    let mut server = b_server(&server_config);
    handshake(&mut client, &mut server).unwrap();
    // The ticket does not allow early data.
    let client = b_client(&client_config);
    assert!(client.conn.zero_rtt().is_none());
}

/// RFC 9001 §4.6.3: the QUIC layer decides on 0-RTT with the state it
/// stored with the session, after TLS found nothing against it.
#[test]
fn zero_rtt_check_sees_the_stored_session_and_can_refuse() {
    use std::sync::Mutex;

    #[derive(Debug, PartialEq)]
    struct Seen {
        resumption_data: Vec<u8>,
        transport_parameters: Vec<u8>,
        alpn: Option<Vec<u8>>,
        server_name: Option<String>,
    }
    type Log = Arc<Mutex<Vec<Seen>>>;

    const STORED: &[u8] = b"flow control limits and HTTP/3 settings";
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, server_config) = zero_rtt_configs(&chain);
    // A server that stores `STORED` with its tickets, answers the check
    // with `accept` and logs what it saw; `reject` refuses 0-RTT first.
    let server_conn = |accept: bool, reject: bool, log: &Log| {
        let mut conn = bq::ServerConnection::new(
            server_config.clone(),
            bq::Version::V1,
            SERVER_PARAMS.to_vec(),
        )
        .unwrap();
        conn.set_resumption_data(STORED);
        if reject {
            conn.reject_early_data();
        }
        let log = log.clone();
        conn.set_zero_rtt_check(move |attempt| {
            log.lock().unwrap().push(Seen {
                resumption_data: attempt.resumption_data().to_vec(),
                transport_parameters: attempt.transport_parameters().to_vec(),
                alpn: attempt.alpn_protocol().map(<[u8]>::to_vec),
                server_name: attempt.server_name().map(str::to_owned),
            });
            accept
        });
        Peer::new(bq::Connection::Server(conn))
    };

    // A full handshake never asks.
    let log = Log::default();
    let mut client = b_client(&client_config);
    let mut server = server_conn(true, false, &log);
    handshake(&mut client, &mut server).unwrap();
    assert!(log.lock().unwrap().is_empty());

    for accept in [true, false] {
        let log = Log::default();
        let mut client = b_client(&client_config);
        let client_early = client.conn.zero_rtt().expect("0-RTT keys from the ticket");
        let mut server = server_conn(accept, false, &log);
        pump(&mut client, &mut server).unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            [Seen {
                resumption_data: STORED.to_vec(),
                transport_parameters: CLIENT_PARAMS.to_vec(),
                alpn: Some(ALPN.to_vec()),
                server_name: Some("localhost".to_owned()),
            }]
        );
        match server.conn.zero_rtt() {
            Some(server_early) => {
                assert!(accept, "refused 0-RTT has keys");
                assert_dirs_match(&client_early, &server_early, "0-RTT");
            }
            None => assert!(!accept, "accepted 0-RTT has no keys"),
        }
        handshake(&mut client, &mut server).unwrap();
        assert!(client.conn.resumed() && server.conn.resumed());
        assert_eq!(client.conn.early_accepted(), accept);
        assert_eq!(server.conn.early_accepted(), accept);
        if !accept {
            // The refused 0-RTT keys are gone on the client too.
            assert!(client.conn.zero_rtt().is_none());
        }
        assert_full_handshake(&mut client, &mut server);
        // Asked once only.
        assert_eq!(log.lock().unwrap().len(), 1);
    }

    // After `reject_early_data`, TLS refuses on its own: no question.
    let log = Log::default();
    let mut client = b_client(&client_config);
    let mut server = server_conn(true, true, &log);
    handshake(&mut client, &mut server).unwrap();
    assert!(client.conn.resumed() && !client.conn.early_accepted());
    assert!(log.lock().unwrap().is_empty());

    // Nor is there one when the client resumes without offering 0-RTT.
    let mut no_early = (*client_config).clone();
    no_early.enable_early_data = false;
    let log = Log::default();
    let mut client = b_client(&Arc::new(no_early));
    assert!(client.conn.zero_rtt().is_none());
    let mut server = server_conn(true, false, &log);
    handshake(&mut client, &mut server).unwrap();
    assert!(client.conn.resumed() && server.conn.resumed());
    assert!(!server.conn.early_accepted());
    assert!(log.lock().unwrap().is_empty());
}

// ---- QUIC version 2 (RFC 9369)

fn v2_client(config: &Arc<browntls_core::ClientConfig>, version: bq::Version) -> Peer {
    Peer::new(bq::Connection::Client(
        bq::ClientConnection::new(
            config.clone(),
            version,
            server_name(),
            CLIENT_PARAMS.to_vec(),
        )
        .unwrap(),
    ))
}

fn v2_server(config: &Arc<browntls_core::ServerConfig>, version: bq::Version) -> Peer {
    Peer::new(bq::Connection::Server(
        bq::ServerConnection::new(config.clone(), version, SERVER_PARAMS.to_vec()).unwrap(),
    ))
}

/// Starts in `first`, goes on in `then`. Returns whether the server took 0-RTT.
fn v2_run(
    client_config: &Arc<browntls_core::ClientConfig>,
    server_config: &Arc<browntls_core::ServerConfig>,
    first: bq::Version,
    then: bq::Version,
) -> (Peer, Peer, bool) {
    let mut client = v2_client(client_config, first);
    let early = client.conn.zero_rtt();
    let mut server = v2_server(server_config, first);
    client.poll();
    for (level, bytes) in std::mem::take(&mut client.outbox) {
        client.sent_at.push(level);
        server.conn.read_hs(&bytes).unwrap();
    }
    server.conn.set_version(then).unwrap();
    client.conn.set_version(then).unwrap();
    let server_early = server.conn.zero_rtt();
    if let (Some(a), Some(b)) = (&early, &server_early) {
        assert_dirs_match(a, b, "0-RTT");
    }
    let accepted = server_early.is_some();
    handshake(&mut client, &mut server).unwrap();
    assert_full_handshake(&mut client, &mut server);
    // Too late now, unless nothing changes.
    let other = if then == bq::Version::V1 {
        bq::Version::V2
    } else {
        bq::Version::V1
    };
    for peer in [&mut client, &mut server] {
        assert!(peer.conn.set_version(other).is_err());
        assert!(peer.conn.set_version(then).is_ok());
    }
    (client, server, accepted)
}

#[test]
fn v2_change_and_tickets() {
    use bq::Version::{V1, V2};
    let chain = server_chain(KeyType::EcdsaP256);
    for (first, then) in [(V1, V1), (V2, V2), (V1, V2), (V2, V1)] {
        let (client_config, server_config) = zero_rtt_configs(&chain);
        let (client, ..) = v2_run(&client_config, &server_config, first, then);
        assert!(!client.conn.resumed());
        // The ticket belongs to `then`: not offered in the other version ...
        let other = if then == V1 { V2 } else { V1 };
        let (client, _, early) = v2_run(&client_config, &server_config, other, other);
        assert!(!client.conn.resumed() && !early);
        // ... but offered in its own, with 0-RTT, also across a change.
        let (client, _, early) = v2_run(&client_config, &server_config, then, other);
        assert!(client.conn.resumed() && early, "{first:?} {then:?}");
    }
}

/// A client that offers a ticket in the wrong version gets a full handshake.
#[test]
fn v2_server_refuses_a_ticket_of_another_version() {
    use bq::Version::{V1, V2};
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, server_config) = zero_rtt_configs(&chain);
    v2_run(&client_config, &server_config, V1, V1);
    let mut client = v2_client(&client_config, V1);
    assert!(client.conn.zero_rtt().is_some());
    // To the server the connection starts in version 2.
    let mut server = v2_server(&server_config, V2);
    client.poll();
    for (_, bytes) in std::mem::take(&mut client.outbox) {
        server.conn.read_hs(&bytes).unwrap();
    }
    assert!(server.conn.zero_rtt().is_none() && !server.conn.early_accepted());
    client.conn.set_version(V2).unwrap();
    handshake(&mut client, &mut server).unwrap();
    assert!(!client.conn.resumed() && !server.conn.resumed());
}

/// Without the change on one side, the keys differ from Handshake on.
#[test]
fn v2_keys_differ() {
    let (a, b) = (bq::Version::V1, bq::Version::V2);
    let suite = quic_suite(&prov::default_provider().cipher_suites[0]);
    let dcid = hex(DCID);
    let k = |v| bq::Keys::initial(v, suite.suite, suite.quic, &dcid, bq::Side::Client);
    let seal = |k: &bq::Keys| {
        let mut b = b"x".to_vec();
        k.local.packet.encrypt_in_place(0, b"h", &mut b).unwrap();
        b
    };
    assert_ne!(seal(&k(a)), seal(&k(b)));
}

#[test]
fn version_selection_locks_on_first_server_byte() {
    use bq::Version::{V1, V2};
    assert_eq!(bq::Version::default(), V1);
    for (v, id) in [(V1, 1u32), (V2, 0x6b33_43cf)] {
        assert_eq!(u32::from(v), id);
        assert_eq!(bq::Version::try_from(id), Ok(v));
    }
    for id in [0, 2, 0xaaaa_aaaa] {
        assert_eq!(
            bq::Version::try_from(id),
            Err(bq::VersionError::Unsupported(id))
        );
    }
    let chain = server_chain(KeyType::EcdsaP256);
    let (c, s) = zero_rtt_configs(&chain);
    let mut client = bq::ClientConnection::new(c.clone(), V1, server_name(), vec![]).unwrap();
    client.read_hs(&[]).unwrap();
    client.set_version(V2).unwrap();
    assert_eq!(client.original_version(), V1);
    assert_eq!(
        client.set_version(V1),
        Err(Error::QuicVersion(bq::VersionError::Locked))
    );
    assert_eq!(client.version(), V2);
    let mut server = bq::ServerConnection::new(s, V1, vec![]).unwrap();
    assert!(server.write_hs(&mut vec![]).is_none());
    server.set_version(V2).unwrap();
    for partial in [true, false] {
        let mut failed = bq::ClientConnection::new(c.clone(), V1, server_name(), vec![]).unwrap();
        if partial {
            assert!(failed.read_hs_partial(&[2, 0, 0, 0]).is_err());
        } else {
            assert!(failed.read_hs(&[2, 0, 0, 0]).is_err());
        }
        failed.set_version(V1).unwrap();
        assert_eq!(
            failed.set_version(V2),
            Err(Error::QuicVersion(bq::VersionError::Locked))
        );
        let mut client = bq::ClientConnection::new(c.clone(), V1, server_name(), vec![]).unwrap();
        if partial {
            assert_eq!(client.read_hs_partial(&[2]).unwrap(), 1);
        } else {
            client.read_hs(&[2]).unwrap();
        }
        assert!(client.set_version(V2).is_err());
        client.set_version(V1).unwrap();
    }
}

#[test]
fn stateless_quic_tickets_follow_selected_version() {
    use bq::Version::{V1, V2};
    let chain = server_chain(KeyType::EcdsaP256);
    let c = Arc::new(b_client_config(&chain));
    let mut s = b_server_config(&chain);
    s.ticketer = prov::Ticketer::new().unwrap();
    let s = Arc::new(s);
    v2_run(&c, &s, V1, V2);
    assert!(!v2_run(&c, &s, V1, V1).0.conn.resumed());
    assert!(v2_run(&c, &s, V2, V2).0.conn.resumed());
}
