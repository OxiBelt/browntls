// Shared cases, included by `tests/dtls.rs` (RustCrypto provider) and
// `tests/dtls_native.rs` (native provider) after `cases/dtls.rs`, whose
// simulation and helpers they use.
//
// Post-handshake client authentication over DTLS 1.3 (RFC 9147 §5.8.4,
// §7.1; RFC 9846 §4.7.2): the request, the answer and its
// acknowledgement over a lossy, reordering network.

use browntls_core::server::PostHandshakeAuthStatus;

/// A DTLS client that offers post-handshake authentication with
/// `client`'s credentials.
fn pha_dtls_client(server: &Chain, client: &Chain) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(server))
        .with_client_auth_cert(client.cert_chain(), client.private_key())
        .unwrap();
    config.enable_post_handshake_auth = true;
    Arc::new(config)
}

/// A DTLS server that verifies `expected` and defers client
/// authentication to after the handshake.
fn pha_dtls_server(server: &Chain, expected: &Chain) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_client_cert_verifier(PinnedClientVerifier::new(expected, true))
        .with_single_cert(server.cert_chain(), server.private_key())
        .unwrap();
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    config.ticketer = prov::Ticketer::new().unwrap();
    config.request_client_auth_after_handshake = true;
    Arc::new(config)
}

/// A pair whose handshake completed without client authentication.
fn pha_pair(client_key: KeyType) -> (Pair, Sim, Chain) {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(client_key);
    let mut pair = Pair::new(
        &pha_dtls_client(&server_chain, &client_chain),
        &pha_dtls_server(&server_chain, &client_chain),
    );
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    assert_dtls13(&pair);
    assert!(pair.server.post_handshake_auth_offered());
    assert!(pair.server.peer_certificates().is_none(), "deferred");
    (pair, sim, client_chain)
}

fn authenticated(_: &dyn Endpoint, _: &dyn Endpoint) -> bool {
    true
}

fn assert_authenticated(pair: &Pair, client_chain: &Chain, answers: u32) {
    assert_eq!(
        pair.server.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
    assert_eq!(
        pair.server.peer_certificates().unwrap(),
        client_chain.cert_chain()
    );
    assert_eq!(pair.client.post_handshake_auth_responses(), answers);
    assert_eq!(pair.client.next_timeout(), None);
    assert_eq!(pair.server.next_timeout(), None);
}

#[test]
fn dtls_post_handshake_auth_every_client_key_type() {
    for &key_type in KeyType::SIGNING {
        if key_type == KeyType::Rsa2048 && !prov::SIGNS_RSA {
            continue;
        }
        let (mut pair, mut sim, client_chain) = pha_pair(key_type);
        pair.server.request_client_auth().unwrap();
        assert_eq!(
            pair.server.post_handshake_auth_status(),
            Some(PostHandshakeAuthStatus::Requested)
        );
        let start = sim.now;
        pair.run(&mut sim, settled).unwrap();
        assert_authenticated(&pair, &client_chain, 1);
        // RFC 9147 §7.1: the request, the answer (which acknowledges the
        // request) and the server's ACK of the answer; no timer fired.
        assert_eq!(sim.now, start, "{key_type:?}");
        pair.exchange(&mut sim, &format!("authenticated {key_type:?}"));

        // Each request has its own context and transcript.
        pair.server.request_client_auth().unwrap();
        pair.run(&mut sim, settled).unwrap();
        assert_authenticated(&pair, &client_chain, 2);
    }
}

#[test]
fn dtls_post_handshake_auth_survives_loss_duplication_and_reordering() {
    // Fates of the server's and the client's datagrams after the request.
    type Fates = (&'static [Fate], &'static [Fate]);
    let cases: &[(&str, Fates)] = &[
        ("request lost", (&[Fate::Drop], &[])),
        ("answer lost", (&[], &[Fate::Drop])),
        ("answer and request lost", (&[Fate::Drop], &[Fate::Drop])),
        (
            "ack of the answer lost",
            (&[Fate::Deliver, Fate::Drop], &[]),
        ),
        (
            "everything duplicated",
            (&[Fate::Duplicate; 4], &[Fate::Duplicate; 4]),
        ),
        ("answer corrupted", (&[], &[Fate::Corrupt])),
    ];
    for (name, (to_client, to_server)) in cases {
        let (mut pair, mut sim, client_chain) = pha_pair(KeyType::EcdsaP256);
        let to_client = to_client.to_vec();
        let to_server = to_server.to_vec();
        sim.to_client = Link::new(move |n, _| to_client.get(n).copied().unwrap_or(Fate::Deliver));
        sim.to_server = Link::new(move |n, _| to_server.get(n).copied().unwrap_or(Fate::Deliver));
        pair.server.request_client_auth().unwrap();
        pair.run(&mut sim, settled)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_authenticated(&pair, &client_chain, 1);
        pair.exchange(&mut sim, name);
    }
}

#[test]
fn dtls_post_handshake_auth_answer_split_over_small_datagrams() {
    let (mut pair, mut sim, client_chain) = pha_pair(KeyType::EcdsaP384);
    pair.client.set_mtu(256).unwrap();
    pair.server.set_mtu(256).unwrap();
    // Every other datagram of the answer arrives late.
    sim.to_server = Link::new(|n, _| {
        if n % 2 == 0 {
            Fate::Hold
        } else {
            Fate::Deliver
        }
    });
    pair.server.request_client_auth().unwrap();
    pair.run(&mut sim, settled).unwrap();
    assert_authenticated(&pair, &client_chain, 1);
}

#[test]
fn dtls_application_data_may_arrive_in_the_middle_of_the_answer() {
    // Application data read after each datagram of the answer, at several
    // datagram sizes, so that some lands between its messages: over DTLS
    // that is reordering, not interleaving (RFC 9147 §5.8.4).
    for mtu in (256..=640).step_by(32) {
        let mut split = 1;
        loop {
            let (mut pair, mut sim, client_chain) = pha_pair(KeyType::EcdsaP256);
            pair.client.set_mtu(mtu).unwrap();
            pair.server.request_client_auth().unwrap();
            let now = sim.now;
            for mut datagram in server_datagrams(&mut pair.server, now) {
                pair.client.read_datagram(&mut datagram, now).unwrap();
            }
            let mut answer = client_datagrams(&mut pair.client, now);
            if split >= answer.len() {
                break;
            }
            let mut data = Vec::new();
            pair.client.send(b"while answering", &mut data).unwrap();
            let rest = answer.split_off(split);
            for mut datagram in answer {
                pair.server.read_datagram(&mut datagram, now).unwrap();
            }
            let received = pair
                .server
                .read_datagram(&mut data, now)
                .unwrap_or_else(|e| panic!("MTU {mtu}, split {split}: {e}"));
            assert_eq!(&data[received.app_data()[0].clone()], b"while answering");
            sim.to_server.inbox.extend(rest);
            pair.run(&mut sim, settled).unwrap();
            assert_authenticated(&pair, &client_chain, 1);
            split += 1;
        }
    }
}

#[test]
fn dtls_post_handshake_auth_after_a_client_key_update() {
    let (mut pair, mut sim, client_chain) = pha_pair(KeyType::Ed25519);
    pair.server.request_client_auth().unwrap();
    // The client updates its keys before it reads the request: the
    // answer's Finished uses the next application secret, and the
    // KeyUpdate arrives after the answer.
    pair.client.refresh_traffic_keys().unwrap();
    sim.to_server = Link::new(|n, _| if n == 0 { Fate::Hold } else { Fate::Deliver });
    pair.run(&mut sim, settled).unwrap();
    assert_authenticated(&pair, &client_chain, 1);
    pair.exchange(&mut sim, "after the key update");
}

#[test]
fn dtls_post_handshake_auth_refuses_a_wrong_certificate() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client = client_chain(KeyType::EcdsaP256);
    let other = client_chain(KeyType::Ed25519);
    let mut pair = Pair::new(
        &pha_dtls_client(&server_chain, &client),
        &pha_dtls_server(&server_chain, &other),
    );
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    pair.server.request_client_auth().unwrap();
    match pair.run(&mut sim, settled) {
        Err(Failure::Server(_)) => {}
        other => panic!("{other:?}"),
    }
    assert!(pair.server.peer_certificates().is_none());
    // The client reads the alert and fails too.
    let _ = pair.run(&mut sim, authenticated);
    assert!(pair.client.send(b"x", &mut Vec::new()).is_err());
}

#[test]
fn dtls_post_handshake_auth_needs_an_offer_and_a_completed_handshake() {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let server = pha_dtls_server(&server_chain, &client_chain);

    // Not before the handshake completes.
    let mut pair = Pair::new(&pha_dtls_client(&server_chain, &client_chain), &server);
    assert!(pair.server.request_client_auth().is_err());

    // Not with a client that did not offer it.
    let mut no_offer = (*pha_dtls_client(&server_chain, &client_chain)).clone();
    no_offer.enable_post_handshake_auth = false;
    let mut pair = Pair::new(&Arc::new(no_offer), &server);
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    assert!(!pair.server.post_handshake_auth_offered());
    assert!(pair.server.request_client_auth().is_err());

    // One request at a time, and none after a close_notify.
    let (mut pair, mut sim, _) = pha_pair(KeyType::EcdsaP256);
    pair.server.request_client_auth().unwrap();
    assert!(pair.server.request_client_auth().is_err());
    pair.run(&mut sim, settled).unwrap();
    pair.client.send_close_notify();
    pair.run(&mut sim, settled).unwrap();
    assert!(pair.server.request_client_auth().is_err());
}

#[test]
fn dtls_pha_fails_when_unacknowledged_answers_fill_the_output_budget() {
    let (mut pair, sim, _) = pha_pair(KeyType::EcdsaP256);
    let now = sim.now;
    pair.client.set_buffer_limit(Some(1024));
    let mut answered = 0;
    loop {
        pair.server.request_client_auth().unwrap();
        let requests = server_datagrams(&mut pair.server, now);
        assert!(!requests.is_empty());
        let mut failed = false;
        for mut request in requests {
            match pair.client.read_datagram(&mut request, now) {
                Ok(_) => {}
                Err(Error::DtlsHandshakeOutputLimitExceeded) => failed = true,
                Err(err) => panic!("unexpected client error: {err}"),
            }
        }
        if failed {
            break;
        }
        for mut answer in client_datagrams(&mut pair.client, now) {
            pair.server.read_datagram(&mut answer, now).unwrap();
        }
        // The server may send an ACK, but the client never receives it.
        let _withheld_acks = server_datagrams(&mut pair.server, now);
        let mut data = Vec::new();
        pair.server.send(b"x", &mut data).unwrap();
        pair.client.read_datagram(&mut data, now).unwrap();
        answered += 1;
        assert!(answered <= 64, "the output budget did not stop responses");
        assert_eq!(pair.client.post_handshake_auth_responses(), answered);
    }
    assert_eq!(answered, 21, "three retained messages per response");
    assert_eq!(pair.client.post_handshake_auth_responses(), answered);
    assert_eq!(pair.client.next_timeout(), None);
    let mut alerts = client_datagrams(&mut pair.client, now);
    assert_eq!(alerts.len(), 1, "no partial response may escape");
    assert_eq!(
        pair.server
            .read_datagram(&mut alerts.remove(0), now)
            .unwrap_err(),
        Error::AlertReceived(browntls_core::AlertDescription::InternalError)
    );
}

#[test]
fn dtls_pha_reuses_output_budget_after_acknowledgements() {
    let (mut pair, mut sim, client_chain) = pha_pair(KeyType::EcdsaP256);
    for _ in 0..70 {
        pair.server.request_client_auth().unwrap();
        pair.run(&mut sim, settled).unwrap();
        pair.exchange(&mut sim, "acknowledged authentication response");
    }
    assert_authenticated(&pair, &client_chain, 70);
}

/// Every datagram the server has to send now.
fn server_datagrams(server: &mut dtls::ServerConnection, now: Duration) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut out = Vec::new();
    while server.write_datagram(&mut out, now).unwrap() {
        datagrams.push(std::mem::take(&mut out));
    }
    datagrams
}
