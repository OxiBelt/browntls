// Cases for the native provider (HPKE), included by `tests/dtls_native.rs`
// after `cases/dtls_ech.rs`, `cases/dtls_early_data.rs` and
// `cases/dtls_post_handshake_auth.rs`, whose helpers they use.
//
// Encrypted Client Hello (RFC 9849) over DTLS 1.3 combined with
// resumption by a ticket allowing 0-RTT (RFC 9147 §5.6), which an ECH
// offer does not use, post-handshake client authentication (§5.8.4) and
// the DTLS 1.2 opt-in.

/// A key exchange of X25519 only, whose key share fits the first
/// ClientHello next to the ECH payload: no HelloRetryRequest for a group.
fn x25519_provider() -> Arc<browntls_core::crypto::CryptoProvider> {
    let mut provider = prov::default_provider();
    provider.kx_groups = vec![prov::kx_group::X25519];
    Arc::new(provider)
}

/// A client offering ECH with `keys` and allowing 0-RTT, and a server with
/// those keys and single-use tickets allowing it.
fn ech_early_configs(
    certs: &EchCerts,
    keys: &Arc<EchServerConfig>,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut client = certs.client_config(ech_enable(keys), x25519_provider(), None);
    client.enable_early_data = true;
    let mut server = certs.server_config(keys, None);
    server.max_early_data_size = EARLY_LIMIT;
    (Arc::new(client), Arc::new(server))
}

/// Completes an ECH handshake with `server` for [`PEER`] (whose settings
/// skip the cookie for address-bound tickets), so that the client holds
/// tickets issued to that address under the hidden name, which allow
/// 0-RTT.
fn ech_obtain_tickets(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) {
    let mut pair = Pair {
        client: ech_client(client.clone()),
        server: dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings())
            .unwrap(),
    };
    pair.handshake(&mut Sim::perfect()).unwrap();
    assert_ech_accepted(&pair);
    assert!(pair.client.tls13_tickets_received() > 0);
}

/// A resuming ECH client and its first ClientHello. The ECH module
/// documents that a client offering ECH sends no 0-RTT data (RFC 9849
/// leaves it optional): the ticket allows it, the configuration enables
/// it, yet none is possible.
fn ech_resuming_client(client: &Arc<ClientConfig>) -> (dtls::ClientConnection, Vec<u8>) {
    let mut conn = ech_client(client.clone());
    let mut hello = client_datagrams(&mut conn, Duration::from_secs(1000));
    assert_eq!(hello.len(), 1, "the outer ClientHello fits one datagram");
    assert_eq!(conn.max_early_data(), None);
    assert_eq!(conn.early_data_bytes_left(), 0);
    assert!(conn.send_early_data(b"early", &mut Vec::new()).is_err());
    (conn, hello.remove(0))
}

/// Resumption under an accepted offer, with a ticket bound to the client's
/// address and a server that skips the cookie for such tickets: without
/// 0-RTT the acceptor keeps the accepted offer's connection for the cookie
/// exchange, and the second ClientHello resumes.
#[test]
fn dtls_ech_resumption_offers_no_early_data_and_keeps_the_cookie_exchange() {
    let certs = EchCerts::new();
    let keys = ech_keys(50);
    let (client, server) = ech_early_configs(&certs, &keys);
    ech_obtain_tickets(&client, &server);
    let (mut conn, hello) = ech_resuming_client(&client);

    let now = Duration::from_secs(1000);
    let acceptor = dtls::Acceptor::new_with_settings(server, skip_settings()).unwrap();
    let mut retry = Vec::new();
    let accepted = match acceptor
        .accept(&mut hello.clone(), PEER, &mut retry, now)
        .unwrap()
    {
        dtls::Accepted::EchRetry(conn) => *conn,
        other => panic!("{other:?}"),
    };
    assert_eq!(accepted.ech_status(), EchStatus::Accepted);
    assert!(!accepted.skipped_cookie_exchange());
    assert!(!accepted.is_early_data_accepted());

    let mut srv = EarlyServer::new(accepted);
    srv.received = hello.len();
    srv.sent = retry.len();
    let mut sim = Sim::perfect();
    sim.now = now;
    sim.to_client.inbox.push_back(retry);
    run_early(&mut sim, &mut conn, &mut srv, Vec::new());
    assert!(!conn.is_early_data_accepted() && !srv.conn.is_early_data_accepted());
    assert!(srv.early.is_empty() && sim.server_received.is_empty());
    assert_eq!(srv.conn.handshake_kind(), Some(HandshakeKind::Resumed));
    let mut pair = Pair {
        client: conn,
        server: srv.conn,
    };
    assert_ech_accepted(&pair);
    pair.exchange(&mut sim, "resumed behind ECH");
}

#[test]
fn dtls_ech_resumption_with_a_stale_key_is_rejected() {
    let certs = EchCerts::new();
    let keys = ech_keys(51);
    let (client, server) = ech_early_configs(&certs, &keys);
    ech_obtain_tickets(&client, &server);
    // The server rotated its ECH keys; it keeps its session storage.
    let rotated = ech_keys(52);
    let mut server = (*server).clone();
    server.ech = Some(rotated.clone());
    let (mut conn, hello) = ech_resuming_client(&client);

    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(Arc::new(server), PEER, skip_settings()).unwrap(),
    );
    let mut sim = Sim::perfect();
    sim.to_server.send(hello);
    match sim.run(&mut *conn, &mut srv, settled) {
        Err(Failure::Client(Error::RejectedEch(rejected))) => {
            assert_eq!(rejected.retry_configs(), Some(rotated.ech_config_list()));
        }
        other => panic!("{other:?}"),
    }
    // The outer ClientHello holds only a GREASE PSK: the cookie exchange,
    // a full handshake as the public name, nothing early.
    assert!(srv.early.is_empty() && sim.server_received.is_empty());
    assert!(!srv.conn.is_early_data_accepted());
    assert!(!srv.conn.skipped_cookie_exchange());
    assert_eq!(
        srv.conn.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(conn.ech_status(), EchStatus::Rejected);
    assert_eq!(srv.conn.ech_status(), EchStatus::Rejected);
    assert_eq!(srv.conn.server_name(), Some(ECH_PUBLIC));
}

#[test]
fn dtls_post_handshake_auth_on_an_ech_accepted_connection() {
    let certs = EchCerts::new();
    let keys = ech_keys(54);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let mut client = certs.client_config(ech_enable(&keys), provider(), Some(&client_chain));
    client.enable_post_handshake_auth = true;
    let verifier: Arc<dyn browntls_core::server::danger::ClientCertVerifier> =
        PinnedClientVerifier::new(&client_chain, true);
    let mut server = certs.server_config(&keys, Some(verifier));
    server.request_client_auth_after_handshake = true;
    let mut pair = ech_pair(Arc::new(client), Arc::new(server), true);
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    assert_ech_accepted(&pair);
    // The offer came in the inner ClientHello.
    assert!(pair.server.post_handshake_auth_offered());
    assert!(pair.server.peer_certificates().is_none());

    pair.server.request_client_auth().unwrap();
    pair.run(&mut sim, settled).unwrap();
    assert_authenticated(&pair, &client_chain, 1);
    assert_eq!(pair.server.ech_status(), EchStatus::Accepted);
    pair.exchange(&mut sim, "authenticated behind ECH");
}

/// A client allowing DTLS 1.2 and 1.3 that offers ECH, against a server
/// that allows DTLS 1.2 only.
#[cfg(feature = "tls12")]
#[test]
fn dtls_ech_offer_against_a_dtls12_only_server_fails() {
    let certs = EchCerts::new();
    let keys = ech_keys(55);
    let client = dtls::ClientConnection::new_with_versions(
        certs.client(ech_enable(&keys)),
        ServerName::try_from(ECH_SECRET).unwrap(),
        dtls::Versions::V1_2And1_3,
    )
    .unwrap();
    let server =
        dtls::ServerConnection::new_with_versions(certs.server(&keys), PEER, dtls::Versions::V1_2)
            .unwrap();
    let mut pair = Pair { client, server };
    let mut sim = Sim::perfect();
    // RFC 9849 §6.1: the offer restricts the ClientHello to DTLS 1.3.
    match pair.handshake(&mut sim) {
        Err(Failure::Server(Error::PeerIncompatible(
            browntls_core::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))) => {}
        other => panic!("{other:?}"),
    }
    // The server's protocol_version alert ends the client, which learnt
    // nothing about its offer.
    let mut errors = Vec::new();
    let mut datagram = Vec::new();
    while pair.server.write_datagram(&mut datagram, sim.now).unwrap() {
        errors.extend(pair.client.read_datagram(&mut datagram, sim.now).err());
        datagram.clear();
    }
    assert_eq!(
        errors,
        [Error::AlertReceived(
            browntls_core::AlertDescription::ProtocolVersion
        )]
    );
    assert_eq!(pair.client.ech_status(), EchStatus::Offered);
    assert!(pair.client.send(b"x", &mut Vec::new()).is_err());
}
