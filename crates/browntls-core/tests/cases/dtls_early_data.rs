// Shared cases, included after `cases/dtls.rs` (whose simulation they use)
// by `tests/dtls.rs` (RustCrypto provider) and `tests/dtls_native.rs`
// (native provider).
//
// 0-RTT over DTLS 1.3 (RFC 9147 §5.6, §6.1): early data in epoch 1, read
// apart from 1-RTT data, with the cookie exchange skipped for an
// address-bound single-use ticket and the amplification limit before the
// client's address is validated (§5.1).

/// The most early data the servers of these cases accept.
const EARLY_LIMIT: u32 = 4096;

/// Another client address than [`PEER`].
const OTHER_PEER: &[u8] = b"198.51.100.7:9";

/// A client offering 0-RTT with an X25519 key share, which fits its first
/// ClientHello, and a server with single-use tickets allowing it.
fn early_configs() -> (Arc<ClientConfig>, ServerConfig) {
    let chain = server_chain(KeyType::Ed25519);
    let mut provider = prov::default_provider();
    provider.kx_groups = vec![prov::kx_group::X25519];
    let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_no_client_auth();
    client.enable_early_data = true;
    let mut server = server_config(&chain);
    server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    server.max_early_data_size = EARLY_LIMIT;
    (Arc::new(client), server)
}

fn skip_settings() -> dtls::Settings {
    dtls::Settings::default().with_early_data_without_cookie()
}

/// A server connection driven by the simulation that keeps 0-RTT data
/// apart and checks the amplification limit of RFC 9147 §5.1 on every
/// datagram it sends.
struct EarlyServer {
    conn: dtls::ServerConnection,
    early: Vec<Vec<u8>>,
    received: usize,
    sent: usize,
}

impl EarlyServer {
    fn new(conn: dtls::ServerConnection) -> Self {
        Self {
            conn,
            early: Vec::new(),
            received: 0,
            sent: 0,
        }
    }
}

impl Endpoint for EarlyServer {
    fn write(&mut self, out: &mut Vec<u8>, now: Duration) -> bool {
        let validated = self.conn.is_address_validated();
        let start = out.len();
        let wrote = self.conn.write_datagram(out, now).unwrap();
        self.sent += out.len() - start;
        if !validated {
            assert!(self.sent <= 3 * self.received, "amplification limit");
        }
        wrote
    }

    fn read(&mut self, datagram: &mut [u8], now: Duration) -> Result<Vec<Vec<u8>>, Error> {
        self.received += datagram.len();
        let received = self.conn.read_datagram(datagram, now)?;
        self.early.extend(
            received
                .early_data()
                .iter()
                .map(|range| datagram[range.clone()].to_vec()),
        );
        Ok(received
            .app_data()
            .iter()
            .map(|range| datagram[range.clone()].to_vec())
            .collect())
    }

    fn timeout(&self) -> Option<Duration> {
        self.conn.next_timeout()
    }

    fn on_timeout(&mut self, now: Duration) -> Result<(), Error> {
        self.conn.handle_timeout(now)
    }

    fn handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }
}

/// Completes a first handshake with `server`, created for `PEER`, so that
/// the client holds tickets issued to that address.
fn obtain_tickets(client: &Arc<ClientConfig>, server: dtls::ServerConnection) {
    let mut pair = Pair {
        client: dtls::ClientConnection::new(client.clone(), server_name()).unwrap(),
        server,
    };
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    assert!(pair.client.tls13_tickets_received() > 0);
}

/// A resuming client's first ClientHello and early data datagrams.
fn client_with_early_data(
    client: &Arc<ClientConfig>,
    data: &[&[u8]],
) -> (dtls::ClientConnection, Vec<Vec<u8>>) {
    let mut conn = dtls::ClientConnection::new(client.clone(), server_name()).unwrap();
    let mut datagrams = client_datagrams(&mut conn, Duration::from_secs(1000));
    assert_eq!(datagrams.len(), 1, "the ClientHello fits one datagram");
    assert_eq!(conn.early_data_bytes_left(), EARLY_LIMIT as usize);
    for data in data {
        let mut out = Vec::new();
        conn.send_early_data(data, &mut out).unwrap();
        datagrams.push(out);
    }
    (conn, datagrams)
}

/// Runs a client whose `datagrams` go first against `server` until both
/// settle.
fn run_early(
    sim: &mut Sim,
    client: &mut dtls::ClientConnection,
    server: &mut EarlyServer,
    datagrams: Vec<Vec<u8>>,
) {
    for datagram in datagrams {
        sim.to_server.send(datagram);
    }
    sim.run(&mut **client, server, settled).unwrap();
    assert!(!client.is_handshaking() && !server.conn.is_handshaking());
}

#[test]
fn early_data_is_accepted_without_cookie_exchange() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
    );

    let (mut conn, datagrams) = client_with_early_data(&client, &[b"zero rtt"]);
    assert_eq!(
        conn.early_data_bytes_left(),
        EARLY_LIMIT as usize - b"zero rtt".len()
    );
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_without_cookie_exchange(server, PEER).unwrap(),
    );
    let mut sim = Sim::perfect();
    run_early(&mut sim, &mut conn, &mut srv, datagrams);

    assert!(conn.is_early_data_accepted());
    assert!(srv.conn.is_early_data_accepted());
    assert!(!srv.conn.skipped_cookie_exchange());
    assert_eq!(srv.early, [b"zero rtt".to_vec()]);
    assert!(
        sim.server_received.is_empty(),
        "early data is not 1-RTT data"
    );
    assert_eq!(srv.conn.handshake_kind(), Some(HandshakeKind::Resumed));
    // Once the handshake is complete no early data is possible.
    assert_eq!(conn.max_early_data(), None);
    assert_eq!(conn.early_data_bytes_left(), 0);
    assert!(conn.send_early_data(b"late", &mut Vec::new()).is_err());

    // 1-RTT data is reported apart.
    let mut out = Vec::new();
    conn.send(b"one rtt", &mut out).unwrap();
    let received = srv.conn.read_datagram(&mut out, sim.now).unwrap();
    assert!(received.early_data().is_empty());
    assert_eq!(&out[received.app_data()[0].clone()], b"one rtt");
}

/// The protocol early data is for is the ticket's, also when the server
/// then declines the early data by selecting another protocol.
#[test]
fn early_data_alpn_is_the_protocol_of_the_ticket() {
    let (mut client, mut server) = early_configs();
    Arc::get_mut(&mut client).unwrap().alpn_protocols = vec![b"new".to_vec(), b"ticket".to_vec()];
    server.alpn_protocols = vec![b"ticket".to_vec()];
    let mut other = server.clone();
    other.alpn_protocols = vec![b"new".to_vec()];

    let first = dtls::ClientConnection::new(client.clone(), server_name()).unwrap();
    assert_eq!(first.early_data_alpn(), None, "no ticket yet");
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_without_cookie_exchange(Arc::new(server), PEER).unwrap(),
    );

    let (mut conn, datagrams) = client_with_early_data(&client, &[b"zero rtt"]);
    assert_eq!(conn.early_data_alpn(), Some(&b"ticket"[..]));
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_without_cookie_exchange(Arc::new(other), PEER).unwrap(),
    );
    run_early(&mut Sim::perfect(), &mut conn, &mut srv, datagrams);
    assert!(!conn.is_early_data_accepted());
    assert!(srv.early.is_empty());
    assert_eq!(conn.alpn_protocol(), Some(&b"new"[..]));
    assert_eq!(conn.early_data_alpn(), Some(&b"ticket"[..]));
}

#[test]
fn early_data_skips_the_cookie_for_the_address_of_the_ticket() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );

    let (mut conn, datagrams) = client_with_early_data(&client, &[b"first", b"second"]);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    );
    let mut sim = Sim::perfect();
    run_early(&mut sim, &mut conn, &mut srv, datagrams);

    assert!(srv.conn.skipped_cookie_exchange());
    assert!(srv.conn.is_address_validated());
    assert!(conn.is_early_data_accepted() && srv.conn.is_early_data_accepted());
    assert_eq!(srv.early, [b"first".to_vec(), b"second".to_vec()]);
    // No HelloRetryRequest: the handshake resumed straight away.
    assert_eq!(srv.conn.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(conn.handshake_kind(), Some(HandshakeKind::Resumed));
}

/// Resumes with early data against `server`, which must answer with a
/// HelloRetryRequest: the early data is rejected, the handshake completes
/// and resumes.
fn assert_early_data_rejected(client: &Arc<ClientConfig>, server: dtls::ServerConnection) {
    let (mut conn, datagrams) = client_with_early_data(client, &[b"rejected"]);
    let mut srv = EarlyServer::new(server);
    let mut sim = Sim::perfect();
    run_early(&mut sim, &mut conn, &mut srv, datagrams);
    assert!(!conn.is_early_data_accepted());
    assert!(!srv.conn.is_early_data_accepted());
    assert!(!srv.conn.skipped_cookie_exchange());
    assert!(srv.early.is_empty());
    assert!(sim.server_received.is_empty());
    assert!(conn.send_early_data(b"late", &mut Vec::new()).is_err());
    // The ticket was only looked at before the cookie exchange: the second
    // ClientHello resumes with it.
    assert_eq!(srv.conn.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn early_data_from_another_address_gets_the_cookie_exchange() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    assert_early_data_rejected(
        &client,
        dtls::ServerConnection::new_with_settings(server, OTHER_PEER, skip_settings()).unwrap(),
    );
}

#[test]
fn early_data_without_the_setting_gets_the_cookie_exchange() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new(server.clone(), PEER).unwrap(),
    );
    assert_early_data_rejected(&client, dtls::ServerConnection::new(server, PEER).unwrap());
}

/// A DTLS 1.2 HelloVerifyRequest ends early data: the TLS 1.3 PSKs are not
/// offered again. DTLS 1.2 is still no answer to a 0-RTT offer (RFC 9846
/// §4.3.10).
#[cfg(feature = "tls12")]
#[test]
fn early_data_ends_at_a_hello_verify_request() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
    );
    let mut conn = dtls::ClientConnection::new_with_versions(
        client,
        server_name(),
        dtls::Versions::V1_2And1_3,
    )
    .unwrap();
    let now = Duration::from_secs(1000);
    let mut hello = client_datagrams(&mut conn, now).remove(0);
    conn.send_early_data(b"early", &mut Vec::new()).unwrap();
    assert!(early_export(&conn).is_ok());

    let acceptor = dtls::Acceptor::new_with_versions(server, dtls::Versions::V1_2).unwrap();
    let mut answer = Vec::new();
    let accepted = acceptor.accept(&mut hello, PEER, &mut answer, now).unwrap();
    assert!(matches!(accepted, dtls::Accepted::Retry));
    assert_eq!(answer[13], 3, "a HelloVerifyRequest");
    conn.read_datagram(&mut answer, now).unwrap();
    assert!(early_export(&conn).is_err());
    assert_eq!(conn.max_early_data(), None);
    assert_eq!(conn.early_data_bytes_left(), 0);
    assert!(conn.send_early_data(b"late", &mut Vec::new()).is_err());

    let mut hello = client_datagrams(&mut conn, now).remove(0);
    let dtls::Accepted::Connection(mut server) = acceptor
        .accept(&mut hello, PEER, &mut Vec::new(), now)
        .unwrap()
    else {
        panic!("the cookie is refused");
    };
    let mut flight = Vec::new();
    assert!(server.write_datagram(&mut flight, now).unwrap());
    assert_eq!(
        conn.read_datagram(&mut flight, now).unwrap_err(),
        browntls_core::PeerMisbehaved::OfferedEarlyDataWithOldProtocolVersion.into()
    );
}

#[test]
fn stateless_tickets_allow_no_early_data() {
    let (client, mut server) = early_configs();
    server.ticketer = prov::Ticketer::new().unwrap();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    // RFC 8446 §8.1: a stateless ticket is not single-use, so it carries
    // no max_early_data_size and the client offers no 0-RTT.
    let mut conn = dtls::ClientConnection::new(client, server_name()).unwrap();
    assert_eq!(conn.max_early_data(), None);
    assert!(conn.send_early_data(b"x", &mut Vec::new()).is_err());
    let mut pair = Pair {
        client: conn,
        server: dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    };
    pair.handshake(&mut Sim::perfect()).unwrap();
    assert!(!pair.server.skipped_cookie_exchange());
    assert!(!pair.client.is_early_data_accepted());
    assert_eq!(pair.server.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn a_replayed_ticket_gets_no_early_data() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"once"]);
    let replay = datagrams.clone();
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    run_early(&mut Sim::perfect(), &mut conn, &mut srv, datagrams);
    assert_eq!(srv.early, [b"once".to_vec()]);

    // The same ClientHello and early data again, from the same address:
    // the ticket is used up (RFC 8446 §8.1), so the cookie exchange takes
    // place and nothing early is read.
    let now = Duration::from_secs(1000);
    for mut replayed in [
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
        dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
    ] {
        for datagram in &replay {
            let received = replayed.read_datagram(&mut datagram.clone(), now).unwrap();
            assert!(received.early_data().is_empty() && received.app_data().is_empty());
        }
        assert!(!replayed.is_early_data_accepted());
        assert!(!replayed.skipped_cookie_exchange());
    }
    let acceptor = dtls::Acceptor::new_with_settings(server, skip_settings()).unwrap();
    let mut retry = Vec::new();
    assert!(matches!(
        acceptor
            .accept(&mut replay[0].clone(), PEER, &mut retry, now)
            .unwrap(),
        dtls::Accepted::Retry
    ));
}

#[test]
fn early_data_survives_loss_duplication_and_reordering() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"a", b"b", b"c", b"d"]);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    );
    // The ClientHello, then "a" twice, "b" after "d", "c" lost; later
    // datagrams are lost, duplicated or held in turn.
    let mut sim = Sim::new(
        Link::new(|n, _| match n {
            0 => Fate::Deliver,
            1 => Fate::Duplicate,
            2 => Fate::Hold,
            3 => Fate::Drop,
            4 => Fate::Deliver,
            n if n % 3 == 0 => Fate::Drop,
            n if n % 3 == 1 => Fate::Duplicate,
            _ => Fate::Hold,
        }),
        Link::new(|n, _| {
            if n % 4 == 1 {
                Fate::Drop
            } else {
                Fate::Deliver
            }
        }),
    );
    run_early(&mut sim, &mut conn, &mut srv, datagrams);
    assert!(conn.is_early_data_accepted());
    // The replay window drops the duplicate; nothing is retransmitted.
    assert_eq!(srv.early, [b"a".to_vec(), b"d".to_vec(), b"b".to_vec()]);
    assert!(sim.server_received.is_empty());
}

#[test]
fn early_data_after_the_finished_is_dropped() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
    );
    let (mut conn, mut datagrams) = client_with_early_data(&client, &[b"early", b"late"]);
    let mut late = datagrams.pop().unwrap();
    let replay = datagrams[1].clone();
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_without_cookie_exchange(server, PEER).unwrap(),
    );
    let mut sim = Sim::perfect();
    run_early(&mut sim, &mut conn, &mut srv, datagrams);
    assert_eq!(srv.early, [b"early".to_vec()]);

    // RFC 9147 §5.6: once the client's Finished is read, epoch 1 is not.
    let received = srv.conn.read_datagram(&mut late, sim.now).unwrap();
    assert!(received.early_data().is_empty() && received.app_data().is_empty());
    assert!(received.authenticated_records().is_empty());
    let received = srv
        .conn
        .read_datagram(&mut replay.clone(), sim.now)
        .unwrap();
    assert!(received.early_data().is_empty());
    // Early data is never acknowledged.
    assert!(!srv.conn.wants_write(sim.now));
    let mut out = Vec::new();
    assert!(!srv.conn.write_datagram(&mut out, sim.now).unwrap());
}

#[test]
fn too_much_early_data_fails_the_connection() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
    );
    // The ticket allows EARLY_LIMIT bytes; the server now reads fewer.
    let mut smaller = (*server).clone();
    smaller.max_early_data_size = 100;
    let (_conn, datagrams) = client_with_early_data(&client, &[&[1; 80], &[2; 80]]);
    let mut srv =
        dtls::ServerConnection::new_without_cookie_exchange(Arc::new(smaller), PEER).unwrap();
    let now = Duration::from_secs(1000);
    let mut datagrams = datagrams.into_iter();
    for mut datagram in datagrams.by_ref().take(2) {
        srv.read_datagram(&mut datagram, now).unwrap();
    }
    assert!(srv.is_early_data_accepted());
    let err = srv
        .read_datagram(&mut datagrams.next().unwrap(), now)
        .unwrap_err();
    assert_eq!(
        err,
        Error::PeerMisbehaved(browntls_core::PeerMisbehaved::TooMuchEarlyDataReceived)
    );
}

#[test]
fn the_amplification_limit_holds_until_the_address_is_validated() {
    let (client, mut server) = early_configs();
    server.send_half_rtt_data = true;
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"e"]);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    );
    let mut now = Duration::from_secs(1000);
    for mut datagram in datagrams {
        srv.read(&mut datagram, now).unwrap();
    }
    assert!(srv.conn.skipped_cookie_exchange() && !srv.conn.is_address_validated());

    // Half-RTT data beyond the limit is refused, and nothing is sent.
    let mut out = Vec::new();
    let big = vec![0; 3 * srv.received];
    assert!(srv.conn.send(&big, &mut out).is_err());
    assert!(out.is_empty());

    // The client hears nothing: the server's flight and its
    // retransmissions stop at three times what it received.
    let mut first_flight = Vec::new();
    while srv.write(&mut out, now) {
        first_flight.push(std::mem::take(&mut out));
    }
    let mut blocked = 0;
    for _ in 0..6 {
        let next = srv.conn.next_timeout().expect("a retransmission timer");
        assert!(next > now, "the timer does not spin");
        now = next;
        srv.conn.handle_timeout(now).unwrap();
        let before = srv.sent;
        while srv.write(&mut out, now) {
            out.clear();
        }
        if srv.sent == before {
            blocked += 1;
            assert!(!srv.conn.wants_write(now));
        }
    }
    assert!(blocked > 0, "the limit bound");
    assert!(srv.sent <= 3 * srv.received);
    assert!(srv.sent + 200 > 3 * srv.received);

    // The client answers the first flight: its handshake keys validate
    // its address, and everything continues.
    let mut sim = Sim::perfect();
    sim.now = now;
    for datagram in first_flight {
        sim.to_client.send(datagram);
    }
    sim.run(&mut *conn, &mut srv, settled).unwrap();
    assert!(srv.conn.is_address_validated());
    assert!(conn.is_early_data_accepted());
    assert_eq!(srv.early, [b"e".to_vec()]);
    srv.conn.send(&[0; 1000], &mut out).unwrap();
}

#[test]
fn the_acceptor_keeps_a_connection_only_for_an_address_bound_ticket() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let now = Duration::from_secs(1000);
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"via acceptor"]);
    let mut datagrams = datagrams.into_iter();
    let hello = datagrams.next().unwrap();

    // Without the setting, or from another address: a stateless retry.
    for (settings, address) in [
        (dtls::Settings::default(), PEER),
        (skip_settings(), OTHER_PEER),
    ] {
        let acceptor = dtls::Acceptor::new_with_settings(server.clone(), settings).unwrap();
        let mut retry = Vec::new();
        assert!(matches!(
            acceptor
                .accept(&mut hello.clone(), address, &mut retry, now)
                .unwrap(),
            dtls::Accepted::Retry
        ));
        assert!(!retry.is_empty());
    }

    // From the ticket's address: a connection, whose flight the caller
    // sends.
    let acceptor = dtls::Acceptor::new_with_settings(server, skip_settings()).unwrap();
    let mut out = Vec::new();
    let accepted = acceptor
        .accept(&mut hello.clone(), PEER, &mut out, now)
        .unwrap();
    let dtls::Accepted::Connection(accepted) = accepted else {
        panic!("{accepted:?}");
    };
    assert!(out.is_empty());
    assert!(accepted.skipped_cookie_exchange() && !accepted.is_address_validated());
    let mut srv = EarlyServer::new(*accepted);
    srv.received = hello.len();
    let mut sim = Sim::perfect();
    sim.now = now;
    run_early(&mut sim, &mut conn, &mut srv, datagrams.collect());
    assert!(conn.is_early_data_accepted());
    assert_eq!(srv.early, [b"via acceptor".to_vec()]);
}

#[test]
fn half_rtt_data_waits_for_the_flight_and_counts_against_the_limit() {
    let (client, mut server) = early_configs();
    server.send_half_rtt_data = true;
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"e"]);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    );
    let now = Duration::from_secs(1000);
    for mut datagram in datagrams {
        srv.read(&mut datagram, now).unwrap();
    }
    assert!(!srv.conn.is_address_validated());

    // Even a small datagram of half-RTT data waits for the handshake
    // flight, so that it cannot use up the allowance first.
    let mut out = Vec::new();
    assert!(srv.conn.send(b"too soon", &mut out).is_err());
    assert!(out.is_empty());
    let mut flight = Vec::new();
    while srv.write(&mut out, now) {
        flight.push(std::mem::take(&mut out));
    }
    assert!(!flight.is_empty());

    // Small datagrams then use up what the flight left of three times
    // what the server received.
    let mut half_rtt = Vec::new();
    while half_rtt.len() < 1000 {
        let mut out = Vec::new();
        if srv.conn.send(&[7; 32], &mut out).is_err() {
            assert!(out.is_empty());
            break;
        }
        srv.sent += out.len();
        half_rtt.push(out);
    }
    assert!(!half_rtt.is_empty(), "the flight left some allowance");
    assert!(srv.sent <= 3 * srv.received, "the limit bound");
    assert!(srv.sent + 64 > 3 * srv.received);
    let count = half_rtt.len();

    // The client reads the flight and the data; its handshake keys
    // validate its address, after which sending is not limited.
    let mut sim = Sim::perfect();
    sim.now = now;
    for datagram in flight.into_iter().chain(half_rtt) {
        sim.to_client.send(datagram);
    }
    sim.run(&mut *conn, &mut srv, settled).unwrap();
    assert!(srv.conn.is_address_validated());
    assert_eq!(sim.client_received, vec![vec![7; 32]; count]);
    srv.conn.send(&[0; 1000], &mut out).unwrap();
}

#[test]
fn early_data_is_rejected_when_the_server_selects_a_connection_id() {
    let cids = |settings: dtls::Settings| {
        settings.with_connection_ids(dtls::ConnectionIdPolicy::new(8, true).unwrap())
    };
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let mut conn = dtls::ClientConnection::new_with_settings(
        client,
        server_name(),
        cids(dtls::Settings::default()),
    )
    .unwrap();
    let mut datagrams = client_datagrams(&mut conn, Duration::from_secs(1000));
    assert_eq!(datagrams.len(), 1);
    let mut out = Vec::new();
    conn.send_early_data(b"no cid", &mut out).unwrap();
    datagrams.push(out);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, cids(skip_settings())).unwrap(),
    );
    let mut sim = Sim::perfect();
    run_early(&mut sim, &mut conn, &mut srv, datagrams);

    // Records sent before the ServerHello cannot carry the connection ID
    // the server selects: the early data is rejected and dropped, and the
    // handshake resumes (the cookie exchange is skipped all the same).
    assert!(conn.outbound_connection_id().is_some());
    assert!(!conn.is_early_data_accepted() && !srv.conn.is_early_data_accepted());
    assert!(early_export(&conn).is_err() && early_export(&srv.conn).is_err());
    assert!(srv.early.is_empty() && sim.server_received.is_empty());
    assert!(srv.conn.skipped_cookie_exchange() && srv.conn.is_address_validated());
    assert_eq!(srv.conn.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn the_acceptor_keeps_early_data_from_the_client_hello_datagram() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    let now = Duration::from_secs(1000);
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"shared", b"own"]);
    let mut datagrams = datagrams.into_iter();
    // Another client might put early data after its ClientHello.
    let mut first = datagrams.next().unwrap();
    first.extend(datagrams.next().unwrap());

    let acceptor = dtls::Acceptor::new_with_settings(server, skip_settings()).unwrap();
    let mut out = Vec::new();
    let accepted = acceptor
        .accept(&mut first.clone(), PEER, &mut out, now)
        .unwrap();
    let dtls::Accepted::Connection(mut accepted) = accepted else {
        panic!("{accepted:?}");
    };
    assert!(out.is_empty() && accepted.is_early_data_accepted());
    assert_eq!(accepted.take_acceptor_early_data(), [b"shared".to_vec()]);
    assert!(accepted.take_acceptor_early_data().is_empty());
    assert_eq!(early_export(&accepted).ok(), early_export(&conn).ok());
    assert!(early_export(&accepted).is_ok());

    let mut srv = EarlyServer::new(*accepted);
    srv.received = first.len();
    let mut sim = Sim::perfect();
    sim.now = now;
    run_early(&mut sim, &mut conn, &mut srv, datagrams.collect());
    assert!(conn.is_early_data_accepted());
    assert_eq!(srv.early, [b"own".to_vec()]);
    assert!(srv.conn.take_acceptor_early_data().is_empty());
}

/// A session cache whose `take` returns the session bound to another
/// address than `get` showed.
#[derive(Debug)]
struct Rebinding(Arc<dyn browntls_core::server::StoresServerSessions>);

impl browntls_core::server::StoresServerSessions for Rebinding {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.0.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut value = self.0.take(key)?;
        // The encoded session ends with the address of its ticket.
        assert!(value.ends_with(PEER), "the address ends the session");
        *value.last_mut().unwrap() ^= 1;
        Some(value)
    }

    fn can_cache(&self) -> bool {
        self.0.can_cache()
    }
}

#[test]
fn the_ticket_taken_must_still_be_bound_to_the_address() {
    let (client, mut server) = early_configs();
    server.session_storage = Arc::new(Rebinding(server.session_storage.clone()));
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );
    // The ticket looked bound to PEER, but the one taken is not: the
    // cookie exchange takes place after all, and the used-up ticket
    // resumes nothing.
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"rebound"]);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    );
    let mut sim = Sim::perfect();
    run_early(&mut sim, &mut conn, &mut srv, datagrams);
    assert!(!srv.conn.skipped_cookie_exchange());
    assert!(!conn.is_early_data_accepted() && !srv.conn.is_early_data_accepted());
    assert!(srv.early.is_empty());
    assert_eq!(
        srv.conn.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
}

#[test]
fn early_data_is_refused_when_not_possible() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    // No ticket yet.
    let mut conn = dtls::ClientConnection::new(client.clone(), server_name()).unwrap();
    assert_eq!(conn.max_early_data(), None);
    assert_eq!(conn.early_data_bytes_left(), 0);
    assert!(conn.send_early_data(b"x", &mut Vec::new()).is_err());
    obtain_tickets(
        &client,
        dtls::ServerConnection::new(server.clone(), PEER).unwrap(),
    );

    // Too much for the ticket, or for one datagram.
    let (mut conn, _) = client_with_early_data(&client, &[]);
    let max = conn.max_early_data().unwrap();
    assert!(max < EARLY_LIMIT as usize);
    let mut out = Vec::new();
    assert!(conn.send_early_data(&vec![0; max + 1], &mut out).is_err());
    assert!(out.is_empty());
    for _ in 0..EARLY_LIMIT as usize / max {
        conn.send_early_data(&vec![0; max], &mut out).unwrap();
        out.clear();
    }
    let left = conn.early_data_bytes_left();
    assert_eq!(left, EARLY_LIMIT as usize % max);
    assert!(conn.send_early_data(&vec![0; left + 1], &mut out).is_err());
    assert!(out.is_empty());

    // After a HelloRetryRequest.
    let (mut conn, mut datagrams) = client_with_early_data(&client, &[]);
    let mut srv = dtls::ServerConnection::new(server, PEER).unwrap();
    let now = Duration::from_secs(1000);
    srv.read_datagram(&mut datagrams[0], now).unwrap();
    let mut retry = Vec::new();
    assert!(srv.write_datagram(&mut retry, now).unwrap());
    conn.read_datagram(&mut retry, now).unwrap();
    assert_eq!(conn.max_early_data(), None);
    assert!(conn.send_early_data(b"x", &mut Vec::new()).is_err());

    // Disabled by the configuration.
    let mut disabled = (*client).clone();
    disabled.enable_early_data = false;
    let mut conn = dtls::ClientConnection::new(Arc::new(disabled), server_name()).unwrap();
    assert!(conn.send_early_data(b"x", &mut Vec::new()).is_err());
}

#[cfg(feature = "key-log")]
#[test]
fn early_traffic_secrets_are_logged() {
    #[derive(Debug, Default)]
    struct Labels(std::sync::Mutex<Vec<String>>);

    impl browntls_core::KeyLog for Labels {
        fn log(&self, label: &str, _: &[u8], _: &[u8]) {
            self.0.lock().unwrap().push(label.to_owned());
        }
    }

    let (client, mut server) = early_configs();
    let client_log = Arc::new(Labels::default());
    let server_log = Arc::new(Labels::default());
    let mut client = (*client).clone();
    client.key_log = client_log.clone();
    let client = Arc::new(client);
    server.key_log = server_log.clone();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
    );
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"logged"]);
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_without_cookie_exchange(server, PEER).unwrap(),
    );
    run_early(&mut Sim::perfect(), &mut conn, &mut srv, datagrams);
    assert!(srv.conn.is_early_data_accepted());
    for log in [&client_log, &server_log] {
        let labels = log.0.lock().unwrap();
        assert!(labels.iter().any(|l| l == "CLIENT_EARLY_TRAFFIC_SECRET"));
    }
}
