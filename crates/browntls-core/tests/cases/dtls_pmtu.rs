// Shared cases, included by `tests/dtls.rs` (RustCrypto provider) and
// `tests/dtls_native.rs` (native provider), after `cases/dtls.rs`.
//
// Datagram sizes and transmissions (RFC 9147 §4.4, §5.8.2, §5.8.3): the
// configured MTU, backing off when retransmissions go unanswered or the
// transport refuses a datagram as too big, the burst limit of ten records,
// and the retransmission timer following the round-trip time.

/// A server chain whose end-entity certificate names many hosts with
/// random-looking names, which certificate compression cannot shrink much:
/// the server's flight takes 30 or more records at 256 bytes.
fn large_chain() -> Chain {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let names: Vec<String> = (0..600)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            format!("{state:016x}.example")
        })
        .chain(["localhost".to_string()])
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    gen_chain(
        KeyType::EcdsaP256,
        &names,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    )
}

/// A pair whose connections start with `settings`.
fn pair_with(chain: &Chain, settings: dtls::Settings) -> Pair {
    let client = Arc::new(client_config(chain));
    let server = Arc::new(dtls_server_config(chain));
    Pair {
        client: dtls::ClientConnection::new_with_settings(client, server_name(), settings.clone())
            .unwrap(),
        server: dtls::ServerConnection::new_with_settings(server, PEER, settings).unwrap(),
    }
}

/// An endpoint that notes the most datagrams it wrote in one go, and the
/// datagrams it wrote in all.
struct Bursts<'a, E: Endpoint + ?Sized> {
    inner: &'a mut E,
    current: usize,
    largest: usize,
    total: usize,
}

impl<'a, E: Endpoint + ?Sized> Bursts<'a, E> {
    fn new(inner: &'a mut E) -> Self {
        Self {
            inner,
            current: 0,
            largest: 0,
            total: 0,
        }
    }
}

impl<E: Endpoint + ?Sized> Endpoint for Bursts<'_, E> {
    fn write(&mut self, out: &mut Vec<u8>, now: Duration) -> bool {
        let wrote = self.inner.write(out, now);
        if wrote {
            self.current += 1;
            self.total += 1;
            self.largest = self.largest.max(self.current);
        } else {
            self.current = 0;
        }
        wrote
    }

    fn read(&mut self, datagram: &mut [u8], now: Duration) -> Result<Vec<Vec<u8>>, Error> {
        self.inner.read(datagram, now)
    }

    fn timeout(&self) -> Option<Duration> {
        self.inner.timeout()
    }

    fn on_timeout(&mut self, now: Duration) -> Result<(), Error> {
        self.inner.on_timeout(now)
    }

    fn handshaking(&self) -> bool {
        self.inner.handshaking()
    }
}

/// An endpoint behind a transport that refuses datagrams above `limit` as
/// too big, as the UDP adapters see `EMSGSIZE`.
struct TooBig<'a, D: SideData> {
    inner: &'a mut dtls::ConnectionCommon<D>,
    limit: usize,
    refused: usize,
}

impl<D: SideData> Endpoint for TooBig<'_, D> {
    fn write(&mut self, out: &mut Vec<u8>, now: Duration) -> bool {
        loop {
            if !self.inner.write_datagram(out, now).unwrap() {
                return false;
            }
            if out.len() <= self.limit {
                return true;
            }
            assert!(self.inner.datagram_too_big(out.len()));
            self.refused += 1;
            out.clear();
        }
    }

    fn read(&mut self, datagram: &mut [u8], now: Duration) -> Result<Vec<Vec<u8>>, Error> {
        Endpoint::read(&mut *self.inner, datagram, now)
    }

    fn timeout(&self) -> Option<Duration> {
        self.inner.next_timeout()
    }

    fn on_timeout(&mut self, now: Duration) -> Result<(), Error> {
        self.inner.handle_timeout(now)
    }

    fn handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }
}

fn at_most(limit: usize) -> Link {
    Link::new(move |_, d| {
        assert!(d.len() <= limit, "{} > {limit}", d.len());
        Fate::Deliver
    })
}

#[test]
fn a_large_flight_goes_out_ten_records_at_a_time() {
    let chain = large_chain();
    let settings = dtls::Settings::default().with_mtu(256).unwrap();
    let mut pair = pair_with(&chain, settings);
    assert_eq!(pair.server.mtu(), 256);
    let mut sim = Sim::new(at_most(256), at_most(256));
    let mut server = Bursts::new(&mut *pair.server);
    sim.run(&mut *pair.client, &mut server, settled).unwrap();
    // RFC 9147 §5.8.3: no more than ten records in one transmission; a
    // record is at least as many as a datagram.
    assert!(server.total > 30, "{}", server.total);
    assert!(server.largest <= 10, "{}", server.largest);
    assert_dtls13(&pair);
    pair.exchange(&mut sim, "bursts");
}

#[test]
fn a_large_flight_survives_loss_at_the_smallest_mtu() {
    let chain = large_chain();
    for seed in 1..=6u64 {
        let settings = dtls::Settings::default().with_mtu(256).unwrap();
        let mut pair = pair_with(&chain, settings);
        let policy = move |salt: u64| {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ salt;
            move |_: usize, _: &[u8]| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                match state % 10 {
                    0 | 1 => Fate::Drop,
                    2 => Fate::Duplicate,
                    3 => Fate::Hold,
                    4 => Fate::Corrupt,
                    _ => Fate::Deliver,
                }
            }
        };
        let mut sim = Sim::new(Link::new(policy(1)), Link::new(policy(2)));
        pair.handshake(&mut sim)
            .unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
        assert_dtls13(&pair);
        let mut sim2 = Sim::perfect();
        sim2.now = sim.now;
        pair.exchange(&mut sim2, &format!("seed {seed}"));
    }
}

#[test]
fn the_acceptor_admits_servers_at_the_configured_mtu() {
    let chain = server_chain(KeyType::EcdsaP256);
    let client_config = Arc::new(client_config(&chain));
    let server_config = Arc::new(dtls_server_config(&chain));
    let settings = dtls::Settings::default().with_mtu(400).unwrap();
    let acceptor = dtls::Acceptor::new_with_settings(server_config, settings).unwrap();
    let now = Duration::from_secs(5);
    // The client's ClientHello must stay whole for the stateless acceptor.
    let mut client = dtls::ClientConnection::new(client_config, server_name()).unwrap();
    let mut first = client_datagrams(&mut client, now);
    let mut retry = Vec::new();
    let accepted = acceptor.accept(&mut first[0], PEER, &mut retry, now);
    assert!(matches!(accepted.unwrap(), dtls::Accepted::Retry));
    client.read_datagram(&mut retry, now).unwrap();
    let mut server: Option<dtls::ServerConnection> = None;
    for mut datagram in client_datagrams(&mut client, now) {
        match &mut server {
            Some(server) => {
                server.read_datagram(&mut datagram, now).unwrap();
            }
            None => match acceptor
                .accept(&mut datagram, PEER, &mut Vec::new(), now)
                .unwrap()
            {
                dtls::Accepted::Connection(conn) => server = Some(*conn),
                other => panic!("{other:?}"),
            },
        }
    }
    let server = server.expect("the cookie came back");
    assert_eq!(server.mtu(), 400);
    let mut pair = Pair { client, server };
    let mut sim = Sim::new(Link::perfect(), at_most(400));
    sim.now = now;
    pair.handshake(&mut sim).unwrap();
    assert_dtls13(&pair);
}

#[test]
fn unanswered_flights_back_off_to_smaller_datagrams() {
    let chain = server_chain(KeyType::EcdsaP256);
    let settings = dtls::Settings::default().with_mtu(1400).unwrap();
    let mut pair = pair_with(&chain, settings);
    // A path to the client that carries 600 bytes, which nobody told the
    // server. (A ClientHello keeps its size: the client's path is wide.)
    let path = |_: usize, d: &[u8]| {
        if d.len() > 600 {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    };
    let mut sim = Sim::new(Link::perfect(), Link::new(path));
    let start = sim.now;
    pair.handshake(&mut sim).unwrap();
    assert_dtls13(&pair);
    // Two retransmissions at 1400 bytes, one at 1200, then 548 bytes:
    // after the timeouts of 1, 2, 4 and 8 seconds.
    assert!(
        sim.now - start < Duration::from_secs(30),
        "{:?}",
        sim.now - start
    );
    // Application data keeps the configured size.
    assert_eq!(pair.server.mtu(), 1400);
    pair.exchange(&mut sim, "backed off");
}

#[test]
fn a_datagram_too_big_is_fragmented_again_at_once() {
    let chain = large_chain();
    let mut pair = pair_with(&chain, dtls::Settings::default());
    let mut sim = Sim::new(at_most(600), at_most(600));
    let start = sim.now;
    let mut client = TooBig {
        inner: &mut pair.client,
        limit: 600,
        refused: 0,
    };
    let mut server = TooBig {
        inner: &mut pair.server,
        limit: 600,
        refused: 0,
    };
    sim.run(&mut client, &mut server, settled).unwrap();
    assert!(server.refused > 0);
    // Nothing waited for a retransmission timeout.
    assert!(
        sim.now - start < Duration::from_secs(1),
        "{:?}",
        sim.now - start
    );
    assert_dtls13(&pair);
    // Nothing is smaller than 256 bytes.
    let mut pair = pair_with(&chain, dtls::Settings::default().with_mtu(256).unwrap());
    assert!(!pair.client.datagram_too_big(256));
    assert!(!pair.server.datagram_too_big(256));
}

/// A datagram refused after [`dtls::ConnectionCommon::set_mtu`] made the
/// output smaller is written again at that size, the smallest one included,
/// also where heartbeats were negotiated: it is not taken for one.
#[test]
fn a_datagram_from_before_a_smaller_mtu_is_written_again() {
    let chain = large_chain();
    let allowed = Some(browntls_core::heartbeat::HeartbeatMode::PeerAllowedToSend);
    for (mtu, heartbeat) in [(400, None), (256, None), (400, allowed), (256, allowed)] {
        let mut client = client_config(&chain);
        client.heartbeat = heartbeat;
        let mut server = dtls_server_config(&chain);
        server.heartbeat = heartbeat;
        let mut pair = Pair {
            client: dtls::ClientConnection::new(Arc::new(client), server_name()).unwrap(),
            server: dtls::ServerConnection::new(Arc::new(server), PEER).unwrap(),
        };
        let now = Duration::from_secs(1000);
        // Until the server starts the flight that holds its certificate:
        // a ServerHello with a hybrid key share fills a datagram.
        let mut datagram = Vec::new();
        'flight: loop {
            datagram.clear();
            while pair.client.write_datagram(&mut datagram, now).unwrap() {
                pair.server.read_datagram(&mut datagram, now).unwrap();
                datagram.clear();
            }
            while pair.server.write_datagram(&mut datagram, now).unwrap() {
                if datagram.len() > 1000 {
                    break 'flight;
                }
                pair.client.read_datagram(&mut datagram, now).unwrap();
                datagram.clear();
            }
        }

        pair.server.set_mtu(mtu).unwrap();
        assert!(pair.server.datagram_too_big(datagram.len()));
        let mut largest = 0;
        loop {
            datagram.clear();
            if !pair.server.write_datagram(&mut datagram, now).unwrap() {
                break;
            }
            largest = largest.max(datagram.len());
            pair.client.read_datagram(&mut datagram, now).unwrap();
        }
        // The new size, not one step below it.
        assert!((mtu - 50..=mtu).contains(&largest), "{mtu}: {largest}");

        let mut sim = Sim::new(at_most(1200), at_most(mtu));
        let start = sim.now;
        pair.handshake(&mut sim).unwrap();
        // The lost datagram did not wait for a retransmission timeout.
        assert!(sim.now - start < Duration::from_secs(1), "{mtu}");
        // At the current size a refusal still steps down, to the minimum.
        assert_eq!(pair.server.datagram_too_big(mtu), mtu > 256);
    }
}

#[test]
fn the_timer_follows_the_round_trip_time() {
    let chain = server_chain(KeyType::EcdsaP256);
    let settings = dtls::Settings::default()
        .with_initial_retransmission_timeout(Duration::from_millis(400))
        .unwrap();
    let mut pair = pair_with(&chain, settings);
    let mut sim = Sim::perfect();
    let start = sim.now;
    let mut out = Vec::new();
    assert!(pair.client.write_datagram(&mut out, start).unwrap());
    sim.to_server.inbox.push_back(out);
    assert_eq!(
        pair.client.next_timeout(),
        Some(start + Duration::from_millis(400))
    );
    assert_eq!(pair.client.rtt_estimate(), None);
    pair.handshake(&mut sim).unwrap();
    // The virtual clock stood still: protected answers measured nothing.
    assert_eq!(pair.client.rtt_estimate(), Some(Duration::ZERO));
    assert_eq!(pair.server.rtt_estimate(), Some(Duration::ZERO));

    // A KeyUpdate acknowledged 80 ms later.
    let t = sim.now + Duration::from_secs(1);
    pair.client.refresh_traffic_keys().unwrap();
    let mut update = Vec::new();
    assert!(pair.client.write_datagram(&mut update, t).unwrap());
    // 1.5 times nothing, but at least 100 ms.
    assert_eq!(
        pair.client.next_timeout(),
        Some(t + Duration::from_millis(100))
    );
    let half = t + Duration::from_millis(40);
    pair.server.read_datagram(&mut update, half).unwrap();
    let mut ack = Vec::new();
    assert!(pair.server.write_datagram(&mut ack, half).unwrap());
    pair.client
        .read_datagram(&mut ack, t + Duration::from_millis(80))
        .unwrap();
    assert_eq!(pair.client.rtt_estimate(), Some(Duration::from_millis(80)));
    // Only the ACK of the server's own KeyUpdate is left.
    client_datagrams(&mut pair.client, t + Duration::from_millis(80));
    assert_eq!(pair.client.next_timeout(), None);

    let t = t + Duration::from_secs(1);
    pair.client.refresh_traffic_keys().unwrap();
    let mut update = Vec::new();
    assert!(pair.client.write_datagram(&mut update, t).unwrap());
    assert_eq!(
        pair.client.next_timeout(),
        Some(t + Duration::from_millis(120))
    );
}
