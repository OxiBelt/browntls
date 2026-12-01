// Cases for the native provider (HPKE) and the `key-log` feature, included
// by `tests/dtls_native.rs` after `cases/dtls_ech.rs`, whose helpers they
// use.
//
// The ECH records of the key log (RFC 9850 §2.3) over DTLS 1.3:
// `ECH_SECRET` and `ECH_CONFIG`, which side writes them and under which
// random, through retransmissions, the cookie exchange and the stateless
// acceptor. `ech_native/key_log.rs` covers TLS.

#[cfg(feature = "key-log")]
mod dtls_ech_key_log {
    use std::sync::Mutex;

    use super::*;

    /// `(label, client_random, value)` as handed to the key log.
    type Record = (String, Vec<u8>, Vec<u8>);

    #[derive(Debug, Default)]
    struct Log(Mutex<Vec<Record>>);

    impl browntls_core::KeyLog for Log {
        fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
            self.0.lock().unwrap().push((
                label.to_string(),
                client_random.to_vec(),
                secret.to_vec(),
            ));
        }
    }

    impl Log {
        /// The ECH records, in the order written.
        fn ech(&self) -> Vec<Record> {
            let records = self.0.lock().unwrap();
            records
                .iter()
                .filter(|(label, ..)| label.starts_with("ECH_"))
                .cloned()
                .collect()
        }

        /// The distinct randoms that identify the TLS secrets.
        fn tls_randoms(&self) -> Vec<Vec<u8>> {
            let records = self.0.lock().unwrap();
            let mut randoms: Vec<Vec<u8>> = records
                .iter()
                .filter(|(label, ..)| !label.starts_with("ECH_"))
                .map(|(_, random, _)| random.clone())
                .collect();
            randoms.sort();
            randoms.dedup();
            randoms
        }

        /// Asserts that the ECH records are pairs of an `ECH_SECRET` and
        /// then an `ECH_CONFIG` holding `config`, all identified by
        /// `outer`. Returns the secret of each pair.
        fn pairs(&self, outer: &[u8], config: &[u8]) -> Vec<Vec<u8>> {
            let ech = self.ech();
            assert_eq!(ech.len() % 2, 0, "{ech:?}");
            ech.chunks(2)
                .map(|pair| {
                    let (label, random, secret) = &pair[0];
                    assert_eq!(label, "ECH_SECRET");
                    assert_eq!(random, outer, "not under the outer random");
                    assert_eq!(
                        pair[1],
                        ("ECH_CONFIG".to_string(), outer.to_vec(), config.to_vec())
                    );
                    secret.clone()
                })
                .collect()
        }

        /// Asserts that the ECH records are exactly one pair (see
        /// [`Self::pairs`]) and returns its secret.
        fn one_pair(&self, outer: &[u8], config: &[u8]) -> Vec<u8> {
            let secrets = self.pairs(outer, config);
            assert_eq!(secrets.len(), 1, "expected one ECH_SECRET and ECH_CONFIG");
            secrets[0].clone()
        }
    }

    fn logs() -> (Arc<Log>, Arc<Log>) {
        (Arc::default(), Arc::default())
    }

    fn client_logging(config: Arc<ClientConfig>, log: &Arc<Log>) -> Arc<ClientConfig> {
        let mut config = (*config).clone();
        config.key_log = log.clone();
        Arc::new(config)
    }

    fn server_logging(config: Arc<ServerConfig>, log: &Arc<Log>) -> Arc<ServerConfig> {
        let mut config = (*config).clone();
        config.key_log = log.clone();
        Arc::new(config)
    }

    /// The random of the ClientHello that starts `datagram`, unfragmented:
    /// after the record header (13 bytes), the handshake header (12) and
    /// the version (2).
    fn hello_random(datagram: &[u8]) -> Vec<u8> {
        assert_eq!((datagram[0], datagram[13]), (22, 1), "not a ClientHello");
        datagram[27..59].to_vec()
    }

    /// The only `ECHConfig` of `keys`: its list without the length prefix.
    fn only_config(keys: &EchServerConfig) -> &[u8] {
        &keys.ech_config_list()[2..]
    }

    /// A link that keeps a copy of every datagram sent over it and drops
    /// the n-th when `drop(n)`.
    fn recording(sent: &Arc<Mutex<Vec<Vec<u8>>>>, drop: fn(usize) -> bool) -> Link {
        let sent = sent.clone();
        Link::new(move |n, datagram| {
            sent.lock().unwrap().push(datagram.to_vec());
            match drop(n) {
                true => Fate::Drop,
                false => Fate::Deliver,
            }
        })
    }

    #[test]
    fn dtls_accepted_ech_logs_one_pair_on_each_side_under_the_outer_random() {
        let certs = EchCerts::new();
        let keys = ech_keys(40);
        // With and without the cookie exchange; the first ClientHello
        // lost, and the HelloRetryRequest lost so that the server reads
        // the first ClientHello twice.
        type Loss = fn(usize) -> bool;
        let cases: [(bool, Loss, Loss); 4] = [
            (true, |_| false, |_| false),
            (false, |_| false, |_| false),
            (true, |n| n == 0, |_| false),
            (true, |_| false, |n| n == 0),
        ];
        for (i, (cookie, lose_to_server, lose_to_client)) in cases.into_iter().enumerate() {
            let (client_log, server_log) = logs();
            let mut pair = ech_pair(
                client_logging(certs.client(ech_enable(&keys)), &client_log),
                server_logging(certs.server(&keys), &server_log),
                cookie,
            );
            let to_server = Arc::default();
            let to_client = Arc::default();
            let mut sim = Sim::new(
                recording(&to_server, lose_to_server),
                recording(&to_client, lose_to_client),
            );
            pair.handshake(&mut sim)
                .unwrap_or_else(|e| panic!("case {i}: {e:?}"));
            assert_ech_accepted(&pair);

            let sent = to_server.lock().unwrap();
            let outer = hello_random(&sent[0]);
            if lose_to_server(0) || lose_to_client(0) {
                // The retransmitted first ClientHello carries the same
                // outer random.
                assert_eq!(hello_random(&sent[1]), outer, "case {i}");
            }
            // Each side logged the offer once, with the same KEM secret.
            let secret = client_log.one_pair(&outer, only_config(&keys));
            assert_eq!(
                server_log.one_pair(&outer, only_config(&keys)),
                secret,
                "case {i}"
            );
            // The TLS secrets are under the inner ClientHello's random.
            let inner = client_log.tls_randoms();
            assert_eq!(inner.len(), 1, "case {i}");
            assert_ne!(inner[0], outer);
            assert_eq!(server_log.tls_randoms(), inner);
        }
    }

    #[test]
    fn dtls_ech_acceptor_logs_the_accepted_offer_once_per_connection() {
        let certs = EchCerts::new();
        let keys = ech_keys(41);
        let (client_log, server_log) = logs();
        let acceptor =
            dtls::Acceptor::new(server_logging(certs.server(&keys), &server_log)).unwrap();
        let now = Duration::from_secs(5);
        let mut client = ech_client(client_logging(certs.client(ech_enable(&keys)), &client_log));
        let first = client_datagrams(&mut client, now);
        assert_eq!(first.len(), 1);
        let outer = hello_random(&first[0]);
        // The client logs with its offer, before any answer.
        let secret = client_log.one_pair(&outer, only_config(&keys));
        assert!(server_log.ech().is_empty());

        let mut retry = Vec::new();
        let mut server = match acceptor
            .accept(&mut first[0].clone(), PEER, &mut retry, now)
            .unwrap()
        {
            dtls::Accepted::EchRetry(conn) => *conn,
            other => panic!("{other:?}"),
        };
        assert_eq!(server_log.one_pair(&outer, only_config(&keys)), secret);
        // The kept connection answers a retransmitted first ClientHello
        // without opening the offer again.
        server.read_datagram(&mut first[0].clone(), now).unwrap();
        assert_eq!(ech_server_datagrams(&mut server, now).len(), 1);
        assert_eq!(server_log.pairs(&outer, only_config(&keys)).len(), 1);

        client.read_datagram(&mut retry, now).unwrap();
        for mut datagram in client_datagrams(&mut client, now) {
            server.read_datagram(&mut datagram, now).unwrap();
        }
        let mut pair = Pair { client, server };
        let mut sim = Sim::perfect();
        sim.now = now;
        pair.handshake(&mut sim).unwrap();
        assert_ech_accepted(&pair);
        // The second ClientHello reused the HPKE context: still one pair
        // on each side.
        assert_eq!(client_log.one_pair(&outer, only_config(&keys)), secret);
        assert_eq!(server_log.one_pair(&outer, only_config(&keys)), secret);
        assert_eq!(server_log.tls_randoms(), client_log.tls_randoms());
    }

    /// Pins current behaviour: the acceptor keeps nothing between first
    /// ClientHellos, so each one whose offer it accepts makes a new
    /// connection that opens the offer and logs it, before the client's
    /// address is validated. A retransmitted (or replayed, or spoofed)
    /// first ClientHello that reaches the acceptor rather than the kept
    /// connection logs the same pair again.
    #[test]
    fn dtls_ech_acceptor_logs_each_accepted_first_hello_before_validation() {
        let certs = EchCerts::new();
        let keys = ech_keys(42);
        let (client_log, server_log) = logs();
        let acceptor =
            dtls::Acceptor::new(server_logging(certs.server(&keys), &server_log)).unwrap();
        let now = Duration::from_secs(5);
        let mut client = ech_client(client_logging(certs.client(ech_enable(&keys)), &client_log));
        let first = client_datagrams(&mut client, now);
        let outer = hello_random(&first[0]);
        let secret = client_log.one_pair(&outer, only_config(&keys));
        for (n, address) in [PEER, PEER, OTHER_PEER].into_iter().enumerate() {
            let mut retry = Vec::new();
            match acceptor
                .accept(&mut first[0].clone(), address, &mut retry, now)
                .unwrap()
            {
                dtls::Accepted::EchRetry(_) => {}
                other => panic!("{other:?}"),
            }
            assert!(!retry.is_empty());
            let secrets = server_log.pairs(&outer, only_config(&keys));
            assert_eq!(secrets, vec![secret.clone(); n + 1]);
        }
        // The client logged its offer once.
        assert_eq!(client_log.pairs(&outer, only_config(&keys)).len(), 1);
    }

    #[test]
    fn dtls_rejected_ech_is_logged_by_the_client_alone() {
        let certs = EchCerts::new();
        let offered = ech_keys(43);
        // A key of another identifier; one of the offer's identifier, which
        // fails to open the payload; trial decryption with other keys.
        let key = |id| EchServerKey::generate(id, ECH_PUBLIC, 32, ALL_SUPPORTED_SUITES).unwrap();
        let trial = Arc::new(
            EchServerConfig::new(vec![key(44), key(45)])
                .unwrap()
                .with_trial_decryption(),
        );
        for server_keys in [ech_keys(44), ech_keys(43), trial] {
            let (client_log, server_log) = logs();
            let mut pair = ech_pair(
                client_logging(certs.client(ech_enable(&offered)), &client_log),
                server_logging(certs.server(&server_keys), &server_log),
                true,
            );
            let to_server = Arc::default();
            let mut sim = Sim::new(recording(&to_server, |_| false), Link::perfect());
            match pair.handshake(&mut sim) {
                Err(Failure::Client(Error::RejectedEch(rejected))) => {
                    assert_eq!(
                        rejected.retry_configs(),
                        Some(server_keys.ech_config_list())
                    );
                }
                other => panic!("{other:?}"),
            }
            let outer = hello_random(&to_server.lock().unwrap()[0]);
            // RFC 9850 §2.3: the client logs whatever the server answers.
            client_log.one_pair(&outer, only_config(&offered));
            // The server decrypted nothing.
            assert!(server_log.ech().is_empty(), "{:?}", server_log.ech());
            // The connection went on with the outer ClientHello.
            assert_eq!(client_log.tls_randoms(), core::slice::from_ref(&outer));
            assert_eq!(server_log.tls_randoms(), core::slice::from_ref(&outer));
        }
    }

    #[test]
    fn dtls_grease_ech_is_not_logged() {
        let certs = EchCerts::new();
        let keys = ech_keys(46);
        for cookie in [true, false] {
            let (client_log, server_log) = logs();
            let server = server_logging(certs.server(&keys), &server_log);
            let server = match cookie {
                true => dtls::ServerConnection::new(server, PEER),
                false => dtls::ServerConnection::new_without_cookie_exchange(server, PEER),
            };
            let mut pair = Pair {
                client: public_client(client_logging(certs.client(ech_grease()), &client_log)),
                server: server.unwrap(),
            };
            let mut sim = Sim::perfect();
            pair.handshake(&mut sim).unwrap();
            assert_eq!(pair.client.ech_status(), EchStatus::Grease);
            assert!(client_log.ech().is_empty());
            assert!(server_log.ech().is_empty());
            assert_eq!(client_log.tls_randoms().len(), 1);
        }
    }
}
