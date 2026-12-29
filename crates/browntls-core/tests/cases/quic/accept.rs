// Choosing the server configuration from the ClientHello over QUIC
// (`quic::Acceptor`, `quic::Accepted`): the choice by server name and ALPN,
// byte-by-byte input, HelloRetryRequest, 0-RTT decided on the accepted
// hello, and the refusals of the acceptor and of `into_connection`.
//
// Included by `cases/quic.rs`, which holds the imports and the handshake
// plumbing.

/// Picks the configuration and transport parameters for an accepted
/// ClientHello; it may also set 0-RTT options on it.
type Choose = Box<dyn FnMut(&mut bq::Accepted) -> (Arc<browntls_core::ServerConfig>, Vec<u8>)>;

/// A QUIC server that reads the first ClientHello with an `Acceptor` and
/// becomes a `ServerConnection` with what `choose` picks.
struct AcceptingServer {
    acceptor: bq::Acceptor,
    choose: Choose,
    conn: Option<bq::Connection>,
    /// The alert of a failed acceptor or `into_connection`.
    failed_alert: Option<u8>,
    /// Stored with the tickets the connection issues.
    resumption_data: Option<Vec<u8>>,
}

impl AcceptingServer {
    fn new(
        choose: impl FnMut(&mut bq::Accepted) -> (Arc<browntls_core::ServerConfig>, Vec<u8>) + 'static,
    ) -> Self {
        Self {
            acceptor: bq::Acceptor::new(bq::Version::V1),
            choose: Box::new(choose),
            conn: None,
            failed_alert: None,
            resumption_data: None,
        }
    }

    /// Calls `set_resumption_data` on the connection once it exists.
    fn with_resumption_data(mut self, data: &[u8]) -> Self {
        self.resumption_data = Some(data.to_vec());
        self
    }

    fn conn(&self) -> &bq::Connection {
        self.conn.as_ref().expect("no ClientHello accepted yet")
    }
}

impl Endpoint for AcceptingServer {
    fn write_hs(&mut self, buf: &mut Vec<u8>) -> Option<Change> {
        Endpoint::write_hs(self.conn.as_mut()?, buf)
    }
    fn read_hs(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(conn) = &mut self.conn {
            return Endpoint::read_hs(conn, data);
        }
        let failed = |(err, alert): (Error, Option<AlertDescription>), slot: &mut Option<u8>| {
            *slot = alert.map(u8::from);
            format!("{err:?}")
        };
        let accepted = match self.acceptor.read_hs(data) {
            Ok(Some(accepted)) => accepted,
            Ok(None) => return Ok(()),
            Err(err) => return Err(failed(err, &mut self.failed_alert)),
        };
        let mut accepted = accepted;
        let (config, params) = (self.choose)(&mut accepted);
        match accepted.into_connection(config, params) {
            Ok(mut conn) => {
                if let Some(data) = &self.resumption_data {
                    conn.set_resumption_data(data);
                }
                self.conn = Some(bq::Connection::Server(conn));
                Ok(())
            }
            Err(err) => Err(failed(err, &mut self.failed_alert)),
        }
    }
    fn handshaking(&self) -> bool {
        self.conn.as_ref().is_none_or(|c| c.is_handshaking())
    }
    fn params(&self) -> Option<Vec<u8>> {
        self.conn.as_ref()?.params()
    }
    fn alpn(&self) -> Option<Vec<u8>> {
        self.conn.as_ref()?.alpn()
    }
    fn alert(&self) -> Option<u8> {
        match &self.conn {
            Some(conn) => Endpoint::alert(conn),
            None => self.failed_alert,
        }
    }
    fn zero_rtt(&self) -> Option<Dir> {
        self.conn.as_ref()?.zero_rtt()
    }
    fn early_accepted(&self) -> bool {
        self.conn().early_accepted()
    }
    fn resumed(&self) -> bool {
        self.conn().resumed()
    }
    fn exporter(&self) -> [u8; 32] {
        self.conn().exporter()
    }
    fn tls_records_pending(&self) -> bool {
        self.conn().tls_records_pending()
    }
    fn peer_certified(&self) -> bool {
        self.conn().peer_certified()
    }
    fn negotiated_group(&self) -> Option<browntls_core::NamedGroup> {
        self.conn.as_ref()?.negotiated_group()
    }
    fn ech(&self) -> Option<QuicEchStatus> {
        self.conn.as_ref()?.ech()
    }
    fn sni(&self) -> Option<String> {
        self.conn.as_ref()?.sni()
    }
}

/// What a test saw of an accepted ClientHello.
#[derive(Debug, Default, PartialEq)]
struct HelloSeen {
    server_name: Option<String>,
    alpn: Vec<Vec<u8>>,
    transport_parameters: Vec<u8>,
}

impl HelloSeen {
    fn of(accepted: &bq::Accepted) -> Self {
        let hello = accepted.client_hello();
        Self {
            server_name: hello.server_name().map(str::to_owned),
            alpn: hello
                .alpn()
                .map(|protocols| protocols.map(<[u8]>::to_vec).collect())
                .unwrap_or_default(),
            transport_parameters: accepted.quic_transport_parameters().to_vec(),
        }
    }
}

type SeenLog = Arc<std::sync::Mutex<Vec<HelloSeen>>>;

#[test]
fn acceptor_chooses_the_configuration_from_the_client_hello() {
    init_logging();
    // Two services behind one QUIC endpoint, told apart by ALPN, each with
    // its own certificate, ALPN list and transport parameters.
    let h3_chain = server_chain(KeyType::EcdsaP256);
    let doq_chain = server_chain(KeyType::Ed25519);
    let h3_config = Arc::new(b_server_config(&h3_chain));
    let mut doq_config = b_server_config(&doq_chain);
    doq_config.alpn_protocols = vec![b"doq".to_vec()];
    let doq_config = Arc::new(doq_config);
    const DOQ_PARAMS: &[u8] = b"doq transport parameters";

    for (protocol, chain) in [(ALPN, &h3_chain), (&b"doq"[..], &doq_chain)] {
        let mut client_config = b_client_config(chain);
        client_config.alpn_protocols = vec![protocol.to_vec()];
        let mut client = b_client(&Arc::new(client_config));
        let seen = SeenLog::default();
        let log = seen.clone();
        let (h3, doq) = (h3_config.clone(), doq_config.clone());
        let mut server = Peer::new(AcceptingServer::new(move |accepted| {
            let hello = HelloSeen::of(accepted);
            let choice = if hello.alpn.iter().any(|p| p == b"doq") {
                (doq.clone(), DOQ_PARAMS.to_vec())
            } else {
                (h3.clone(), SERVER_PARAMS.to_vec())
            };
            log.lock().unwrap().push(hello);
            choice
        }));
        handshake(&mut client, &mut server).unwrap();

        assert_eq!(
            *seen.lock().unwrap(),
            [HelloSeen {
                server_name: Some("localhost".to_owned()),
                alpn: vec![protocol.to_vec()],
                transport_parameters: CLIENT_PARAMS.to_vec(),
            }]
        );
        assert_eq!(client.conn.alpn().as_deref(), Some(protocol));
        assert_eq!(server.conn.alpn().as_deref(), Some(protocol));
        assert_eq!(server.conn.sni().as_deref(), Some("localhost"));
        if protocol == ALPN {
            assert_full_handshake(&mut client, &mut server);
        } else {
            // The pinned verifier accepted the doq certificate, and the
            // client got the doq transport parameters.
            assert_eq!(client.conn.params().as_deref(), Some(DOQ_PARAMS));
            assert_eq!(server.conn.params().as_deref(), Some(CLIENT_PARAMS));
            assert_keys_match(&mut client, &mut server);
        }
        assert!(!server.conn.tls_records_pending());
    }
}

#[test]
fn acceptor_reads_a_client_hello_byte_by_byte() {
    let chain = server_chain(KeyType::EcdsaP256);
    let server_config = Arc::new(b_server_config(&chain));
    let mut client = b_client(&Arc::new(b_client_config(&chain)));
    client.poll();
    let (_, hello) = client.outbox.remove(0);
    assert!(client.outbox.is_empty());

    let mut acceptor = bq::Acceptor::new(bq::Version::V1);
    let (last, head) = hello.split_last().unwrap();
    for byte in head {
        assert!(acceptor.read_hs(&[*byte]).unwrap().is_none());
    }
    // Nothing read yet counts as a ClientHello.
    assert!(acceptor.read_hs(&[]).unwrap().is_none());
    let accepted = acceptor.read_hs(&[*last]).unwrap().expect("ClientHello");
    assert_eq!(accepted.quic_transport_parameters(), CLIENT_PARAMS);
    assert_eq!(accepted.client_hello().server_name(), Some("localhost"));
    // The acceptor is done.
    let (err, alert) = acceptor.read_hs(&[]).unwrap_err();
    assert!(matches!(err, Error::General(_)));
    assert_eq!(alert, None);

    let server = accepted
        .into_connection(server_config, SERVER_PARAMS.to_vec())
        .unwrap();
    client.sent_at.push(INITIAL);
    let mut server = Peer::new(bq::Connection::Server(server));
    server.poll();
    handshake(&mut client, &mut server).unwrap();
    assert_full_handshake(&mut client, &mut server);
}

fn quic_retry_configs() -> (
    Arc<browntls_core::ClientConfig>,
    Arc<browntls_core::ServerConfig>,
) {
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
    (client_config, Arc::new(server_config))
}

#[test]
fn accepted_connection_goes_on_after_a_hello_retry_request() {
    let (client_config, server_config) = quic_retry_configs();
    let mut client = b_client(&client_config);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = calls.clone();
    let mut server = Peer::new(AcceptingServer::new(move |_| {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (server_config.clone(), SERVER_PARAMS.to_vec())
    }));
    handshake(&mut client, &mut server).unwrap();
    // The second ClientHello goes to the connection, not to a new choice.
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(client.sent_at, [INITIAL, INITIAL, HANDSHAKE]);
    assert_eq!(server.sent_at[..3], [INITIAL, INITIAL, HANDSHAKE]);
    client.sent_at.remove(0);
    server.sent_at.remove(0);
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn accepted_quic_version_is_committed_at_hello_retry_request() {
    for (original, selected) in [
        (bq::Version::V1, bq::Version::V1),
        (bq::Version::V1, bq::Version::V2),
        (bq::Version::V2, bq::Version::V1),
    ] {
        // Each client starts without a cached hint about the server's group.
        let (client_config, server_config) = quic_retry_configs();
        let mut client = bq::ClientConnection::new(
            client_config,
            original,
            server_name(),
            CLIENT_PARAMS.to_vec(),
        )
        .unwrap();
        let mut hello = Vec::new();
        assert!(client.write_hs(&mut hello).is_none());
        let mut server = bq::Acceptor::new(original)
            .read_hs(&hello)
            .unwrap()
            .unwrap()
            .into_connection_with_version(server_config, selected, SERVER_PARAMS.to_vec())
            .unwrap();

        let mut retry = Vec::new();
        assert!(server.write_hs(&mut retry).is_none());
        assert!(!retry.is_empty());
        let other = match selected {
            bq::Version::V1 => bq::Version::V2,
            _ => bq::Version::V1,
        };
        assert!(server.set_version(other).is_err());
        client.set_version(selected).unwrap();
        client.read_hs(&retry[..1]).unwrap();
        assert!(client.set_version(other).is_err());
        client.read_hs(&retry[1..]).unwrap();
        client.set_version(selected).unwrap();
        server.set_version(selected).unwrap();
        assert_eq!(
            (client.original_version(), client.version()),
            (original, selected)
        );
        assert_eq!(
            (server.original_version(), server.version()),
            (original, selected)
        );

        // The harness now starts at the second ClientHello.
        let mut client = Peer::new(bq::Connection::Client(client));
        let mut server = Peer::new(bq::Connection::Server(server));
        handshake(&mut client, &mut server).unwrap();
        assert_full_handshake(&mut client, &mut server);
    }
}

/// RFC 9001 §4.6: 0-RTT decided on the accepted ClientHello, with the
/// session's resumption data and the client's transport parameters.
#[test]
fn accepted_client_hello_takes_the_zero_rtt_decision() {
    const STORED: &[u8] = b"remembered transport state";
    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, server_config) = zero_rtt_configs(&chain);

    // A first connection, through an ordinary server, leaves a ticket
    // carrying `STORED`; so does each accepted one, which sets it once
    // `into_connection` made it.
    let mut client = b_client(&client_config);
    let mut first = bq::ServerConnection::new(
        server_config.clone(),
        bq::Version::V1,
        SERVER_PARAMS.to_vec(),
    )
    .unwrap();
    first.set_resumption_data(STORED);
    let mut server = Peer::new(bq::Connection::Server(first));
    handshake(&mut client, &mut server).unwrap();

    // accept: the check's answer; reject: `reject_early_data` first.
    for (accept, reject) in [(true, false), (false, false), (true, true)] {
        let mut client = b_client(&client_config);
        let client_early = client.conn.zero_rtt().expect("0-RTT keys from the ticket");
        let asked = SeenLog::default();
        let log = asked.clone();
        let config = server_config.clone();
        let mut server = Peer::new(
            AcceptingServer::new(move |accepted| {
                if reject {
                    accepted.reject_early_data();
                }
                let log = log.clone();
                accepted.set_zero_rtt_check(move |attempt| {
                    assert_eq!(attempt.resumption_data(), STORED);
                    log.lock().unwrap().push(HelloSeen {
                        server_name: attempt.server_name().map(str::to_owned),
                        alpn: attempt
                            .alpn_protocol()
                            .into_iter()
                            .map(<[u8]>::to_vec)
                            .collect(),
                        transport_parameters: attempt.transport_parameters().to_vec(),
                    });
                    accept
                });
                (config.clone(), SERVER_PARAMS.to_vec())
            })
            .with_resumption_data(STORED),
        );
        pump(&mut client, &mut server).unwrap();
        let expect_seen = if reject {
            vec![]
        } else {
            vec![HelloSeen {
                server_name: Some("localhost".to_owned()),
                alpn: vec![ALPN.to_vec()],
                transport_parameters: CLIENT_PARAMS.to_vec(),
            }]
        };
        assert_eq!(*asked.lock().unwrap(), expect_seen);
        let accepted = accept && !reject;
        match server.conn.zero_rtt() {
            Some(server_early) => {
                assert!(accepted, "refused 0-RTT has keys");
                assert_dirs_match(&client_early, &server_early, "0-RTT");
            }
            None => assert!(!accepted, "accepted 0-RTT has no keys"),
        }
        handshake(&mut client, &mut server).unwrap();
        assert!(client.conn.resumed() && server.conn.resumed());
        assert_eq!(client.conn.early_accepted(), accepted);
        assert_eq!(server.conn.early_accepted(), accepted);
        assert_full_handshake(&mut client, &mut server);
    }
}

#[test]
fn acceptor_refuses_what_a_quic_server_refuses() {
    let chain = server_chain(KeyType::EcdsaP256);

    // A TLS client's ClientHello: no transport parameters (RFC 9001 §8.2).
    let mut tls_client =
        browntls_core::ClientConnection::new(Arc::new(b_client_config(&chain)), server_name())
            .unwrap();
    let hello = first_record_body(&mut tls_client);
    let mut acceptor = bq::Acceptor::new(bq::Version::V1);
    assert_eq!(
        acceptor.read_hs(&hello).unwrap_err(),
        (
            Error::PeerMisbehaved(PeerMisbehaved::MissingQuicTransportParameters),
            Some(AlertDescription::MissingExtension)
        )
    );
    assert!(matches!(
        acceptor.read_hs(&hello).unwrap_err(),
        (Error::General(_), None)
    ));

    // A session ID (§8.4): a PROTOCOL_VIOLATION, without an alert.
    let hello = quic_client_hello(&Arc::new(b_client_config(&chain)));
    let mut patched = hello[..39].to_vec();
    patched[38] = 32;
    patched.extend_from_slice(&[0x11; 32]);
    patched.extend_from_slice(&hello[39..]);
    let len = u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) + 32;
    patched[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    assert_eq!(
        bq::Acceptor::new(bq::Version::V1)
            .read_hs(&patched)
            .unwrap_err(),
        (
            Error::PeerMisbehaved(PeerMisbehaved::NonEmptySessionIdInQuicClientHello),
            None
        )
    );

    // A first message that is no ClientHello (an empty Finished).
    let (err, alert) = bq::Acceptor::new(bq::Version::V1)
        .read_hs(&[0x14, 0, 0, 0])
        .unwrap_err();
    assert!(
        matches!(err, Error::InappropriateHandshakeMessage { .. }),
        "{err:?}"
    );
    assert_eq!(alert, Some(AlertDescription::UnexpectedMessage));

    // A message that does not parse.
    let (_, alert) = bq::Acceptor::new(bq::Version::V1)
        .read_hs(&[0x01, 0, 0, 1, 0])
        .unwrap_err();
    assert_eq!(alert, Some(AlertDescription::DecodeError));
}

#[test]
fn into_connection_refuses_configurations_quic_cannot_use() {
    let chain = server_chain(KeyType::EcdsaP256);
    let hello = quic_client_hello(&Arc::new(b_client_config(&chain)));
    // RFC 9001 §4.6.1: max_early_data_size is 0 or 0xffffffff.
    let mut config = b_server_config(&chain);
    config.max_early_data_size = 16384;
    let accepted = bq::Acceptor::new(bq::Version::V1)
        .read_hs(&hello)
        .unwrap()
        .unwrap();
    let (err, alert) = accepted
        .into_connection(Arc::new(config), SERVER_PARAMS.to_vec())
        .unwrap_err();
    assert!(matches!(err, Error::General(_)), "{err:?}");
    assert_eq!(alert, Some(AlertDescription::InternalError));

    // No ALPN agreed (§8.1): the handshake's own alert.
    let mut config = b_server_config(&chain);
    config.alpn_protocols = vec![b"other".to_vec()];
    let accepted = bq::Acceptor::new(bq::Version::V1)
        .read_hs(&hello)
        .unwrap()
        .unwrap();
    assert_eq!(
        accepted
            .into_connection(Arc::new(config), SERVER_PARAMS.to_vec())
            .unwrap_err(),
        (
            Error::NoApplicationProtocol,
            Some(AlertDescription::NoApplicationProtocol)
        )
    );
}

/// Bytes after the ClientHello: a PROTOCOL_VIOLATION once the ClientHello
/// moved the client to the Handshake level (RFC 9001 §4.1.3), as on a
/// `ServerConnection`, whether they were passed with the ClientHello or
/// left over by the joiner.
#[test]
fn bytes_after_the_client_hello_are_refused_as_on_a_server_connection() {
    let chain = server_chain(KeyType::EcdsaP256);
    let config = Arc::new(b_server_config(&chain));
    let hello = quic_client_hello(&Arc::new(b_client_config(&chain)));
    for extra in [&[0x14][..], &[0x14, 0, 0, 0][..], &[0x14; 300_000][..]] {
        let mut bytes = hello.clone();
        bytes.extend_from_slice(extra);

        let mut server = b_server_conn((*config).clone());
        let expected = server.read_hs(&bytes).unwrap_err();
        assert_eq!(
            expected,
            Error::PeerMisbehaved(PeerMisbehaved::KeyEpochWithPendingFragment)
        );
        assert_eq!(server.alert(), None);

        let accepted = bq::Acceptor::new(bq::Version::V1)
            .read_hs(&bytes)
            .unwrap()
            .expect("ClientHello");
        assert_eq!(
            accepted
                .into_connection(config.clone(), SERVER_PARAMS.to_vec())
                .unwrap_err(),
            (expected, None)
        );
    }
}

/// `hello` (a ClientHello handshake message) with `ext` appended to its
/// extensions.
fn with_extension(hello: &[u8], ext: &[u8]) -> Vec<u8> {
    let u16_at = |b: &[u8], i: usize| usize::from(u16::from_be_bytes([b[i], b[i + 1]]));
    // type(1) length(3) legacy_version(2) random(32) legacy_session_id<0..32>
    let mut i = 39 + usize::from(hello[38]);
    i += 2 + u16_at(hello, i); // cipher_suites
    i += 1 + usize::from(hello[i]); // legacy_compression_methods
    let mut out = hello.to_vec();
    let ext_len = u16::try_from(u16_at(hello, i) + ext.len()).unwrap();
    out[i..i + 2].copy_from_slice(&ext_len.to_be_bytes());
    out.extend_from_slice(ext);
    let len = u32::try_from(out.len() - 4).unwrap();
    out[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    out
}

/// `hello` with a 32-byte `legacy_session_id`.
fn with_session_id(hello: &[u8]) -> Vec<u8> {
    assert_eq!(hello[38], 0);
    let mut out = hello[..39].to_vec();
    out[38] = 32;
    out.extend_from_slice(&[0x11; 32]);
    out.extend_from_slice(&hello[39..]);
    let len = u32::try_from(out.len() - 4).unwrap();
    out[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    out
}

/// The acceptor checks a ClientHello in a connection's order: a hello with
/// `ech_outer_extensions` (RFC 9849 §5.1, checked first by every ECH role,
/// also without ECH keys) and a session ID is refused for the former, with
/// `illegal_parameter`, as by a `ServerConnection`.
#[test]
fn acceptor_checks_in_the_order_of_a_server_connection() {
    let chain = server_chain(KeyType::EcdsaP256);
    let hello = quic_client_hello(&Arc::new(b_client_config(&chain)));
    // ech_outer_extensions (0xfd00) naming ALPN.
    let outer_ext = [0xfd, 0x00, 0x00, 0x03, 0x02, 0x00, 0x10];
    let both = with_session_id(&with_extension(&hello, &outer_ext));
    let session_id_only = with_session_id(&hello);
    let outer_ext_only = with_extension(&hello, &outer_ext);
    for (bytes, expected) in [
        (
            &both,
            (
                Error::PeerMisbehaved(PeerMisbehaved::IllegalEchOuterExtensions),
                Some(AlertDescription::IllegalParameter),
            ),
        ),
        (
            &outer_ext_only,
            (
                Error::PeerMisbehaved(PeerMisbehaved::IllegalEchOuterExtensions),
                Some(AlertDescription::IllegalParameter),
            ),
        ),
        (
            &session_id_only,
            (
                Error::PeerMisbehaved(PeerMisbehaved::NonEmptySessionIdInQuicClientHello),
                None,
            ),
        ),
    ] {
        let mut server = b_server_conn(b_server_config(&chain));
        assert_eq!(
            (server.read_hs(bytes).unwrap_err(), server.alert()),
            expected
        );
        assert_eq!(
            bq::Acceptor::new(bq::Version::V1)
                .read_hs(bytes)
                .unwrap_err(),
            expected
        );
    }
}
