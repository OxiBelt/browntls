// Included by `cases/quic.rs`: the early exporter (RFC 9846 §7.5) and the RFC
// 9266 `tls-exporter` channel binding on QUIC-TLS connections.

const EARLY_LABEL: &[u8] = b"EXPORTER-early-test";

fn early_export(conn: &bq::Connection) -> Result<[u8; 32], Error> {
    conn.export_early_keying_material([0u8; 32], EARLY_LABEL, Some(b"ctx"))
}

fn exporting_client(config: &Arc<browntls_core::ClientConfig>) -> bq::Connection {
    bq::ClientConnection::new(
        config.clone(),
        bq::Version::V1,
        server_name(),
        CLIENT_PARAMS.to_vec(),
    )
    .unwrap()
    .into()
}

fn exporting_server(config: &Arc<browntls_core::ServerConfig>) -> bq::ServerConnection {
    bq::ServerConnection::new(config.clone(), bq::Version::V1, SERVER_PARAMS.to_vec()).unwrap()
}

/// Moves everything `from` has to send, at every level, to `to`.
fn deliver(from: &mut bq::Connection, to: &mut bq::Connection) {
    loop {
        let mut bytes = Vec::new();
        let change = from.write_hs(&mut bytes);
        if !bytes.is_empty() {
            to.read_hs(&bytes).unwrap();
        }
        if change.is_none() {
            return;
        }
    }
}

fn complete(client: &mut bq::Connection, server: &mut bq::Connection) {
    for _ in 0..4 {
        deliver(client, server);
        deliver(server, client);
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
}

#[test]
fn early_exporter_agrees_when_zero_rtt_is_accepted() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut client_config, server_config) = zero_rtt_configs(&chain);
    let log = exporter_oracle::EarlyExporterLog::new();
    Arc::get_mut(&mut client_config).unwrap().key_log = log.clone();

    // Without a ticket there is no 0-RTT and no early exporter.
    let mut client = exporting_client(&client_config);
    let mut server = exporting_server(&server_config).into();
    assert!(early_export(&client).is_err());
    assert!(client.tls_exporter_channel_binding().is_err());
    complete(&mut client, &mut server);
    assert!(early_export(&client).is_err() && early_export(&server).is_err());
    let binding = client.tls_exporter_channel_binding().unwrap();
    assert_eq!(server.tls_exporter_channel_binding(), Ok(binding));
    // RFC 9266 §2: the label, an empty context and 32 bytes.
    let exported = client.export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(&[]));
    assert_eq!(exported, Ok(binding));

    // The client has it with its ClientHello, the server once it has read
    // that and accepted 0-RTT.
    let mut client = exporting_client(&client_config);
    let mut server = exporting_server(&server_config).into();
    let early = early_export(&client).unwrap();
    #[cfg(feature = "key-log")]
    assert_eq!(early, log.export("tls13 ", EARLY_LABEL, b"ctx"));
    assert!(early_export(&server).is_err(), "nothing received yet");
    deliver(&mut client, &mut server);
    assert!(server.is_handshaking());
    assert_eq!(early_export(&server).unwrap(), early);
    complete(&mut client, &mut server);
    assert_eq!(early_export(&client).unwrap(), early);
    assert_eq!(early_export(&server).unwrap(), early);
    let regular = client.export_keying_material([0u8; 32], EARLY_LABEL, Some(b"ctx"));
    assert_ne!(regular.unwrap(), early);
}

/// While a driver waits for the decision on the client's transport
/// parameters the server shows neither the 0-RTT keys nor the early
/// exporter, and a refusal leaves neither side with them.
#[test]
fn early_exporter_waits_for_the_transport_parameters() {
    use bq::{Driver, Event, Install, Level};

    let chain = server_chain(KeyType::EcdsaP256);
    let (client_config, server_config) = zero_rtt_configs(&chain);
    for accept in [true, false] {
        let mut client = exporting_client(&client_config);
        let mut server = exporting_server(&server_config).into();
        complete(&mut client, &mut server);

        let bq::Connection::Client(client) = exporting_client(&client_config) else {
            unreachable!()
        };
        let mut client = Driver::client(client).unwrap();
        let expected = early_export(client.connection()).unwrap();
        assert!(matches!(
            client.next_event().unwrap(),
            Event::Keys(Install::ZeroRtt(_))
        ));
        let Event::Write { bytes: hello, .. } = client.next_event().unwrap() else {
            panic!("missing ClientHello")
        };
        // A driver accepts 0-RTT only with an explicit check.
        let mut server = exporting_server(&server_config);
        server.set_zero_rtt_check(|_| true);
        let mut server = Driver::server(server).unwrap();
        assert!(matches!(server.next_event().unwrap(), Event::Read(_)));
        server.read(Level::Initial, &hello).unwrap();
        assert!(matches!(
            server.next_event().unwrap(),
            Event::ValidateParameters(_)
        ));
        assert!(server.connection().zero_rtt_keys().is_none());
        assert!(early_export(server.connection()).is_err());
        assert_eq!(server.validate_parameters(accept).is_ok(), accept);
        assert_eq!(server.connection().zero_rtt_keys().is_some(), accept);
        assert_eq!(
            early_export(server.connection()).ok(),
            accept.then_some(expected)
        );
        if !accept {
            continue;
        }

        // The client keeps it until it refuses the server's parameters.
        let mut flight = Vec::new();
        while let Ok(event) = server.next_event() {
            match event {
                Event::Write { level, bytes } => flight.push((level, bytes)),
                Event::Keys(_) => {}
                _ => break,
            }
        }
        for (level, bytes) in flight {
            loop {
                match client.next_event().unwrap() {
                    Event::Read(at) => {
                        assert_eq!(at, level);
                        client.read(level, &bytes).unwrap();
                        break;
                    }
                    Event::Keys(_) => {}
                    _ => panic!("unexpected client event"),
                }
            }
        }
        assert!(matches!(
            client.next_event().unwrap(),
            Event::ValidateParameters(_)
        ));
        assert_eq!(early_export(client.connection()), Ok(expected));
        client.validate_parameters(false).unwrap_err();
        assert!(client.connection().zero_rtt_keys().is_none());
        assert!(early_export(client.connection()).is_err());
    }
}

/// The client loses it when the server refuses 0-RTT, or asks for another
/// ClientHello, and both sides do after a fatal error.
#[test]
fn early_exporter_is_withdrawn_when_zero_rtt_is_rejected() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut provider = prov::default_provider();
    provider.kx_groups = vec![prov::kx_group::X25519, prov::kx_group::SECP256R1];
    let mut client_config = b_client_config_with(&chain, provider);
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);
    // Two servers sharing tickets; the second wants the group the client
    // sends no share for.
    let storage = browntls_core::server::ServerSessionMemoryCache::new(64);
    let server_config = |group| {
        let mut provider = prov::default_provider();
        provider.kx_groups = vec![group];
        let mut config = browntls_core::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.max_early_data_size = u32::MAX;
        config.session_storage = storage.clone();
        Arc::new(config)
    };
    let accepting = server_config(prov::kx_group::X25519);
    let retrying = server_config(prov::kx_group::SECP256R1);

    // The client remembers the group of its last handshake, so the retry goes
    // first: later key shares then fit `accepting` again.
    for retry in [true, false] {
        let mut client = exporting_client(&client_config);
        let mut server = exporting_server(&accepting).into();
        complete(&mut client, &mut server);

        let mut client = exporting_client(&client_config);
        assert!(early_export(&client).is_ok());
        let mut server = exporting_server(if retry { &retrying } else { &accepting });
        if !retry {
            server.reject_early_data();
        }
        let mut server = server.into();
        deliver(&mut client, &mut server);
        deliver(&mut server, &mut client);
        assert!(early_export(&client).is_err());
        assert_eq!(client.is_handshaking(), retry, "HelloRetryRequest");
        complete(&mut client, &mut server);
        assert_eq!(
            client.handshake_kind(),
            Some(browntls_core::HandshakeKind::Resumed)
        );
        assert!(early_export(&client).is_err() && early_export(&server).is_err());
    }

    let mut client = exporting_client(&client_config);
    let mut server = exporting_server(&accepting).into();
    assert!(early_export(&client).is_ok());
    deliver(&mut client, &mut server);
    assert!(early_export(&server).is_ok());
    // Messages neither side can take now.
    client.read_hs(&[20, 0, 0, 0]).unwrap_err();
    server.read_hs(&[1, 0, 0, 0]).unwrap_err();
    assert!(early_export(&client).is_err() && early_export(&server).is_err());
}
