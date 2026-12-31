// Shared cases, included after `cases/dtls_early_data.rs` (whose helpers they
// use) by `tests/dtls.rs` (RustCrypto provider) and `tests/dtls_native.rs`
// (native provider).
//
// The early exporter (RFC 9846 §7.5) and the RFC 9266 `tls-exporter` channel
// binding on DTLS connections.

const EARLY_LABEL: &[u8] = b"EXPORTER-early-test";

fn early_export<D: SideData>(conn: &dtls::ConnectionCommon<D>) -> Result<[u8; 32], Error> {
    conn.export_early_keying_material([0u8; 32], EARLY_LABEL, Some(b"ctx"))
}

#[test]
fn early_exporter_agrees_when_early_data_is_accepted() {
    let (mut client, mut server) = early_configs();
    let log = exporter_oracle::EarlyExporterLog::new();
    Arc::get_mut(&mut client).unwrap().key_log = log.clone();
    let server_log = exporter_oracle::EarlyExporterLog::new();
    server.key_log = server_log.clone();
    let server = Arc::new(server);
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_with_settings(server.clone(), PEER, skip_settings()).unwrap(),
    );

    // The client has it with its ClientHello, before any answer.
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"zero rtt"]);
    let early = early_export(&conn).unwrap();
    #[cfg(feature = "key-log")]
    assert_eq!(early, log.export("dtls13", EARLY_LABEL, b"ctx"));
    let mut srv = EarlyServer::new(
        dtls::ServerConnection::new_with_settings(server, PEER, skip_settings()).unwrap(),
    );
    assert!(early_export(&srv.conn).is_err(), "nothing received yet");

    // The server has it when it reads the early data.
    let mut now = Duration::from_secs(1000);
    for mut datagram in datagrams {
        srv.read(&mut datagram, now).unwrap();
        now += Duration::from_millis(1);
    }
    assert_eq!(srv.early, [b"zero rtt".to_vec()]);
    assert!(srv.conn.is_handshaking());
    assert_eq!(early_export(&srv.conn).unwrap(), early);
    #[cfg(feature = "key-log")]
    assert_eq!(early, server_log.export("dtls13", EARLY_LABEL, b"ctx"));

    let mut sim = Sim::perfect();
    sim.now = now;
    sim.run(&mut *conn, &mut srv, settled).unwrap();
    assert!(conn.is_early_data_accepted());
    assert_eq!(early_export(&conn).unwrap(), early);
    assert_eq!(early_export(&srv.conn).unwrap(), early);
    // A separate interface with separate values.
    let regular = conn
        .export_keying_material([0u8; 32], EARLY_LABEL, Some(b"ctx"))
        .unwrap();
    assert_ne!(regular, early);
    // The bounds of the regular exporter.
    assert!(
        conn.export_early_keying_material(Vec::new(), EARLY_LABEL, None)
            .is_err()
    );
    assert!(
        conn.export_early_keying_material([0u8; 8], EARLY_LABEL, Some(&[0; 65_536]))
            .is_err()
    );
}

/// A HelloRetryRequest (here for the cookie), a ServerHello without the
/// ticket or with the PSK behind it, and EncryptedExtensions without
/// `early_data` all withdraw it.
#[test]
fn early_exporter_is_withdrawn_when_early_data_is_rejected() {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::psk::ExternalPsk;

    let (mut client, server) = early_configs();
    let psk = Arc::new(
        ExternalPsk::new(b"second".to_vec(), vec![0x42; 32], HashAlgorithm::SHA256).unwrap(),
    );
    Arc::get_mut(&mut client).unwrap().external_psks = vec![psk.clone()];
    let mut no_early_data = server.clone();
    no_early_data.max_early_data_size = 0;
    let mut other_cache = server.clone();
    other_cache.session_storage = browntls_core::server::ServerSessionMemoryCache::new(8);
    let mut second_psk = other_cache.clone();
    second_psk.external_psks = Some(Arc::new(vec![psk]));
    let server = Arc::new(server);
    for (rejecting, cookie, kind) in [
        (server.clone(), true, HandshakeKind::Resumed),
        (Arc::new(no_early_data), false, HandshakeKind::Resumed),
        (Arc::new(other_cache), false, HandshakeKind::Full),
        (Arc::new(second_psk), false, HandshakeKind::Full),
    ] {
        obtain_tickets(
            &client,
            dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
        );
        let (mut conn, datagrams) = client_with_early_data(&client, &[b"rejected"]);
        assert!(early_export(&conn).is_ok());
        let selects_psk = rejecting.external_psks.is_some();
        let rejecting = if cookie {
            dtls::ServerConnection::new(rejecting, PEER)
        } else {
            dtls::ServerConnection::new_without_cookie_exchange(rejecting, PEER)
        };
        let mut srv = EarlyServer::new(rejecting.unwrap());
        run_early(&mut Sim::perfect(), &mut conn, &mut srv, datagrams);
        assert_eq!(conn.handshake_kind(), Some(kind));
        assert_eq!(conn.external_psk_identity().is_some(), selects_psk);
        assert!(!conn.is_early_data_accepted());
        assert!(early_export(&conn).is_err());
        assert!(early_export(&srv.conn).is_err());
    }
}

/// Neither side exports anything after a fatal error, nor without 0-RTT.
#[test]
fn early_exporter_needs_early_data_and_a_live_connection() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    let first = dtls::ClientConnection::new(client.clone(), server_name()).unwrap();
    assert!(early_export(&first).is_err(), "no ticket yet");
    obtain_tickets(
        &client,
        dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap(),
    );
    let (mut conn, mut datagrams) = client_with_early_data(&client, &[]);
    let mut srv = dtls::ServerConnection::new_without_cookie_exchange(server, PEER).unwrap();
    let now = Duration::from_secs(1000);
    srv.read_datagram(&mut datagrams[0], now).unwrap();
    assert!(early_export(&srv).is_ok() && early_export(&conn).is_ok());

    // An unprotected fatal alert ends each side before the handshake does.
    let alert = |sequence| vec![21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, sequence, 0, 2, 2, 40];
    conn.read_datagram(&mut alert(0), now).unwrap_err();
    srv.read_datagram(&mut alert(9), now).unwrap_err();
    assert!(early_export(&conn).is_err() && early_export(&srv).is_err());
}

fn check_channel_binding(versions: dtls::Versions) {
    let chain = server_chain(KeyType::EcdsaP256);
    let settings = || dtls::Settings::default().with_versions(versions);
    let mut pair = Pair {
        client: dtls::ClientConnection::new_with_settings(
            Arc::new(client_config(&chain)),
            server_name(),
            settings(),
        )
        .unwrap(),
        server: dtls::ServerConnection::new_with_settings(
            Arc::new(dtls_server_config(&chain)),
            PEER,
            settings(),
        )
        .unwrap(),
    };
    assert!(pair.client.tls_exporter_channel_binding().is_err());
    assert!(pair.server.tls_exporter_channel_binding().is_err());
    pair.handshake(&mut Sim::perfect()).unwrap();
    let binding = pair.client.tls_exporter_channel_binding().unwrap();
    assert_eq!(pair.server.tls_exporter_channel_binding(), Ok(binding));
    // RFC 9266 §2: the label, an empty (not absent) context and 32 bytes.
    let exported =
        pair.client
            .export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(&[]));
    assert_eq!(exported, Ok(binding));
}

#[test]
fn channel_binding_agrees() {
    check_channel_binding(dtls::Versions::V1_3);
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_channel_binding_agrees() {
    check_channel_binding(dtls::Versions::V1_2);
}
