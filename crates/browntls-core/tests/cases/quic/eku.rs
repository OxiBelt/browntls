// Both provider targets exercise the same public QUIC interface.
use bq::ExtendedKeyUpdateError as EkuError;

fn eku_configs() -> (browntls_core::ClientConfig, browntls_core::ServerConfig) {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut c = b_client_config(&chain);
    let mut s = b_server_config(&chain);
    assert!(!c.extended_key_update && !s.extended_key_update);
    c.extended_key_update = true;
    s.extended_key_update = true;
    (c, s)
}

fn eku_flush(from: &mut bq::Connection, to: &mut bq::Connection) {
    loop {
        let mut bytes = Vec::new();
        let change = from.write_hs(&mut bytes);
        if !bytes.is_empty() {
            for fragment in bytes.chunks(127) {
                assert_eq!(to.read_hs_partial(fragment).unwrap(), fragment.len());
            }
        }
        if change.is_none() {
            break;
        }
    }
}

fn eku_connect(
    c: Arc<browntls_core::ClientConfig>,
    s: Arc<browntls_core::ServerConfig>,
    accept: bool,
) -> (bq::Connection, bq::Connection) {
    eku_connect_with_version(c, s, accept, bq::Version::V1)
}

fn eku_connect_with_version(
    c: Arc<browntls_core::ClientConfig>,
    s: Arc<browntls_core::ServerConfig>,
    accept: bool,
    selected: bq::Version,
) -> (bq::Connection, bq::Connection) {
    let mut client: bq::Connection =
        bq::ClientConnection::new(c, bq::Version::V1, server_name(), vec![])
            .unwrap()
            .into();
    assert_eq!(client.confirm_handshake(), Err(Error::HandshakeNotComplete));
    let mut server: bq::Connection = if accept {
        let hello = eku_write(&mut client);
        bq::Acceptor::new(bq::Version::V1)
            .read_hs(&hello)
            .unwrap()
            .unwrap()
            .into_connection_with_version(s, selected, vec![])
            .unwrap()
            .into()
    } else {
        bq::ServerConnection::new(s, bq::Version::V1, vec![])
            .unwrap()
            .into()
    };
    client.set_version(selected).unwrap();
    server.set_version(selected).unwrap();
    for _ in 0..6 {
        eku_flush(&mut client, &mut server);
        eku_flush(&mut server, &mut client);
        if !client.is_handshaking() && !server.is_handshaking() {
            return (client, server);
        }
    }
    panic!("stalled handshake");
}

fn eku_pair() -> (bq::Connection, bq::Connection) {
    let (c, s) = eku_configs();
    let (mut c, mut s) = eku_connect(Arc::new(c), Arc::new(s), false);
    for side in [&mut c, &mut s] {
        assert!(side.is_extended_key_update_negotiated());
        assert_eq!(
            side.start_extended_key_update(),
            Err(EkuError::HandshakeUnconfirmed.into())
        );
        side.confirm_handshake().unwrap();
    }
    (c, s)
}

fn eku_write(conn: &mut bq::Connection) -> Vec<u8> {
    let mut bytes = Vec::new();
    assert!(conn.write_hs(&mut bytes).is_none());
    assert!(!bytes.is_empty());
    bytes
}

fn eku_export(conn: &bq::Connection, n: u64) -> Result<[u8; 32], Error> {
    conn.export_keying_material_at(n, [0; 32], b"EXPORTER-test", Some(b"ctx"))
}

fn eku_start(conn: &mut bq::Connection) -> Vec<u8> {
    conn.start_extended_key_update().unwrap();
    assert_eq!(
        conn.start_extended_key_update(),
        Err(EkuError::InProgress.into())
    );
    let request = eku_write(conn);
    assert_eq!(request[0], 253);
    assert_eq!(request[4], 0);
    assert_eq!(
        &request[5..7],
        &conn
            .negotiated_key_exchange_group()
            .unwrap()
            .name()
            .to_array()
    );
    request
}

fn eku_finish(a: &mut bq::Connection, b: &mut bq::Connection, n: u64) -> bq::ExtendedKeyUpdate {
    assert!(b.take_extended_key_update().is_none());
    let response = eku_write(b);
    assert_eq!(response[4], 1);
    let br = b.take_extended_key_update().unwrap();
    assert!(!br.initiated);
    assert_eq!(br.generation, n);
    assert!(b.take_extended_key_update().is_none());
    assert_eq!(eku_export(b, n), Err(EkuError::ExporterUnavailable.into()));
    for byte in &response {
        a.read_hs(&[*byte]).unwrap();
    }
    assert!(eku_export(a, n).is_err());
    let ar = a.take_extended_key_update().unwrap();
    assert!(ar.initiated);
    assert_eq!(ar.generation, n);
    assert!(a.take_extended_key_update().is_none());
    let new = eku_export(a, n).unwrap();
    assert_ne!(new, eku_export(a, n - 1).unwrap());
    assert_eq!(
        a.confirm_extended_key_update(n + 1),
        Err(EkuError::IncorrectGeneration.into())
    );
    for side in [&mut *a, &mut *b] {
        assert_eq!(
            side.start_extended_key_update(),
            Err(EkuError::InProgress.into())
        );
        let mut empty = Vec::new();
        assert!(side.write_hs(&mut empty).is_none());
        assert!(empty.is_empty());
    }
    let ciphertext = ar.keys.local.seal(n, b"header", b"client data");
    assert_eq!(
        br.keys.remote.open(n, b"header", &ciphertext).unwrap(),
        b"client data"
    );
    b.confirm_extended_key_update(n).unwrap();
    assert_eq!(new, eku_export(b, n).unwrap());
    let reply = br.keys.local.seal(n, b"header", b"reply");
    assert_eq!(ar.keys.remote.open(n, b"header", &reply).unwrap(), b"reply");
    a.confirm_extended_key_update(n).unwrap();
    assert_eq!(
        a.confirm_extended_key_update(n),
        Err(EkuError::IncorrectGeneration.into())
    );
    assert_eq!(eku_export(a, n - 1), eku_export(b, n - 1));
    ar
}

#[test]
fn eku_both_roles_and_every_group() {
    let chain = server_chain(KeyType::EcdsaP256);
    for &group in prov::ALL_KX_GROUPS {
        let mut provider = prov::default_provider();
        provider.kx_groups = vec![group];
        let mut c = b_client_config_with(&chain, provider.clone());
        let mut s = browntls_core::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        s.alpn_protocols = c.alpn_protocols.clone();
        c.extended_key_update = true;
        s.extended_key_update = true;
        let (mut c, mut s) = eku_connect(Arc::new(c), Arc::new(s), true);
        assert_eq!(c.negotiated_group(), Some(group.name()));
        c.confirm_handshake().unwrap();
        s.confirm_handshake().unwrap();
        let legacy = c.exporter();
        assert_ne!(legacy, eku_export(&c, 0).unwrap());
        assert_eq!(eku_export(&c, 0), eku_export(&s, 0));
        let req = eku_start(&mut c);
        s.read_hs(&req).unwrap();
        eku_finish(&mut c, &mut s, 1);
        let req2 = eku_start(&mut s);
        assert_ne!(req, req2);
        c.read_hs(&req2).unwrap();
        eku_finish(&mut s, &mut c, 2);
        for peer in [&mut c, &mut s] {
            assert_eq!(peer.exporter(), legacy);
            assert!(eku_export(peer, 0).is_err());
            assert!(!peer.discard_exporter(0));
            assert!(peer.discard_exporter(1));
            assert!(!peer.discard_exporter(1));
            assert!(eku_export(peer, 1).is_err());
            assert!(peer.discard_exporter(2));
            assert!(eku_export(peer, 2).is_err());
            assert_eq!(peer.exporter(), legacy);
        }
    }
}

#[test]
fn eku_uses_the_negotiated_quic_version() {
    #[cfg(feature = "key-log")]
    #[derive(Debug, Default)]
    struct ClientUpdateSecret(std::sync::Mutex<Option<browntls_core::crypto::tls13::OkmBlock>>);

    #[cfg(feature = "key-log")]
    impl browntls_core::KeyLog for ClientUpdateSecret {
        fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
            if label == "CLIENT_TRAFFIC_SECRET_1" {
                *self.0.lock().unwrap() = Some(browntls_core::crypto::tls13::OkmBlock::new(secret));
            }
        }
    }

    let (client_config, server_config) = eku_configs();
    #[cfg(feature = "key-log")]
    let (client_config, update_secret) = {
        let mut client_config = client_config;
        let log = Arc::new(ClientUpdateSecret::default());
        client_config.key_log = log.clone();
        (client_config, log)
    };
    let (mut client, mut server) = eku_connect_with_version(
        Arc::new(client_config),
        Arc::new(server_config),
        true,
        bq::Version::V2,
    );
    for side in [&mut client, &mut server] {
        assert_eq!(side.original_version(), bq::Version::V1);
        assert_eq!(side.version(), bq::Version::V2);
        assert!(side.is_extended_key_update_negotiated());
        side.confirm_handshake().unwrap();
    }
    server.read_hs(&eku_start(&mut client)).unwrap();
    let update = eku_finish(&mut client, &mut server, 1);

    #[cfg(feature = "key-log")]
    {
        let secret = update_secret.0.lock().unwrap().take().unwrap();
        let suite = quic_suite(&client.negotiated_cipher_suite().unwrap());
        let expected = bq::DirectionalKeys::new(suite.suite, suite.quic, &secret, bq::Version::V2);
        let original = bq::DirectionalKeys::new(suite.suite, suite.quic, &secret, bq::Version::V1);
        let payload = update.keys.local.seal(7, b"header", b"data");
        assert_eq!(
            expected.packet.open(7, b"header", &payload).as_deref(),
            Some(&b"data"[..])
        );
        assert!(original.packet.open(7, b"header", &payload).is_none());
    }
    drop(update);
}

#[test]
fn eku_crossing_commits_exactly_one_request() {
    let (mut c, mut s) = eku_pair();
    let cr = eku_start(&mut c);
    let sr = eku_start(&mut s);
    c.read_hs(&sr).unwrap();
    s.read_hs(&cr).unwrap();
    if cr[9..] > sr[9..] {
        eku_finish(&mut c, &mut s, 1);
    } else {
        eku_finish(&mut s, &mut c, 1);
    }
}

#[test]
fn eku_pauses_before_any_coalesced_suffix() {
    for partial in [true, false] {
        let (mut c, mut s) = eku_pair();
        let request = eku_start(&mut c);
        let two = request.repeat(2);
        if partial {
            assert_eq!(s.read_hs_partial(&two).unwrap(), request.len());
            assert_eq!(s.read_hs_partial(&request).unwrap(), 0);
        } else {
            s.read_hs(&two).unwrap();
        }
        s.read_hs(&[]).unwrap();
        assert!(s.take_extended_key_update().is_none());
        let _ = eku_write(&mut s);
        assert!(s.take_extended_key_update().is_some());
        let err = s.read_hs(if partial { &request } else { &[] }).unwrap_err();
        assert_eq!(s.alert(), Some(AlertDescription::UnexpectedMessage));
        assert_eq!(s.read_hs(&[]), Err(err));
        assert!(eku_export(&s, 0).is_err());
        assert!(s.take_extended_key_update().is_none());
    }
}

#[test]
fn eku_paused_buffer_is_bounded_and_failure_drops_the_response() {
    let (mut c, mut s) = eku_pair();
    let mut input = eku_start(&mut c);
    input.resize(input.len() + 81924, 0);
    assert!(s.read_hs(&input).is_err());
    assert_eq!(s.alert(), Some(AlertDescription::DecodeError));
    let mut out = Vec::new();
    assert!(s.write_hs(&mut out).is_none() && out.is_empty());
    assert!(s.take_extended_key_update().is_none());
    assert!(!s.discard_exporter(0));
}

#[test]
fn eku_errors_have_the_expected_crypto_alert() {
    use AlertDescription::{DecodeError, IllegalParameter, UnexpectedMessage};
    for (case, alert) in [
        UnexpectedMessage,
        UnexpectedMessage,
        UnexpectedMessage,
        UnexpectedMessage,
        IllegalParameter,
        IllegalParameter,
        DecodeError,
        UnexpectedMessage,
    ]
    .into_iter()
    .enumerate()
    {
        let (mut c, mut s) = eku_pair();
        let mut req = eku_start(&mut c);
        let target = match case {
            0 => &mut c, // equal crossed requests
            1 => {
                req[4] = 1;
                &mut s
            }
            2 => {
                req = vec![253, 0, 0, 1, 2];
                &mut s
            }
            3 => {
                req[4] = 3;
                &mut s
            }
            4 => {
                req[5] ^= 1;
                &mut s
            }
            5 => {
                req[8] ^= 1;
                &mut s
            }
            6 => {
                req = vec![253, 0, 0, 1, 0];
                &mut s
            }
            _ => {
                req = vec![24, 0, 0, 1, 0];
                &mut s
            }
        };
        assert!(target.read_hs(&req).is_err());
        assert_eq!(target.alert(), Some(alert));
        assert!(target.take_extended_key_update().is_none());
    }
}

#[test]
fn eku_fallback_never_resumes_or_uses_early_data() {
    for (client, server) in [(true, false), (false, true), (true, true)] {
        let (mut c, mut s) = eku_configs();
        c.enable_early_data = true;
        s.max_early_data_size = u32::MAX;
        c.extended_key_update = client;
        s.extended_key_update = server;
        let (c, s) = (Arc::new(c), Arc::new(s));
        for _ in 0..2 {
            let (mut c, mut s) = eku_connect(c.clone(), s.clone(), false);
            for side in [&mut c, &mut s] {
                assert_eq!(side.is_extended_key_update_negotiated(), client && server);
                assert!(side.zero_rtt_keys().is_none());
                assert!(!side.resumed());
                if !(client && server) {
                    assert_eq!(
                        side.start_extended_key_update(),
                        Err(EkuError::NotNegotiated.into())
                    );
                    assert!(side.read_hs(&[253, 0, 0, 1, 2]).is_err());
                    assert_eq!(side.alert(), Some(AlertDescription::UnexpectedMessage));
                }
            }
        }
    }
}

#[test]
fn eku_hrr_with_retry_cookie_and_external_psk() {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::psk::ExternalPsk;
    let chain = server_chain(KeyType::EcdsaP256);
    let mut provider = prov::default_provider();
    provider.kx_groups = vec![prov::kx_group::X25519, prov::kx_group::SECP256R1];
    let mut c = b_client_config_with(&chain, provider.clone());
    provider.kx_groups.remove(0);
    let mut s = browntls_core::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    s.alpn_protocols = c.alpn_protocols.clone();
    s.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    let key = Arc::new(
        ExternalPsk::new(b"eku-psk".to_vec(), vec![42; 32], HashAlgorithm::SHA256).unwrap(),
    );
    c.external_psks = vec![key.clone()];
    s.external_psks = Some(Arc::new(vec![key]));
    c.require_external_psk = true;
    s.require_external_psk = true;
    c.extended_key_update = true;
    s.extended_key_update = true;
    let (mut c, mut s) = eku_connect(Arc::new(c), Arc::new(s), true);
    assert_eq!(c.negotiated_group(), Some(prov::kx_group::SECP256R1.name()));
    for peer in [&mut c, &mut s] {
        assert!(peer.external_psk_identity().is_some());
        peer.confirm_handshake().unwrap();
    }
    let req = eku_start(&mut c);
    s.read_hs(&req).unwrap();
    eku_finish(&mut c, &mut s, 1);
}

#[test]
fn eku_interoperates_with_ordinary_rustls_without_negotiating() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut c = b_client_config(&chain);
    c.extended_key_update = true;
    let mut s = b_server_config(&chain);
    s.extended_key_update = true;
    let mut client = b_client(&Arc::new(c));
    let mut server = r_server(&r_server_config(&chain));
    handshake(&mut client, &mut server).unwrap();
    assert_full_handshake(&mut client, &mut server);
    let mut client = r_client(&r_client_config(&chain));
    let mut server = b_server(&Arc::new(s));
    handshake(&mut client, &mut server).unwrap();
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn eku_checks_malformed_offers_and_premature_messages() {
    let (c, s) = eku_configs();
    let mut c: bq::Connection =
        bq::ClientConnection::new(Arc::new(c), bq::Version::V1, server_name(), vec![])
            .unwrap()
            .into();
    let mut hello = eku_write(&mut c);
    let (mut established, _) = eku_pair();
    let cert = [11, 0, 0, 14, 0, 0, 0, 10, 0, 0, 1, 1, 0, 4, 0, 62, 0, 0];
    assert!(established.read_hs(&cert).is_err());
    assert_eq!(
        established.alert(),
        Some(AlertDescription::IllegalParameter)
    );
    let flags = [0, 62, 0, 9, 8, 0, 0, 0, 0, 0, 0, 0, 128];
    let offset = hello.windows(flags.len()).position(|w| w == flags).unwrap();
    hello[offset + 12] = 0;
    let s = Arc::new(s);
    for (bytes, alert) in [
        (hello, AlertDescription::IllegalParameter),
        (vec![253, 0, 0, 1, 0], AlertDescription::UnexpectedMessage),
    ] {
        let mut server = bq::ServerConnection::new(s.clone(), bq::Version::V1, vec![]).unwrap();
        assert!(server.read_hs(&bytes).is_err());
        assert_eq!(server.alert(), Some(alert));
    }
}

#[test]
fn eku_all_quic_suites_and_exporter_limits() {
    let chain = server_chain(KeyType::EcdsaP256);
    for suite in prov::ALL_CIPHER_SUITES
        .iter()
        .filter(|s| s.usable_for_quic())
    {
        let mut provider = prov::default_provider();
        provider.cipher_suites = vec![*suite];
        let mut c = b_client_config_with(&chain, provider);
        let mut s = b_server_config(&chain);
        c.extended_key_update = true;
        s.extended_key_update = true;
        let (mut c, mut s) = eku_connect(Arc::new(c), Arc::new(s), false);
        c.confirm_handshake().unwrap();
        s.confirm_handshake().unwrap();
        assert!(c.export_keying_material_at(0, [], b"x", None).is_err());
        assert!(
            c.export_keying_material_at(0, [0; 1], &[1; 250], None)
                .is_err()
        );
        assert!(
            c.export_keying_material_at(0, [0; 1], b"x", Some(&vec![0; 65536]))
                .is_err()
        );
        let req = eku_start(&mut c);
        s.read_hs(&req).unwrap();
        eku_finish(&mut c, &mut s, 1);
    }
}

#[test]
fn eku_provider_refusal_does_not_queue_or_commit_a_request() {
    use browntls_core::NamedGroup;
    use browntls_core::crypto::{ActiveKeyExchange, SupportedKxGroup};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct Group(NamedGroup, AtomicBool);
    impl SupportedKxGroup for Group {
        fn name(&self) -> NamedGroup {
            self.0
        }
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            if self.1.swap(true, Ordering::SeqCst) {
                return Err(Error::FailedToGetRandomBytes);
            }
            prov::kx_group::X25519.start()
        }
    }
    static UNKNOWN: Group = Group(NamedGroup::Unknown(0xfefe), AtomicBool::new(false));
    static ONCE: Group = Group(NamedGroup::X25519, AtomicBool::new(false));
    let chain = server_chain(KeyType::EcdsaP256);
    let make = |group: &'static dyn SupportedKxGroup| {
        let mut provider = prov::default_provider();
        provider.kx_groups = vec![group];
        let mut c = b_client_config_with(&chain, provider);
        c.extended_key_update = true;
        Arc::new(c)
    };
    assert_eq!(
        bq::ClientConnection::new(make(&UNKNOWN), bq::Version::V1, server_name(), vec![])
            .unwrap_err(),
        EkuError::UnsupportedGroup.into()
    );
    assert!(!UNKNOWN.1.load(Ordering::SeqCst));
    let mut s = b_server_config(&chain);
    s.extended_key_update = true;
    let (mut c, _) = eku_connect(make(&ONCE), Arc::new(s), false);
    c.confirm_handshake().unwrap();
    assert_eq!(
        c.start_extended_key_update(),
        Err(Error::FailedToGetRandomBytes)
    );
    assert!(c.alert().is_none());
    let mut buf = Vec::new();
    assert!(c.write_hs(&mut buf).is_none() && buf.is_empty());
    assert!(eku_export(&c, 0).is_ok());
    assert!(eku_export(&c, 1).is_err());
}

#[test]
fn eku_discard_during_responder_transition_does_not_resurrect_secrets() {
    let (mut c, mut s) = eku_pair();
    let req = eku_start(&mut c);
    s.read_hs(&req).unwrap();
    let response = eku_write(&mut s);
    let update = s.take_extended_key_update().unwrap();
    assert!(!s.discard_exporter(1));
    assert!(s.discard_exporter(0));
    c.read_hs(&response).unwrap();
    let initiator = c.take_extended_key_update().unwrap();
    let body = initiator.keys.local.seal(1, b"h", b"switch");
    assert!(update.keys.remote.open(1, b"h", &body).is_some());
    s.confirm_extended_key_update(1).unwrap();
    assert!(eku_export(&s, 0).is_err());
    assert_eq!(eku_export(&s, 1).unwrap(), eku_export(&c, 1).unwrap());
}

#[test]
fn eku_buffered_malformed_header_is_reported_only_on_resume() {
    let (mut c, mut s) = eku_pair();
    let mut request = eku_start(&mut c);
    request.extend_from_slice(&[253, 1, 0, 0]);
    s.read_hs(&request).unwrap();
    let _ = eku_write(&mut s);
    assert!(s.take_extended_key_update().is_some());
    assert!(s.read_hs(&[]).is_err());
    assert_eq!(s.alert(), Some(AlertDescription::DecodeError));
}
