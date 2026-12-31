// Shared cases, included after `cases/dtls_early_data.rs` and
// `cases/dtls_cookie.rs`, whose helpers they use, by `tests/dtls.rs`
// (RustCrypto provider) and `tests/dtls_native.rs` (native provider).
//
// Choosing the server configuration from the ClientHello
// (`dtls::Settings::with_config_resolver`): by server name and ALPN offer,
// through the stateless `Acceptor` and `ServerConnection`, and what happens
// to a client the resolver refuses and to a configuration it cannot use.

/// What a resolver saw of a ClientHello.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SeenHello {
    name: Option<String>,
    alpn: Vec<Vec<u8>>,
}

type Choice = Box<dyn Fn(&SeenHello) -> Option<Arc<ServerConfig>> + Send + Sync>;

/// A resolver made of a closure, which logs what it saw.
struct Choosing {
    choice: Choice,
    seen: std::sync::Mutex<Vec<SeenHello>>,
}

impl std::fmt::Debug for Choosing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Choosing").finish_non_exhaustive()
    }
}

impl Choosing {
    fn new(
        choice: impl Fn(&SeenHello) -> Option<Arc<ServerConfig>> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            choice: Box::new(choice),
            seen: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Always `config`.
    fn always(config: &Arc<ServerConfig>) -> Arc<Self> {
        let config = config.clone();
        Self::new(move |_| Some(config.clone()))
    }

    /// `configs[0]` for the first ClientHello, `configs[1]` for the second.
    fn in_turn(configs: [Option<Arc<ServerConfig>>; 2]) -> Arc<Self> {
        let turn = std::sync::atomic::AtomicUsize::new(0);
        Self::new(move |_| {
            let turn = turn.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            configs[turn].clone()
        })
    }

    fn seen(&self) -> Vec<SeenHello> {
        self.seen.lock().unwrap().clone()
    }

    fn settings(self: &Arc<Self>) -> dtls::Settings {
        dtls::Settings::default().with_config_resolver(self.clone())
    }
}

impl dtls::ResolvesServerConfig for Choosing {
    fn resolve(&self, hello: browntls_core::server::ClientHello<'_>) -> Option<Arc<ServerConfig>> {
        let seen = SeenHello {
            name: hello.server_name().map(str::to_owned),
            alpn: hello
                .alpn()
                .map(|protocols| protocols.map(<[u8]>::to_vec).collect())
                .unwrap_or_default(),
        };
        let config = (self.choice)(&seen);
        self.seen.lock().unwrap().push(seen);
        config
    }
}

/// A server for `names` with its own chain; its cookies are `base`'s.
fn named_server(names: &[&str], base: &ServerConfig) -> (Chain, ServerConfig) {
    let chain = gen_chain(
        KeyType::EcdsaP256,
        names,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    let mut config = dtls_server_config(&chain);
    config.hello_retry_cookies = base.hello_retry_cookies.clone();
    (chain, config)
}

/// The default configuration of these cases: its certificate is served to
/// nobody.
fn unserved_default() -> ServerConfig {
    dtls_server_config(&server_chain(KeyType::EcdsaP256))
}

fn client_for(config: ClientConfig, name: &'static str) -> dtls::ClientConnection {
    dtls::ClientConnection::new(Arc::new(config), name.try_into().unwrap()).unwrap()
}

/// The first ClientHello through `acceptor`, which must keep nothing, then
/// the datagrams of the second one.
fn cookie_round(
    acceptor: &dtls::Acceptor,
    client: &mut dtls::ClientConnection,
    now: Duration,
) -> Vec<Vec<u8>> {
    let mut first = client_datagrams(client, now);
    assert_eq!(first.len(), 1, "the first ClientHello fits one datagram");
    let mut retry = Vec::new();
    let accepted = acceptor
        .accept(&mut first[0], PEER, &mut retry, now)
        .unwrap();
    assert!(matches!(accepted, dtls::Accepted::Retry), "{accepted:?}");
    client.read_datagram(&mut retry, now).unwrap();
    client_datagrams(client, now)
}

/// The cookie exchange through `acceptor`, then the connection it returns,
/// which has read the whole second ClientHello.
fn accept_after_cookie(
    acceptor: &dtls::Acceptor,
    mut client: dtls::ClientConnection,
    now: Duration,
) -> Pair {
    let mut second = cookie_round(acceptor, &mut client, now).into_iter();
    let accepted = acceptor
        .accept(&mut second.next().unwrap(), PEER, &mut Vec::new(), now)
        .unwrap();
    let dtls::Accepted::Connection(mut server) = accepted else {
        panic!("{accepted:?}");
    };
    for mut datagram in second {
        server.read_datagram(&mut datagram, now).unwrap();
    }
    Pair {
        client,
        server: *server,
    }
}

/// Two services by name behind one `Acceptor`, `one.example` with ALPN.
/// Returns the two chains, the acceptor's default configuration, and the
/// resolver.
fn two_services() -> (Chain, Chain, Arc<ServerConfig>, Arc<Choosing>) {
    let base = unserved_default();
    let (one, mut one_config) = named_server(&["one.example"], &base);
    one_config.alpn_protocols = vec![b"coap".to_vec()];
    let (two, two_config) = named_server(&["two.example"], &base);
    let (one_config, two_config) = (Arc::new(one_config), Arc::new(two_config));
    let resolver = Choosing::new(move |hello| match hello.name.as_deref() {
        Some("one.example") => Some(one_config.clone()),
        Some("two.example") => Some(two_config.clone()),
        _ => None,
    });
    (one, two, Arc::new(base), resolver)
}

#[test]
fn the_acceptor_serves_each_name_with_its_own_configuration() {
    let (one, two, base, resolver) = two_services();
    let acceptor = dtls::Acceptor::new_with_settings(base, resolver.settings()).unwrap();
    let now = Duration::from_secs(5);
    for (name, chain, alpn) in [
        ("one.example", &one, Some(&b"coap"[..])),
        ("two.example", &two, None),
    ] {
        let mut config = client_config(chain);
        if alpn.is_some() {
            config.alpn_protocols = vec![b"other".to_vec(), b"coap".to_vec()];
        }
        let offered = config.alpn_protocols.clone();
        // The client accepts only its own service's certificate.
        let mut pair = accept_after_cookie(&acceptor, client_for(config, name), now);
        let mut sim = Sim::perfect();
        sim.now = now;
        pair.handshake(&mut sim).unwrap();
        assert_dtls13(&pair);
        assert_eq!(pair.server.server_name(), Some(name));
        assert_eq!(pair.client.alpn_protocol(), alpn);
        pair.exchange(&mut sim, name);
        // Asked once for each ClientHello, which both show the same.
        let hello = SeenHello {
            name: Some(name.to_owned()),
            alpn: offered,
        };
        assert_eq!(resolver.seen(), [hello.clone(), hello]);
        resolver.seen.lock().unwrap().clear();
    }
}

#[test]
fn a_kept_connection_chooses_once_whatever_the_network_does() {
    let (one, _, base, resolver) = two_services();
    // One connection answers both ClientHellos, or the only one.
    for cookie in [true, false] {
        let new = match cookie {
            true => dtls::ServerConnection::new_with_settings,
            false => dtls::ServerConnection::new_without_cookie_exchange_with_settings,
        };
        for lost in 0..4 {
            let mut config = client_config(&one);
            config.alpn_protocols = vec![b"coap".to_vec()];
            let mut pair = Pair {
                client: client_for(config, "one.example"),
                server: new(base.clone(), PEER, resolver.settings()).unwrap(),
            };
            assert_eq!(pair.server.server_name(), None);
            let drop = move |n: usize, _: &[u8]| match n == lost {
                true => Fate::Drop,
                false => Fate::Deliver,
            };
            let mut sim = Sim::new(Link::new(drop), Link::new(drop));
            pair.handshake(&mut sim).unwrap();
            assert_dtls13(&pair);
            assert_eq!(pair.client.alpn_protocol(), Some(&b"coap"[..]));
            pair.exchange(&mut sim, "chosen");
            assert_eq!(resolver.seen().len(), 1, "cookie {cookie}, lost {lost}");
            resolver.seen.lock().unwrap().clear();
        }
    }
}

#[test]
fn the_hello_retry_request_asks_for_a_group_of_the_configuration_chosen() {
    let base = unserved_default();
    let (chain, mut chosen) = named_server(&["localhost"], &base);
    let mut only_p384 = prov::default_provider();
    only_p384.kx_groups = vec![prov::kx_group::SECP384R1];
    let mut config = ServerConfig::builder_with_provider(Arc::new(only_p384))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    config.hello_retry_cookies = chosen.hello_retry_cookies.take();
    let resolver = Choosing::always(&Arc::new(config));
    let acceptor = dtls::Acceptor::new_with_settings(Arc::new(base), resolver.settings()).unwrap();
    let mut provider = prov::default_provider();
    provider.kx_groups = vec![prov::kx_group::X25519, prov::kx_group::SECP384R1];
    let client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_no_client_auth();
    let now = Duration::from_secs(5);
    let mut pair = accept_after_cookie(&acceptor, client_for(client, "localhost"), now);
    let mut sim = Sim::perfect();
    sim.now = now;
    pair.handshake(&mut sim).unwrap();
    assert_eq!(
        pair.client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(browntls_core::NamedGroup::secp384r1)
    );
}

#[test]
fn a_refused_name_gets_silence_then_with_a_cookie_an_alert() {
    let (one, _, base, resolver) = two_services();
    let now = Duration::from_secs(5);
    // Nobody verified the address: nothing is sent, nothing is kept.
    let acceptor = dtls::Acceptor::new_with_settings(base.clone(), resolver.settings()).unwrap();
    let mut client = client_for(client_config(&one), "three.example");
    let mut hello = client_datagrams(&mut client, now).remove(0);
    let mut out = Vec::new();
    let accepted = acceptor.accept(&mut hello, PEER, &mut out, now).unwrap();
    assert!(matches!(accepted, dtls::Accepted::Ignored), "{accepted:?}");
    assert!(out.is_empty());

    // Refused only once the cookie came back.
    for (name, alert) in [
        (
            Some("one.example"),
            browntls_core::AlertDescription::UnrecognisedName,
        ),
        (None, browntls_core::AlertDescription::AccessDenied),
    ] {
        let resolver = Choosing::in_turn([Some(base.clone()), None]);
        let acceptor =
            dtls::Acceptor::new_with_settings(base.clone(), resolver.settings()).unwrap();
        let mut provider = prov::default_provider();
        // One small key share: the second ClientHello fits one datagram.
        provider.kx_groups = vec![prov::kx_group::X25519];
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&one))
            .with_no_client_auth();
        config.enable_sni = name.is_some();
        let mut client = client_for(config, "one.example");
        let mut second = cookie_round(&acceptor, &mut client, now);
        assert_eq!(second.len(), 1);
        let mut out = Vec::new();
        let accepted = acceptor
            .accept(&mut second[0], PEER, &mut out, now)
            .unwrap();
        assert!(matches!(accepted, dtls::Accepted::Rejected), "{accepted:?}");
        assert_eq!(
            client.read_datagram(&mut out, now).unwrap_err(),
            Error::AlertReceived(alert)
        );
        assert_eq!(resolver.seen().len(), 2);
    }
}

/// The error of a connection that reads a first ClientHello, and the alert
/// the client gets.
fn refused_by_connection(
    base: &Arc<ServerConfig>,
    resolver: &Arc<Choosing>,
    chain: &Chain,
) -> (Error, Error) {
    let now = Duration::from_secs(5);
    let mut client = client_for(client_config(chain), "localhost");
    let mut server =
        dtls::ServerConnection::new_with_settings(base.clone(), PEER, resolver.settings()).unwrap();
    let mut hello = client_datagrams(&mut client, now).remove(0);
    let err = server.read_datagram(&mut hello, now).unwrap_err();
    let mut out = Vec::new();
    assert!(server.write_datagram(&mut out, now).unwrap());
    (err, client.read_datagram(&mut out, now).unwrap_err())
}

#[test]
fn a_configuration_that_cannot_serve_is_the_callers_error() {
    let base = Arc::new(unserved_default());
    let (chain, good) = named_server(&["localhost"], &base);
    let mut other_cookies = good.clone();
    other_cookies.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    let mut no_cookies = good.clone();
    no_cookies.hello_retry_cookies = None;
    // Refused by the checks of every server connection.
    let mut shared_key = good.clone();
    shared_key.ticketer = good.hello_retry_cookies.clone().unwrap();
    let now = Duration::from_secs(5);
    for (bad, why) in [
        (other_cookies, "share the default one's"),
        (no_cookies, "need hello_retry_cookies"),
        (shared_key, "must not be the ticketer"),
    ] {
        let bad = Arc::new(bad);
        let resolver = Choosing::always(&bad);
        let acceptor =
            dtls::Acceptor::new_with_settings(base.clone(), resolver.settings()).unwrap();
        let mut client = client_for(client_config(&chain), "localhost");
        let mut hello = client_datagrams(&mut client, now).remove(0);
        let mut out = Vec::new();
        let err = acceptor
            .accept(&mut hello, PEER, &mut out, now)
            .unwrap_err();
        assert!(err.to_string().contains(why), "{err}");
        assert!(out.is_empty());

        let (err, alert) = refused_by_connection(&base, &resolver, &chain);
        assert!(err.to_string().contains(why), "{err}");
        assert_eq!(
            alert,
            Error::AlertReceived(browntls_core::AlertDescription::InternalError)
        );
    }

    // Without the cookie exchange the cookies are nobody's business.
    let (_, mut config) = named_server(&["localhost"], &base);
    config.hello_retry_cookies = None;
    config.cert_resolver = good.cert_resolver.clone();
    let resolver = Choosing::always(&Arc::new(config));
    let mut pair = Pair {
        client: client_for(client_config(&chain), "localhost"),
        server: dtls::ServerConnection::new_without_cookie_exchange_with_settings(
            base,
            PEER,
            resolver.settings(),
        )
        .unwrap(),
    };
    pair.handshake(&mut Sim::perfect()).unwrap();
    assert_dtls13(&pair);
}

#[test]
fn the_default_configuration_is_checked_too() {
    let resolver = Choosing::always(&Arc::new(unserved_default()));
    let mut without_cookies = unserved_default();
    without_cookies.hello_retry_cookies = None;
    assert!(
        dtls::Acceptor::new_with_settings(Arc::new(without_cookies), resolver.settings()).is_err()
    );
}

#[test]
fn a_choice_that_drops_the_suite_of_the_cookie_fails_the_handshake() {
    use browntls_core::CipherSuite;
    let chain = server_chain(KeyType::EcdsaP256);
    let first = dtls_server_config_with_suite(&chain, CipherSuite::TLS13_AES_128_GCM_SHA256);
    let mut second =
        dtls_server_config_with_suite(&chain, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    second.hello_retry_cookies = first.hello_retry_cookies.clone();
    let first = Arc::new(first);
    let resolver = Choosing::in_turn([Some(first.clone()), Some(Arc::new(second))]);
    let acceptor = dtls::Acceptor::new_with_settings(first, resolver.settings()).unwrap();
    let now = Duration::from_secs(5);
    let mut client = client_for(client_config(&chain), "localhost");
    let mut second = cookie_round(&acceptor, &mut client, now).into_iter();
    let mut reply = Vec::new();
    // The second ClientHello may take two datagrams: then the connection
    // that reads the second one fails.
    match acceptor
        .accept(&mut second.next().unwrap(), PEER, &mut reply, now)
        .unwrap()
    {
        dtls::Accepted::Rejected => {}
        dtls::Accepted::Connection(mut server) => {
            assert!(
                second.any(|mut datagram| server.read_datagram(&mut datagram, now).is_err()),
                "the changed choice was accepted"
            );
            assert!(server.write_datagram(&mut reply, now).unwrap());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        client.read_datagram(&mut reply, now).unwrap_err(),
        Error::AlertReceived(browntls_core::AlertDescription::IllegalParameter)
    );
}

#[test]
fn a_broken_hello_never_reaches_the_resolver() {
    let (_, _, base, resolver) = two_services();
    let acceptor = dtls::Acceptor::new_with_settings(base, resolver.settings()).unwrap();
    let chain = server_chain(KeyType::EcdsaP256);
    let now = Duration::from_secs(5);
    let mut client = client_for(client_config(&chain), "one.example");
    let mut hello = client_datagrams(&mut client, now).remove(0);
    // Not a `legacy_version` any DTLS client sends, with its cookie field
    // set: a DTLS 1.3-only endpoint refuses it (RFC 9147 §5.3).
    let cookie_len = 13 + 12 + 2 + 32 + 1 + usize::from(hello[13 + 12 + 2 + 32]);
    assert_eq!(hello[cookie_len], 0, "an empty legacy_cookie");
    hello[cookie_len] = 1;
    let mut out = Vec::new();
    let accepted = acceptor.accept(&mut hello, PEER, &mut out, now).unwrap();
    assert!(matches!(accepted, dtls::Accepted::Ignored), "{accepted:?}");
    assert!(out.is_empty() && resolver.seen().is_empty());
}

#[test]
fn early_data_skips_the_cookie_with_a_resolved_configuration() {
    let (client, server) = early_configs();
    let server = Arc::new(server);
    // The default configuration takes no early data; the one chosen does.
    let mut base = unserved_default();
    base.hello_retry_cookies = server.hello_retry_cookies.clone();
    let base = Arc::new(base);
    let resolver = Choosing::always(&server);
    let settings = resolver.settings().with_early_data_without_cookie();
    let new = |settings: dtls::Settings| {
        dtls::ServerConnection::new_with_settings(base.clone(), PEER, settings).unwrap()
    };
    obtain_tickets(&client, new(settings.clone()));

    let acceptor = dtls::Acceptor::new_with_settings(base.clone(), settings).unwrap();
    let (mut conn, datagrams) = client_with_early_data(&client, &[b"zero rtt"]);
    let now = Duration::from_secs(1000);
    // Both in one datagram, as another implementation may send them.
    let mut coalesced = datagrams.concat();
    let received = coalesced.len();
    let accepted = acceptor
        .accept(&mut coalesced, PEER, &mut Vec::new(), now)
        .unwrap();
    let dtls::Accepted::Connection(server) = accepted else {
        panic!("{accepted:?}");
    };
    let mut server = EarlyServer::new(*server);
    server.received = received;
    assert!(server.conn.skipped_cookie_exchange());
    assert_eq!(
        server.conn.take_acceptor_early_data(),
        [b"zero rtt".to_vec()]
    );
    run_early(&mut Sim::perfect(), &mut conn, &mut server, Vec::new());
    assert!(conn.is_early_data_accepted());
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_clients_are_served_by_name_too() {
    let (one, _, base, resolver) = two_services();
    for versions in [dtls::Versions::V1_2, dtls::Versions::V1_2And1_3] {
        let acceptor = dtls::Acceptor::new_with_settings(
            base.clone(),
            resolver.settings().with_versions(versions),
        )
        .unwrap();
        let client = dtls::ClientConnection::new_with_versions(
            Arc::new(client_config(&one)),
            "one.example".try_into().unwrap(),
            dtls::Versions::V1_2,
        )
        .unwrap();
        let now = Duration::from_secs(5);
        let mut pair = accept_after_cookie(&acceptor, client, now);
        let mut sim = Sim::perfect();
        sim.now = now;
        pair.handshake(&mut sim).unwrap();
        assert_eq!(
            pair.client.protocol_version(),
            Some(ProtocolVersion::DTLSv1_2)
        );
        pair.exchange(&mut sim, "dtls 1.2");
    }
    assert!(
        resolver
            .seen()
            .iter()
            .all(|hello| hello.name.as_deref() == Some("one.example"))
    );
}

/// A DTLS 1.2 client for `name` that sent its first ClientHello, which is
/// also returned.
#[cfg(feature = "tls12")]
fn dtls12_client(
    chain: &Chain,
    name: &'static str,
    now: Duration,
) -> (dtls::ClientConnection, Vec<u8>) {
    let mut client = dtls::ClientConnection::new_with_versions(
        Arc::new(client_config(chain)),
        name.try_into().unwrap(),
        dtls::Versions::V1_2,
    )
    .unwrap();
    let mut hello = client_datagrams(&mut client, now);
    assert_eq!(hello.len(), 1);
    (client, hello.remove(0))
}

/// Nothing ties the ClientHello that answers a HelloVerifyRequest to the one
/// before: a connection kept in between chooses again, so nobody gets the
/// configuration of one name and the handshake of another.
#[cfg(feature = "tls12")]
#[test]
fn a_client_that_renames_its_server_after_hello_verify_request_is_chosen_for_again() {
    let (one, two, base, resolver) = two_services();
    let now = Duration::from_secs(5);
    let (_, mut first) = dtls12_client(&one, "one.example", now);
    // This client has not been heard yet, and takes the other's challenge.
    let (mut client, _) = dtls12_client(&two, "two.example", now);
    let settings = resolver
        .settings()
        .with_versions(dtls::Versions::V1_2And1_3);
    let mut server = dtls::ServerConnection::new_with_settings(base, PEER, settings).unwrap();
    server.read_datagram(&mut first, now).unwrap();
    let mut challenge = Vec::new();
    assert!(server.write_datagram(&mut challenge, now).unwrap());
    client.read_datagram(&mut challenge, now).unwrap();

    // The client trusts only the certificate of "two.example".
    let mut pair = Pair { client, server };
    let mut sim = Sim::perfect();
    sim.now = now;
    pair.handshake(&mut sim).unwrap();
    assert_eq!(pair.server.server_name(), Some("two.example"));
    pair.exchange(&mut sim, "renamed");
    let names: Vec<_> = resolver
        .seen()
        .into_iter()
        .map(|hello| hello.name)
        .collect();
    assert_eq!(
        names,
        [Some("one.example".into()), Some("two.example".into())]
    );
}

/// The cookie in a HelloRetryRequest datagram.
#[cfg(feature = "tls12")]
fn hello_retry_request_cookie(datagram: &[u8]) -> Vec<u8> {
    // Record and handshake headers, legacy_version and random, session ID,
    // suite, compression method and the length of the extensions.
    let session_id = 13 + 12 + 2 + 32;
    let mut at = session_id + 1 + usize::from(datagram[session_id]) + 2 + 1 + 2;
    let u16_at = |at: usize| u16::from_be_bytes([datagram[at], datagram[at + 1]]);
    loop {
        let (typ, len) = (u16_at(at), usize::from(u16_at(at + 2)));
        if typ == 44 {
            return datagram[at + 6..at + 4 + len].to_vec();
        }
        at += 4 + len;
    }
}

/// A HelloRetryRequest cookie verifies the address, but not in the field of
/// a HelloVerifyRequest cookie: a DTLS 1.2 connection made for it would send
/// a challenge of its own and wait for another ClientHello.
#[cfg(feature = "tls12")]
#[test]
fn a_hello_retry_request_cookie_in_legacy_cookie_keeps_no_connection() {
    let (one, _, base, resolver) = two_services();
    let settings = resolver
        .settings()
        .with_versions(dtls::Versions::V1_2And1_3);
    let acceptor = dtls::Acceptor::new_with_settings(base, settings).unwrap();
    let now = Duration::from_secs(5);
    let mut dtls13 = client_for(client_config(&one), "one.example");
    let mut hello = client_datagrams(&mut dtls13, now).remove(0);
    let mut retry = Vec::new();
    acceptor.accept(&mut hello, PEER, &mut retry, now).unwrap();
    let cookie = hello_retry_request_cookie(&retry);

    // A HelloVerifyRequest with it, which a DTLS 1.2 client echoes.
    let (mut client, _) = dtls12_client(&one, "one.example", now);
    let body_len = 3 + cookie.len() as u8;
    let mut challenge = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0];
    challenge.extend_from_slice(&(12 + u16::from(body_len)).to_be_bytes());
    challenge.extend_from_slice(&[3, 0, 0, body_len, 0, 0, 0, 0, 0, 0, 0, body_len]);
    challenge.extend_from_slice(&[0xfe, 0xff, cookie.len() as u8]);
    challenge.extend_from_slice(&cookie);
    client.read_datagram(&mut challenge, now).unwrap();
    let mut second = client_datagrams(&mut client, now).remove(0);
    assert!(second.windows(cookie.len()).any(|bytes| bytes == cookie));

    let asked = resolver.seen().len();
    let mut out = Vec::new();
    let accepted = acceptor.accept(&mut second, PEER, &mut out, now).unwrap();
    // Challenged afresh, without a connection or a choice.
    assert!(matches!(accepted, dtls::Accepted::Retry), "{accepted:?}");
    assert_eq!(resolver.seen().len(), asked);
    client.read_datagram(&mut out, now).unwrap();
    let mut third = client_datagrams(&mut client, now).remove(0);
    let accepted = acceptor
        .accept(&mut third, PEER, &mut Vec::new(), now)
        .unwrap();
    assert!(
        matches!(accepted, dtls::Accepted::Connection(_)),
        "{accepted:?}"
    );
}
