// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider), after `cases/dtls_udp.rs`
// and `cases/dtls_udp_restart.rs`, whose helpers they use.
//
// A `dtls::UdpServer` whose configuration is chosen from the ClientHello
// (`dtls::Settings::with_config_resolver`).

/// Serves each name with its configuration, once `not_ready` ClientHellos
/// were refused, and nobody else.
#[derive(Debug)]
struct ByName {
    configs: Vec<(&'static str, Arc<ServerConfig>)>,
    not_ready: AtomicUsize,
}

impl dtls::ResolvesServerConfig for ByName {
    fn resolve(&self, hello: browntls_core::server::ClientHello<'_>) -> Option<Arc<ServerConfig>> {
        let name = hello.server_name()?;
        let (_, config) = self.configs.iter().find(|(ours, _)| *ours == name)?;
        self.not_ready
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_err()
            .then(|| config.clone())
    }
}

/// A server for `names`, each with a chain and an ALPN protocol of its own,
/// and the chains.
fn by_name_server(
    names: &[&'static str],
    not_ready: usize,
    settings: dtls::Settings,
) -> (UdpServer, Vec<Chain>) {
    let default = dtls_server_config(&server_chain(KeyType::EcdsaP256));
    let mut configs = Vec::new();
    let mut chains = Vec::new();
    for &name in names {
        let chain = gen_chain(
            KeyType::EcdsaP256,
            &[name],
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        );
        let mut config = dtls_server_config(&chain);
        config.hello_retry_cookies = default.hello_retry_cookies.clone();
        config.alpn_protocols = vec![name.as_bytes().to_vec()];
        configs.push((name, Arc::new(config)));
        chains.push(chain);
    }
    let settings = settings.with_config_resolver(Arc::new(ByName {
        configs,
        not_ready: AtomicUsize::new(not_ready),
    }));
    let mut server = UdpServer::new_with_settings(Arc::new(default), loopback(), settings).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    (server, chains)
}

/// A client for `name` that trusts only `chain` and offers every name as
/// ALPN protocol, before its handshake.
fn named_client(
    chain: &Chain,
    name: &'static str,
    socket: UdpSocket,
    settings: dtls::Settings,
) -> UdpClient {
    let mut config = client_config(chain);
    config.alpn_protocols = vec![b"two.example".to_vec(), b"one.example".to_vec()];
    let conn = dtls::ClientConnection::new_with_settings(
        Arc::new(config),
        name.try_into().unwrap(),
        settings,
    )
    .unwrap();
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(Duration::from_secs(10)));
    client
}

/// The handshake, which only the configuration for `name` completes, and
/// an echoed datagram.
fn served_as(client: &mut UdpClient, name: &str) {
    client.complete_handshake().unwrap();
    assert_eq!(client.connection().alpn_protocol(), Some(name.as_bytes()));
    client.send(name.as_bytes()).unwrap();
    let mut buf = [0; 32];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], name.as_bytes());
}

fn configurations_by_name(settings: dtls::Settings) {
    let names = ["one.example", "two.example"];
    let (server, chains) = by_name_server(&names, 0, settings.clone());
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || echo_restarts(server));

    // Nobody serves this name: its ClientHellos are ignored and keep
    // nothing.
    let mut refused = named_client(
        &chains[0],
        "three.example",
        client_socket(remote),
        settings.clone(),
    );
    refused.set_read_timeout(Some(Duration::from_millis(200)));
    assert_eq!(
        refused.complete_handshake().unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );

    let socket = client_socket(remote);
    let address = socket.local_addr().unwrap();
    let mut one = named_client(&chains[0], names[0], socket, settings.clone());
    served_as(&mut one, names[0]);
    // The client restarts on its address and asks for the other name: the
    // handshake that replaces its association chooses again.
    drop(one);
    let socket = UdpSocket::bind(address).unwrap();
    socket.connect(remote).unwrap();
    let mut two = named_client(&chains[1], names[1], socket, settings);
    served_as(&mut two, names[1]);
    two.close().unwrap();

    let (log, handshakes) = serving.join().unwrap();
    assert_eq!(
        log,
        [
            "connected",
            "one.example",
            "replaced",
            "connected",
            "two.example",
            "closed"
        ]
    );
    assert_eq!(handshakes, 0);
}

#[test]
fn a_server_chooses_each_clients_configuration_by_name() {
    configurations_by_name(dtls::Settings::default());
    configurations_by_name(migration_settings(dtls::Versions::V1_3, 8));
}

#[cfg(feature = "tls12")]
#[test]
fn a_dtls12_server_chooses_each_clients_configuration_by_name() {
    configurations_by_name(dtls::Settings::default().with_versions(dtls::Versions::V1_2));
}

/// Refusing puts a choice off: the client sends its ClientHello again.
#[test]
fn a_configuration_ready_later_serves_the_retransmitted_client_hello() {
    let names = ["one.example"];
    let (server, chains) = by_name_server(&names, 1, dtls::Settings::default());
    let remote = server.socket().local_addr().unwrap();
    let serving = thread::spawn(move || echo(server, 1));
    let mut client = named_client(
        &chains[0],
        names[0],
        client_socket(remote),
        dtls::Settings::default(),
    );
    served_as(&mut client, names[0]);
    client.close().unwrap();
    assert_eq!(
        serving.join().unwrap(),
        ["connected", "one.example", "closed"]
    );
}

/// The constructor checks the default configuration as ever.
#[test]
fn a_server_with_a_resolver_still_needs_a_cookie_sealer() {
    let config = Arc::new(server_config(&server_chain(KeyType::EcdsaP256)));
    let settings = dtls::Settings::default().with_config_resolver(Arc::new(ByName {
        configs: Vec::new(),
        not_ready: AtomicUsize::new(0),
    }));
    let err = UdpServer::new_with_settings(config, loopback(), settings).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}
