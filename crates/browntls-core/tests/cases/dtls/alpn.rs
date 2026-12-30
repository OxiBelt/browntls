// Included by `cases/dtls.rs`: ALPN protocols given to a DTLS client for one
// connection, instead of its configuration's.

fn alpn_list(protocols: &[&str]) -> Vec<Vec<u8>> {
    protocols.iter().map(|p| p.as_bytes().to_vec()).collect()
}

/// One client and one server configuration for every case: the client's list
/// says "config", the server knows "config", "one" and "two".
fn alpn_configs(chain: &Chain) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut client = client_config(chain);
    client.alpn_protocols = alpn_list(&["config"]);
    let mut server = dtls_server_config(chain);
    server.alpn_protocols = alpn_list(&["config", "one", "two"]);
    (Arc::new(client), Arc::new(server))
}

/// The protocol negotiated under `versions` when the client offers `alpn`,
/// or its configuration's list without one. The server asks for a cookie
/// first, so the offer is also the second ClientHello's.
fn negotiate_alpn(
    (client, server): &(Arc<ClientConfig>, Arc<ServerConfig>),
    versions: dtls::Versions,
    alpn: Option<&[&str]>,
) -> Result<Option<Vec<u8>>, Failure> {
    let settings = || dtls::Settings::default().with_versions(versions);
    let client = match alpn {
        Some(alpn) => dtls::ClientConnection::new_with_alpn_and_settings(
            client.clone(),
            server_name(),
            alpn_list(alpn),
            settings(),
        ),
        None => {
            dtls::ClientConnection::new_with_settings(client.clone(), server_name(), settings())
        }
    };
    let mut pair = Pair {
        client: client.unwrap(),
        server: dtls::ServerConnection::new_with_settings(server.clone(), PEER, settings())
            .unwrap(),
    };
    pair.handshake(&mut Sim::perfect())?;
    assert_eq!(pair.client.alpn_protocol(), pair.server.alpn_protocol());
    Ok(pair.client.alpn_protocol().map(<[u8]>::to_vec))
}

fn check_alpn_overrides(versions: dtls::Versions) {
    let configs = alpn_configs(&server_chain(KeyType::EcdsaP256));
    let negotiated = |alpn| negotiate_alpn(&configs, versions, alpn).unwrap();
    assert_eq!(negotiated(None).as_deref(), Some(&b"config"[..]));
    // Connections of one configuration, each with its own protocol.
    assert_eq!(negotiated(Some(&["one"])).as_deref(), Some(&b"one"[..]));
    assert_eq!(
        negotiated(Some(&["unknown", "two"])).as_deref(),
        Some(&b"two"[..])
    );
    // An empty list offers no ALPN: the configuration's is not a fallback.
    assert_eq!(negotiated(Some(&[])), None);
    // Nor is it one when the server knows none of the protocols given.
    let refused = negotiate_alpn(&configs, versions, Some(&["unknown"]));
    assert!(
        matches!(
            refused,
            Err(Failure::Server(Error::NoApplicationProtocol)
                | Failure::Client(Error::AlertReceived(
                    browntls_core::AlertDescription::NoApplicationProtocol
                )))
        ),
        "{refused:?}"
    );
}

#[test]
fn alpn_override_replaces_the_configured_offer() {
    check_alpn_overrides(dtls::Versions::V1_3);
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_alpn_override_replaces_the_configured_offer() {
    check_alpn_overrides(dtls::Versions::V1_2);
}

/// 0-RTT goes by the protocol of the ticket, wherever the offer came from:
/// accepted if the server selects it again, declined otherwise.
#[test]
fn alpn_override_goes_with_early_data() {
    let (mut client, mut server) = early_configs();
    Arc::get_mut(&mut client).unwrap().alpn_protocols = alpn_list(&["config"]);
    server.alpn_protocols = alpn_list(&["config", "one", "two"]);
    let server = Arc::new(server);
    let offering = |alpn| {
        dtls::ClientConnection::new_with_alpn(client.clone(), server_name(), alpn_list(alpn))
            .unwrap()
    };
    let accepting =
        || dtls::ServerConnection::new_without_cookie_exchange(server.clone(), PEER).unwrap();
    for (alpn, selected) in [(&["two"][..], "two"), (&["two", "one"], "one")] {
        let mut pair = Pair {
            client: offering(&["two"]),
            server: accepting(),
        };
        pair.handshake(&mut Sim::perfect()).unwrap();

        let mut conn = offering(alpn);
        assert_eq!(conn.early_data_alpn(), Some(&b"two"[..]));
        let mut datagrams = client_datagrams(&mut conn, Duration::from_secs(1000));
        let mut early = Vec::new();
        conn.send_early_data(b"zero rtt", &mut early).unwrap();
        datagrams.push(early);
        let mut srv = EarlyServer::new(accepting());
        run_early(&mut Sim::perfect(), &mut conn, &mut srv, datagrams);
        assert_eq!(conn.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(conn.alpn_protocol(), Some(selected.as_bytes()));
        assert_eq!(srv.conn.alpn_protocol(), Some(selected.as_bytes()));
        assert_eq!(conn.is_early_data_accepted(), selected == "two");
        assert_eq!(srv.early.len(), usize::from(selected == "two"));
    }
}

/// The override goes with a service identity too, and the constructors
/// without settings use DTLS 1.3.
#[test]
fn alpn_override_with_and_without_a_service_identity() {
    use browntls_core::pki_types::{DnsName, ServerName};
    use browntls_core::{
        ClientServerIdentity, ReferenceIdentifier, RootCertStore, ServiceIdentity,
    };

    let chain = server_chain(KeyType::EcdsaP256);
    let (client, server) = alpn_configs(&chain);
    let mut roots = RootCertStore::empty();
    roots.add(chain.ca.clone()).unwrap();
    let mut webpki = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    webpki.alpn_protocols = client.alpn_protocols.clone();
    let reference = ReferenceIdentifier::Dns(DnsName::try_from_ascii("localhost").unwrap());
    let identity = ClientServerIdentity::new(
        ServerName::try_from("route.example").unwrap(),
        ServiceIdentity::new(vec![reference.clone()]).unwrap(),
    );
    for (client, name, matched) in [
        (
            dtls::ClientConnection::new_with_alpn(client, server_name(), alpn_list(&["one"])),
            "localhost",
            None,
        ),
        (
            dtls::ClientConnection::new_with_identity_and_alpn(
                Arc::new(webpki),
                identity,
                alpn_list(&["one"]),
            ),
            "route.example",
            Some(&reference),
        ),
    ] {
        let mut pair = Pair {
            client: client.unwrap(),
            server: dtls::ServerConnection::new(server.clone(), PEER).unwrap(),
        };
        pair.handshake(&mut Sim::perfect()).unwrap();
        assert_dtls13(&pair);
        assert_eq!(pair.client.alpn_protocol(), Some(&b"one"[..]));
        assert_eq!(pair.server.server_name(), Some(name));
        assert_eq!(pair.client.matched_service_identity(), matched);
    }
}
