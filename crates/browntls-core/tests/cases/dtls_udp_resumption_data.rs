// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider) after `cases/dtls_udp.rs`,
// whose helpers they use.
//
// Application data that `Settings::with_resumption_data` stores with the
// sessions of a blocking `dtls::UdpServer`.

use browntls_core::pki_types::ServerName;

/// The server configuration for `chain`, with DTLS 1.2 tickets if built.
fn ticket_config(chain: &Chain) -> ServerConfig {
    #[cfg_attr(not(feature = "tls12"), allow(unused_mut))]
    let mut config = dtls_server_config(chain);
    #[cfg(feature = "tls12")]
    {
        config.enable_dtls12_resumption().unwrap();
        config.dtls12_ticketer = prov::Ticketer::new().unwrap();
    }
    config
}

#[test]
fn a_blocking_server_stores_data_with_its_sessions() {
    for version in [
        #[cfg(feature = "tls12")]
        dtls::Versions::V1_2,
        dtls::Versions::V1_3,
    ] {
        let chain = server_chain(KeyType::EcdsaP256);
        let config = ticket_config(&chain);
        // Counts the handshakes of one client.
        let settings = dtls::Settings::default()
            .with_versions(version)
            .with_resumption_data(|session| vec![session.received.map_or(1, |data| data[0] + 1)]);
        let mut server =
            UdpServer::new_with_settings(Arc::new(config), loopback(), settings).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(20)));
        let addr = server.socket().local_addr().unwrap();
        let task = thread::spawn(move || {
            let mut received = Vec::new();
            while received.len() < 3 {
                match server.next_event().unwrap() {
                    ServerEvent::Connected(peer) => {
                        let conn = server.connection(peer).unwrap();
                        received.push(conn.received_resumption_data().map(<[u8]>::to_vec));
                        server.send_to(b"ready", peer).unwrap();
                    }
                    ServerEvent::Closed(_) => {}
                    other => panic!("{other:?}"),
                }
            }
            received
        });
        let config = Arc::new(client_config(&chain));
        for _ in 0..3 {
            let mut client = UdpClient::connect_with_settings(
                config.clone(),
                server_name(),
                client_socket(addr),
                dtls::Settings::default().with_versions(version),
            )
            .unwrap();
            client.set_read_timeout(Some(Duration::from_secs(20)));
            // Reading the reply takes the DTLS 1.3 tickets sent before it.
            let mut data = [0; 16];
            assert_eq!(client.recv(&mut data).unwrap(), 5);
            client.close().unwrap();
        }
        assert_eq!(
            task.join().unwrap(),
            [None, Some(vec![1]), Some(vec![2])],
            "{version:?}"
        );
    }
}

/// Connects `rounds` times to a blocking server that stores `len` bytes
/// with each session; whether each connection resumed one.
fn reconnects(
    config: ServerConfig,
    client: ClientConfig,
    name: ServerName<'static>,
    (versions, len, rounds): (dtls::Versions, usize, usize),
) -> Vec<bool> {
    let settings = dtls::Settings::default()
        .with_versions(versions)
        .with_resumption_data(move |_| vec![7; len]);
    let mut server = UdpServer::new_with_settings(Arc::new(config), loopback(), settings).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(10)));
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let mut resumed = Vec::new();
        while resumed.len() < rounds {
            // A client that cannot connect: the server hears nothing.
            let Ok(event) = server.next_event() else {
                break;
            };
            if let ServerEvent::Connected(peer) = event {
                let received = server.connection(peer).unwrap().received_resumption_data();
                assert!(received.is_none_or(|data| data.len() == len));
                resumed.push(received.is_some());
                server.send_to(b"ready", peer).unwrap();
            }
        }
        resumed
    });
    let client = Arc::new(client);
    for round in 0..rounds {
        let conn = dtls::ClientConnection::new_with_settings(
            client.clone(),
            name.clone(),
            dtls::Settings::default().with_versions(versions),
        )
        .unwrap();
        let mut client = UdpClient::from_connection(conn, client_socket(addr));
        client.set_read_timeout(Some(Duration::from_secs(5)));
        let received = client.recv(&mut [0; 16]);
        assert_eq!(received.ok(), Some(5), "{versions:?}, {len}, round {round}");
        client.close().unwrap();
    }
    task.join().unwrap()
}

/// A stateless server answers a first ClientHello only whole in one
/// datagram: a ticket that would split it is not issued, so that its client
/// always gets in.
#[test]
fn no_ticket_locks_a_client_out_of_a_blocking_server() {
    // DTLS 1.2 alone is answered from the start of a ClientHello.
    #[cfg(feature = "tls12")]
    let anything = [(200, true), (600, true), (1000, true), (5000, true)];
    let one_datagram = [(200, true), (600, true), (1000, false), (5000, false)];
    for (versions, lens) in [
        #[cfg(feature = "tls12")]
        (dtls::Versions::V1_2, anything),
        (dtls::Versions::V1_3, one_datagram),
        #[cfg(feature = "tls12")]
        (dtls::Versions::V1_2And1_3, one_datagram),
    ] {
        for (len, resumes) in lens {
            let chain = server_chain(KeyType::EcdsaP256);
            let resumed = reconnects(
                ticket_config(&chain),
                client_config(&chain),
                server_name(),
                (versions, len, 3),
            );
            assert_eq!(resumed, [false, resumes, resumes], "{versions:?}, {len}");
        }
    }
}
