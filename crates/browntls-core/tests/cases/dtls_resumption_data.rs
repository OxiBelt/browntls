// Shared cases, included after `cases/dtls12.rs` (whose configurations
// they use) by `tests/dtls.rs` (RustCrypto provider) and
// `tests/dtls_native.rs` (native provider).
//
// `Settings::with_resumption_data`: application data chosen for the
// sessions of servers that the application does not create itself.

mod resumption_data_cases {
    use super::*;
    use browntls_core::client::{ClientSessionMemoryCache, Resumption};
    use browntls_core::server::NoServerSessionStorage;
    use std::sync::Mutex;

    fn versions() -> impl Iterator<Item = dtls::Versions> {
        let tls12 = cfg!(feature = "tls12").then_some(dtls::Versions::V1_2);
        tls12.into_iter().chain([dtls::Versions::V1_3])
    }

    fn configs(tickets: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let chain = server_chain(KeyType::EcdsaP256);
        let mut client = client_config(&chain);
        client.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(32)));
        client.alpn_protocols = vec![b"coap".to_vec()];
        let mut server = dtls_server_config(&chain);
        server.alpn_protocols = client.alpn_protocols.clone();
        #[cfg(feature = "tls12")]
        server.enable_dtls12_resumption().unwrap();
        if tickets {
            server.ticketer = prov::Ticketer::new().unwrap();
            #[cfg(feature = "tls12")]
            {
                server.dtls12_ticketer = prov::Ticketer::new().unwrap();
            }
            server.session_storage = Arc::new(NoServerSessionStorage {});
        } else {
            // DTLS 1.3 sessions are stored, not sealed in the tickets.
            server.ticketer = server_config(&chain).ticketer;
        }
        (Arc::new(client), Arc::new(server))
    }

    fn pair(
        client: &Arc<ClientConfig>,
        server: &Arc<ServerConfig>,
        version: dtls::Versions,
        settings: &dtls::Settings,
    ) -> Pair {
        Pair {
            client: dtls::ClientConnection::new_with_settings(
                client.clone(),
                server_name(),
                dtls::Settings::default().with_versions(version),
            )
            .unwrap(),
            server: dtls::ServerConnection::new_with_settings(
                server.clone(),
                PEER,
                settings.clone().with_versions(version),
            )
            .unwrap(),
        }
    }

    #[test]
    fn the_settings_choose_what_every_session_stores() {
        for version in versions() {
            for tickets in [false, true] {
                let (client, server) = configs(tickets);
                let seen = Arc::new(Mutex::new(Vec::new()));
                let settings = dtls::Settings::default().with_resumption_data({
                    let seen = seen.clone();
                    move |session| {
                        assert_eq!(session.server_name, Some("localhost"));
                        assert_eq!(session.alpn_protocol, Some(&b"coap"[..]));
                        assert!(session.peer_certificates.is_none());
                        let received = session.received.map(<[u8]>::to_vec);
                        let count = received.as_ref().map_or(0, |data| data[0]);
                        seen.lock().unwrap().push(received);
                        vec![count + 1]
                    }
                });
                // Each handshake finds what the one before it stored, also
                // where a resumed DTLS 1.2 handshake renews the ticket. A
                // resumed session ID keeps its first session.
                let renews = tickets || version == dtls::Versions::V1_3;
                for round in 0..3u8 {
                    let mut pair = pair(&client, &server, version, &settings);
                    pair.handshake(&mut Sim::perfect()).unwrap();
                    let stored = if renews { round } else { round.min(1) };
                    let expected = (round > 0).then(|| vec![stored]);
                    assert_eq!(
                        pair.server.received_resumption_data(),
                        expected.as_deref(),
                        "{version:?}, tickets {tickets}, round {round}"
                    );
                    let mut seen = seen.lock().unwrap();
                    assert_eq!(seen.is_empty(), !renews && round > 0);
                    assert!(seen.iter().all(|received| *received == expected));
                    seen.clear();
                }
            }
        }
    }

    #[test]
    fn data_set_on_the_connection_takes_precedence() {
        for version in versions() {
            let (client, server) = configs(true);
            let settings = dtls::Settings::default().with_resumption_data(|_| b"settings".to_vec());
            for (own, next) in [(&b"own"[..], &b"own"[..]), (b"", b"settings")] {
                let mut first = pair(&client, &server, version, &settings);
                first.server.set_resumption_data(own);
                first.handshake(&mut Sim::perfect()).unwrap();
                let mut second = pair(&client, &server, version, &settings);
                second.handshake(&mut Sim::perfect()).unwrap();
                assert_eq!(second.server.received_resumption_data(), Some(next));
            }
        }
    }

    #[test]
    fn data_that_no_session_can_hold_fails_the_handshake() {
        for version in versions() {
            for (len, accepted) in [(65_535, true), (65_536, false)] {
                let (client, server) = configs(false);
                let settings =
                    dtls::Settings::default().with_resumption_data(move |_| vec![7; len]);
                let mut first = pair(&client, &server, version, &settings);
                let result = first.handshake(&mut Sim::perfect());
                assert_eq!(result.is_ok(), accepted, "{version:?}, {len}: {result:?}");
                if accepted {
                    let mut second = pair(&client, &server, version, &settings);
                    second.handshake(&mut Sim::perfect()).unwrap();
                    let received = second.server.received_resumption_data();
                    assert_eq!(
                        received.map(<[u8]>::len),
                        Some(len),
                        "{version:?}, {:?}",
                        second.server.handshake_kind()
                    );
                }
            }
        }
    }

    /// Up to the bound a ticket works, and past it there is none: no size
    /// breaks the handshake that issues it or the one that would return it.
    #[test]
    fn no_ticket_is_too_large_to_return() {
        for version in versions() {
            for retained in [128 * 1024, 1024 * 1024] {
                for (len, issued) in [
                    (56_000, true),
                    (57_400, false),
                    (65_000, false),
                    (65_535, false),
                ] {
                    let (client, server) = configs(true);
                    let settings = dtls::Settings::default()
                        .with_max_retained_handshake_bytes(retained)
                        .unwrap()
                        .with_resumption_data(move |_| vec![7; len]);
                    for round in 0..2 {
                        let mut pair = pair(&client, &server, version, &settings);
                        let mut sim = Sim::perfect();
                        pair.handshake(&mut sim).unwrap();
                        let received = pair.server.received_resumption_data();
                        let expected = (issued && round > 0).then_some(len);
                        assert_eq!(received.map(<[u8]>::len), expected, "{version:?}, {len}");
                        pair.exchange(&mut sim, "whatever the ticket");
                    }
                }
            }
        }
    }
}
