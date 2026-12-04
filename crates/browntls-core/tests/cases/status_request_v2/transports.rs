// The unbuffered API and DTLS 1.2, which share the TLS 1.2 handshake.

mod transports {
    use browntls_core::client::UnbufferedClientConnection;
    use browntls_core::dtls;
    use browntls_core::server::UnbufferedServerConnection;
    use browntls_core::unbuffered::{ConnectionState, UnbufferedConnectionCommon};

    use super::*;

    /// Drives an unbuffered connection until it needs input or may write
    /// application data; appends what it sends to `out`.
    fn pump<D: browntls_core::SideData>(
        conn: &mut UnbufferedConnectionCommon<D>,
        incoming: &mut Vec<u8>,
        out: &mut Vec<u8>,
    ) -> bool {
        for _ in 0..100 {
            let status = conn.process_tls_records(incoming);
            let discard = status.discard;
            let mut done = None;
            match status.state.unwrap() {
                ConnectionState::EncodeTlsData(mut e) => {
                    let mut buf = vec![0u8; 0x1_0000];
                    let n = e.encode(&mut buf).unwrap();
                    out.extend_from_slice(&buf[..n]);
                }
                ConnectionState::TransmitTlsData(t) => t.done(),
                ConnectionState::BlockedHandshake => done = Some(false),
                ConnectionState::WriteTraffic(_) => done = Some(true),
                other => panic!("unexpected state {other:?}"),
            }
            incoming.drain(..discard);
            if let Some(writable) = done {
                return writable;
            }
        }
        panic!("unbuffered connection did not settle");
    }

    #[test]
    fn the_unbuffered_api_staples_the_chain() {
        let pki = Pki::new();
        let verifier = Recording::new(pki.webpki(None));
        let mut client = UnbufferedClientConnection::new(
            Arc::new(client(verifier.clone(), TLS12, true)),
            server_name(),
        )
        .unwrap();
        let mut server = UnbufferedServerConnection::new(Arc::new(server(
            pki.key(&responses(true, true)),
            TLS12,
            true,
        )))
        .unwrap();
        let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
        let mut finished = false;
        for _ in 0..8 {
            let client_done = pump(&mut client, &mut to_client, &mut to_server);
            let server_done = pump(&mut server, &mut to_server, &mut to_client);
            if server_done && client_done && to_server.is_empty() && to_client.is_empty() {
                finished = true;
                break;
            }
        }
        assert!(finished, "handshake did not complete");
        assert_eq!(
            verifier.only(),
            [Some(LEAF.to_vec()), Some(INTERMEDIATE.to_vec())]
        );
    }

    /// Runs a DTLS 1.2 handshake over a perfect network.
    fn dtls12(client_config: ClientConfig, mut server_config: ServerConfig) {
        server_config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        let mut client = dtls::ClientConnection::new_with_versions(
            Arc::new(client_config),
            server_name(),
            dtls::Versions::V1_2,
        )
        .unwrap();
        let mut server = dtls::ServerConnection::new_with_versions(
            Arc::new(server_config),
            b"192.0.2.1:4433",
            dtls::Versions::V1_2,
        )
        .unwrap();
        let now = Duration::ZERO;
        for _ in 0..32 {
            let mut datagram = Vec::new();
            while client.write_datagram(&mut datagram, now).unwrap() {
                server.read_datagram(&mut datagram, now).unwrap();
                datagram.clear();
            }
            while server.write_datagram(&mut datagram, now).unwrap() {
                client.read_datagram(&mut datagram, now).unwrap();
                datagram.clear();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                assert_eq!(client.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
                return;
            }
        }
        panic!("DTLS 1.2 handshake did not complete");
    }

    #[test]
    fn dtls12_staples_the_chain() {
        let pki = Pki::new();
        let verifier = Recording::new(pki.webpki(None));
        dtls12(
            client(verifier.clone(), BOTH, true),
            server(pki.key(&responses(true, true)), BOTH, true),
        );
        assert_eq!(
            verifier.only(),
            [Some(LEAF.to_vec()), Some(INTERMEDIATE.to_vec())]
        );

        // Off on the client: the end entity's response alone.
        let verifier = Recording::new(pki.webpki(None));
        dtls12(
            client(verifier.clone(), BOTH, false),
            server(pki.key(&responses(true, true)), BOTH, true),
        );
        assert_eq!(verifier.only(), [Some(LEAF.to_vec())]);
    }

    /// A full-chain revocation policy over DTLS 1.2 with real responses.
    #[test]
    fn dtls12_enforces_intermediate_revocation() {
        let pki = Pki::new();
        let good = [Some(pki.ocsp(0, false)), Some(pki.ocsp(1, false))];
        dtls12(
            client(Recording::new(pki.webpki(Some(full_chain()))), BOTH, true),
            server(pki.key(&good), BOTH, true),
        );
    }
}
