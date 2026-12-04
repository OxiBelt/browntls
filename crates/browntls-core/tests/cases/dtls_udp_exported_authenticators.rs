// Shared cases, included by `tests/dtls_udp.rs` (RustCrypto provider) and
// `tests/dtls_udp_native.rs` (native provider) after `cases/dtls_udp.rs`,
// whose helpers they use.
//
// Exported authenticators (RFC 9261) through the blocking `dtls::UdpClient`
// and `dtls::UdpServer`, whose `connection_mut` reaches the methods; the
// messages travel as application datagrams of the connection itself.

mod dtls_udp_exported_authenticators {
    use super::*;
    use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
    use browntls_core::sign::CertifiedKey;

    fn key(chain: &Chain) -> CertifiedKey {
        CertifiedKey::from_der(chain.cert_chain(), chain.private_key(), &provider()).unwrap()
    }

    /// The next datagram from `peer`, past connection events.
    fn received(server: &mut UdpServer) -> (SocketAddr, Vec<u8>) {
        loop {
            match server.next_event().unwrap() {
                ServerEvent::Connected(_) => {}
                ServerEvent::Received(peer, data) => return (peer, data),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn blocking_adapters_carry_authenticators_both_ways() {
        let server_chain = server_chain(KeyType::EcdsaP256);
        let client_chain = client_chain(KeyType::Ed25519);
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, false))
            .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
            .unwrap();
        config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        let mut server = UdpServer::new(Arc::new(config), loopback()).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(20)));
        let addr = server.socket().local_addr().unwrap();

        let server_key = key(&server_chain);
        let expected_client_chain = client_chain.cert_chain();
        let server_task = thread::spawn(move || {
            // Answer the client's request.
            let (peer, request) = received(&mut server);
            let auth = server
                .connection_mut(peer)
                .unwrap()
                .authenticator(Some(&request), Some(&server_key))
                .unwrap();
            server.send_to(&auth, peer).unwrap();
            // Ask for the client's certificate, and check the answer.
            let request = server
                .connection_mut(peer)
                .unwrap()
                .request_authenticator(b"server ctx", &AuthenticatorRequestExtensions::default())
                .unwrap();
            server.send_to(&request, peer).unwrap();
            let (from, auth) = received(&mut server);
            assert_eq!(from, peer);
            let chain = server
                .connection_mut(peer)
                .unwrap()
                .validate_authenticator(&request, &auth)
                .unwrap()
                .unwrap();
            assert_eq!(chain, expected_client_chain);
            server.send_to(b"done", peer).unwrap();
        });

        let config = Arc::new(client_config(&server_chain));
        let mut client = UdpClient::connect(config, server_name(), client_socket(addr)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20)));
        let request = client
            .connection_mut()
            .request_authenticator(b"client ctx", &AuthenticatorRequestExtensions::default())
            .unwrap();
        client.send(&request).unwrap();
        let mut buf = vec![0; 16 * 1024];
        let len = client.recv(&mut buf).unwrap();
        let chain = client
            .connection_mut()
            .validate_authenticator(Some(&request), &buf[..len])
            .unwrap()
            .unwrap();
        assert_eq!(chain, server_chain.cert_chain());

        let len = client.recv(&mut buf).unwrap();
        let request = buf[..len].to_vec();
        let auth = client
            .connection_mut()
            .authenticator(&request, Some(&key(&client_chain)))
            .unwrap();
        client.send(&auth).unwrap();
        let len = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"done");
        server_task.join().unwrap();
    }
}
