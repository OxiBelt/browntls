// Included by `cases/supplemental_data.rs`: the SupplementalData message
// is only accepted where the hello extensions agreed on it (RFC 4680 §2).

/// A TLS 1.2 client and server with no supplemental data configured; the
/// server asks for a client certificate when `client_auth` says so.
fn plain_pair(client_auth: bool) -> (ClientConnection, ServerConnection) {
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&server_chain));
    let client = if client_auth {
        client
            .with_client_auth_cert(client_chain.cert_chain(), client_chain.private_key())
            .unwrap()
    } else {
        client.with_no_client_auth()
    };
    let server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&TLS12)
        .unwrap();
    let server = if client_auth {
        server.with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, true))
    } else {
        server.with_no_client_auth()
    };
    let server = server
        .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
        .unwrap();
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn assert_unexpected(failure: &Failure) {
    assert!(
        matches!(
            failure.error,
            Error::InappropriateHandshakeMessage {
                got_type: HandshakeType::SupplementalData,
                ..
            }
        ),
        "{failure:?}"
    );
    assert_eq!(failure.alert, Some(ALERT_UNEXPECTED_MESSAGE));
}

/// Bodies a peer might send: well formed (of the types RFC 4681 and RFC
/// 5878 define, and an unknown one) or not. Without an agreement every one
/// is an unexpected message, never a decode error (RFC 4680 §2).
fn unsolicited_bodies() -> Vec<Vec<u8>> {
    vec![
        supplemental_body(&[(0, &[0, 7, 64, 0, 4, 0, 0, 0, 1, b'a'][..])]),
        supplemental_body(&[(0x4002, &[0, 8, 1, 0, 5, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa][..])]),
        supplemental_body(&[(0x1234, &[][..])]),
        vec![0, 0, 0],
        Vec::new(),
    ]
}

#[test]
fn unsolicited_server_supplemental_data_is_unexpected() {
    for body in unsolicited_bodies() {
        let (mut client, mut server) = plain_pair(false);
        give(&mut server, &take_flight(&mut client));
        server.process_new_packets().unwrap();
        let flight = take_flight(&mut server);
        assert_eq!(handshake_types(&flight)[0], SERVER_HELLO);
        // RFC 4680 §3: where a negotiated one would be, after ServerHello.
        let flight = insert_record(&flight, 1, &handshake_record(SUPPLEMENTAL_DATA, &body));
        assert_unexpected(&fails_with(&mut client, &flight));
    }
}

#[test]
fn unsolicited_client_supplemental_data_is_unexpected() {
    for client_auth in [false, true] {
        for body in unsolicited_bodies() {
            let (mut client, mut server) = plain_pair(client_auth);
            give(&mut server, &take_flight(&mut client));
            server.process_new_packets().unwrap();
            give(&mut client, &take_flight(&mut server));
            client.process_new_packets().unwrap();
            let flight = take_flight(&mut client);
            // RFC 4680 §3: before the client's Certificate, or its
            // ClientKeyExchange when no certificate was requested.
            let first = handshake_types(&flight)[0];
            assert_eq!(
                first,
                if client_auth {
                    CERTIFICATE
                } else {
                    CLIENT_KEY_EXCHANGE
                }
            );
            let flight = insert_record(&flight, 0, &handshake_record(SUPPLEMENTAL_DATA, &body));
            assert_unexpected(&fails_with(&mut server, &flight));
        }
    }
}

#[test]
fn plain_handshake_sends_no_supplemental_data() {
    for client_auth in [false, true] {
        let (mut client, mut server) = plain_pair(client_auth);
        give(&mut server, &take_flight(&mut client));
        server.process_new_packets().unwrap();
        let server_flight = take_flight(&mut server);
        assert!(!handshake_types(&server_flight).contains(&SUPPLEMENTAL_DATA));
        give(&mut client, &server_flight);
        client.process_new_packets().unwrap();
        let client_flight = take_flight(&mut client);
        assert!(!handshake_types(&client_flight).contains(&SUPPLEMENTAL_DATA));
        give(&mut server, &client_flight);
        server.process_new_packets().unwrap();
        do_handshake(&mut client, &mut server).unwrap();
    }
}
