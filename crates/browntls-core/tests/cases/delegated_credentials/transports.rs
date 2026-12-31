use browntls_core::{dtls, quic};

use super::*;

fn configs() -> (
    Arc<ClientConfig>,
    Arc<ServerConfig>,
    Arc<SchemeRecordingServerVerifier>,
    DelegatedCredential,
) {
    let chain = delegation_server_chain(KeyType::EcdsaP256);
    let (credential, delegated_key) = issue(&chain, SignatureScheme::ED25519, shifted(3600));
    let certified = certified_key(&chain)
        .with_delegated_credential(credential.clone(), delegated_key, &provider())
        .unwrap();
    let verifier = SchemeRecordingServerVerifier::new(
        PinnedServerVerifier::new(&chain),
        &prov::SUPPORTED_SIG_ALGS.supported_schemes(),
    );
    let mut client = dc_client(&chain);
    client.alpn_protocols = vec![b"credential-test".to_vec()];
    client
        .dangerous()
        .set_certificate_verifier(verifier.clone());
    let mut server = server_with(certified);
    server.alpn_protocols = client.alpn_protocols.clone();
    (Arc::new(client), Arc::new(server), verifier, credential)
}

/// Runs a QUIC handshake, tickets included.
fn quic_handshake(client: &mut quic::ClientConnection, server: &mut quic::ServerConnection) {
    let mut handshake = Vec::new();
    for _ in 0..20 {
        client.write_hs(&mut handshake);
        if !handshake.is_empty() {
            server.read_hs(&handshake).unwrap();
            handshake.clear();
        }
        server.write_hs(&mut handshake);
        if !handshake.is_empty() {
            client.read_hs(&handshake).unwrap();
            handshake.clear();
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
}

#[test]
fn quic_tls_presents_the_verified_delegated_credential() {
    let (client_config, server_config, verifier, credential) = configs();
    let mut client =
        quic::ClientConnection::new(client_config, quic::Version::V1, server_name(), vec![0])
            .unwrap();
    let mut server =
        quic::ServerConnection::new(server_config, quic::Version::V1, vec![0]).unwrap();
    assert_eq!(client.delegated_credential(), None);
    quic_handshake(&mut client, &mut server);
    assert_eq!(client.delegated_credential(), Some(&credential));
    assert_eq!(server.client_delegated_credential(), None);
    assert_eq!(
        verifier.seen(),
        [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519
        ]
    );
}

#[test]
fn dtls13_presents_the_verified_delegated_credential_with_record_limits() {
    let (client_config, server_config, verifier, credential) = configs();
    let settings = || {
        dtls::Settings::default()
            .with_record_size_limit(Some(128))
            .unwrap()
    };
    let mut client =
        dtls::ClientConnection::new_with_settings(client_config, server_name(), settings())
            .unwrap();
    let mut server = dtls::ServerConnection::new_without_cookie_exchange_with_settings(
        server_config,
        b"peer",
        settings(),
    )
    .unwrap();
    let mut now = Duration::from_secs(1);
    let mut datagram = Vec::new();
    for _ in 0..40 {
        while client.write_datagram(&mut datagram, now).unwrap() {
            server.read_datagram(&mut datagram, now).unwrap();
            datagram.clear();
        }
        while server.write_datagram(&mut datagram, now).unwrap() {
            client.read_datagram(&mut datagram, now).unwrap();
            datagram.clear();
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        // The small records make a flight of more than ten: the rest
        // follows the client's delayed ACK (RFC 9147 §5.8.3).
        if let Some(next) = [client.next_timeout(), server.next_timeout()]
            .into_iter()
            .flatten()
            .min()
        {
            now = now.max(next);
            client.handle_timeout(now).unwrap();
            server.handle_timeout(now).unwrap();
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.max_application_data(), Some(127));
    assert_eq!(client.delegated_credential(), Some(&credential));
    assert_eq!(
        verifier.seen(),
        [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519
        ]
    );
}

/// Both sides of a QUIC connection report the other's delegated credential
/// after a full handshake, and neither does once the session is resumed.
#[test]
fn quic_reports_mutual_delegated_credentials_until_resumption() {
    let server_chain = delegation_server_chain(KeyType::EcdsaP256);
    let client_chain = delegation_client_chain(KeyType::Ed25519);
    let (server_credential, server_key) =
        issue(&server_chain, SignatureScheme::ED25519, shifted(3600));
    let (client_credential, client_key) = issue_for(
        Side::Client,
        &client_chain,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        shifted(3600),
    );
    let certified = certified_key(&server_chain)
        .with_delegated_credential(server_credential.clone(), server_key, &provider())
        .unwrap();
    let mut server_config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, true))
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    server_config.enable_delegated_credentials = true;
    server_config.alpn_protocols = vec![b"credential-test".to_vec()];
    let mut client_config = client_with(
        &server_chain,
        with_client_credentials(&client_chain, vec![(client_credential.clone(), client_key)]),
    );
    client_config.enable_delegated_credentials = true;
    client_config.alpn_protocols = server_config.alpn_protocols.clone();
    let (client_config, server_config) = (Arc::new(client_config), Arc::new(server_config));

    for resumed in [false, true] {
        let mut client = quic::ClientConnection::new(
            client_config.clone(),
            quic::Version::V1,
            server_name(),
            vec![0],
        )
        .unwrap();
        let mut server =
            quic::ServerConnection::new(server_config.clone(), quic::Version::V1, vec![0]).unwrap();
        quic_handshake(&mut client, &mut server);
        let kind = if resumed {
            HandshakeKind::Resumed
        } else {
            HandshakeKind::Full
        };
        assert_eq!(client.handshake_kind(), Some(kind));
        assert_eq!(
            client.delegated_credential(),
            (!resumed).then_some(&server_credential)
        );
        assert_eq!(
            server.client_delegated_credential(),
            (!resumed).then_some(&client_credential)
        );
    }
}
