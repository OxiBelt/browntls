// Cases included by `cases/kernel.rs`, which holds the imports and the
// shared helpers: what a connection handed to the kernel still offers from
// its handshake (exporters, exported authenticators, accessors).

use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::kernel::KernelConnection;
use browntls_core::sign::CertifiedKey;

const EXPORT_LABEL: &[u8] = b"EXPORTER-kernel-test";

fn kernel_export<D: SideData>(conn: &KernelConnection<D>) -> [u8; 32] {
    conn.export_keying_material([0u8; 32], EXPORT_LABEL, Some(b"ctx"))
        .unwrap()
}

/// The exporters and the channel binding give what they gave before the
/// handover, on both sides, also after the traffic keys changed.
#[test]
fn exporters_continue_across_the_handover() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for suite in kernel_suites() {
        let (client, mut server) = pair(suite, &chain);
        let expected = server
            .export_keying_material([0u8; 32], EXPORT_LABEL, Some(b"ctx"))
            .unwrap();
        let binding = server.tls_exporter_channel_binding().unwrap();

        let (secrets, conn) = client.dangerous_into_kernel_connection().unwrap();
        let mut off = Offloaded::new(conn, secrets);
        peer_to_kernel(&mut server, &mut off).unwrap();
        assert_eq!(kernel_export(&off.conn), expected, "{suite:?}");
        assert_eq!(off.conn.tls_exporter_channel_binding().unwrap(), binding);
        if off.conn.protocol_version() == browntls_core::ProtocolVersion::TLSv1_3 {
            off.conn.refresh_traffic_keys().unwrap();
            off.send(b"rekeyed");
            assert_eq!(kernel_to_peer(&mut off, &mut server), b"rekeyed");
            assert_eq!(kernel_export(&off.conn), expected, "{suite:?} rekeyed");
        }
        // Without 0-RTT there is no early exporter, and the limits on the
        // arguments are those of a userspace connection.
        assert!(
            off.conn
                .export_early_keying_material([0u8; 32], EXPORT_LABEL, None)
                .is_err()
        );
        assert!(
            off.conn
                .export_keying_material([0u8; 0], EXPORT_LABEL, None)
                .is_err()
        );

        peer_to_kernel(&mut server, &mut off).unwrap();
        let (_, conn) = server.dangerous_into_kernel_connection().unwrap();
        assert_eq!(kernel_export(&conn), expected, "{suite:?}");
        assert_eq!(conn.tls_exporter_channel_binding().unwrap(), binding);
    }
}

/// A connection that failed after the handover exports nothing.
#[test]
fn a_failed_kernel_connection_exports_nothing() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let (client, server) = pair(prov::cipher_suite::TLS13_AES_128_GCM_SHA256, &chain);
    let (_, mut client) = client.dangerous_into_kernel_connection().unwrap();
    assert!(client.handle_record(ContentType::Handshake, &[]).is_err());
    assert!(
        client
            .export_keying_material([0u8; 32], EXPORT_LABEL, None)
            .is_err()
    );
    assert!(client.tls_exporter_channel_binding().is_err());
    let request = AuthenticatorRequestExtensions::default();
    let request = client.request_authenticator(b"late", &request).unwrap();
    // Answers need the exporter.
    let mut server = server;
    let answer = server
        .authenticator(Some(&request), Some(&certified(&chain)))
        .unwrap();
    assert!(
        client
            .validate_authenticator(Some(&request), &answer)
            .is_err()
    );
}

/// Accepted 0-RTT data is known on both sides after the handover, and so
/// is the early exporter bound to it.
#[test]
fn early_data_state_continues_across_the_handover() {
    use std::io::{Read, Write};
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for accepted in [true, false] {
        let mut client_config = client_config(&chain);
        client_config.enable_early_data = true;
        client_config.enable_secret_extraction = true;
        let mut server_config = server_config(&chain);
        server_config.max_early_data_size = 1024;
        server_config.enable_secret_extraction = true;
        client_config.alpn_protocols = vec![b"proto".to_vec()];
        server_config.alpn_protocols = vec![b"proto".to_vec()];
        server_config.session_storage = browntls_core::server::ServerSessionMemoryCache::new(8);
        let (client_config, server_config) = (Arc::new(client_config), Arc::new(server_config));
        let connect = || {
            (
                ClientConnection::new(client_config.clone(), server_name()).unwrap(),
                ServerConnection::new(server_config.clone()).unwrap(),
            )
        };
        let (mut client, mut server) = connect();
        server.set_resumption_data(b"stored");
        do_handshake(&mut client, &mut server).unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();

        let (mut client, mut server) = connect();
        if !accepted {
            server.reject_early_data();
        }
        client.early_data().unwrap().write_all(b"early").unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        if let Some(mut early) = server.early_data() {
            let mut data = Vec::new();
            early.read_to_end(&mut data).unwrap();
            assert_eq!(data, b"early");
        }

        let alpn = client.early_data_alpn().map(<[u8]>::to_vec);
        assert_eq!(alpn.as_deref(), Some(&b"proto"[..]));
        let (_, client) = client.dangerous_into_kernel_connection().unwrap();
        let (_, server) = server.dangerous_into_kernel_connection().unwrap();
        assert_eq!(client.is_early_data_accepted(), accepted);
        assert_eq!(server.is_early_data_accepted(), accepted);
        assert_eq!(client.early_data_alpn(), alpn.as_deref());
        assert_eq!(server.received_resumption_data(), Some(&b"stored"[..]));
        let export = [
            client.export_early_keying_material([0u8; 32], EXPORT_LABEL, None),
            server.export_early_keying_material([0u8; 32], EXPORT_LABEL, None),
        ];
        if accepted {
            let [client_early, server_early] = export.map(Result::unwrap);
            assert_eq!(client_early, server_early);
            assert_ne!(
                client_early,
                client
                    .export_keying_material([0u8; 32], EXPORT_LABEL, None)
                    .unwrap()
            );
        } else {
            assert!(export.iter().all(Result::is_err));
        }
    }
}

fn certified(chain: &Chain) -> CertifiedKey {
    CertifiedKey::from_der(chain.cert_chain(), chain.private_key(), &provider()).unwrap()
}

/// Exported authenticators (RFC 9261) between two connections handed to
/// the kernel: a request made before the handover is answered and
/// validated after it, its context stays used, and both sides authenticate.
#[test]
fn exported_authenticators_continue_across_the_handover() {
    init_logging();
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::Ed25519);
    for v in [&version::TLS12, &version::TLS13] {
        let mut client_config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[v])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&server_chain))
            .with_no_client_auth();
        client_config.enable_secret_extraction = true;
        let mut server_config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[v])
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, false))
            .with_single_cert(server_chain.cert_chain(), server_chain.private_key())
            .unwrap();
        server_config.enable_secret_extraction = true;
        let mut client = ClientConnection::new(Arc::new(client_config), server_name()).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();

        let extensions = AuthenticatorRequestExtensions::default();
        let early = client
            .request_authenticator(b"before", &extensions)
            .unwrap();
        let (_, mut client) = client.dangerous_into_kernel_connection().unwrap();
        let (_, mut server) = server.dangerous_into_kernel_connection().unwrap();
        assert!(
            client
                .request_authenticator(b"before", &extensions)
                .is_err()
        );

        let answer = server
            .authenticator(Some(&early), Some(&certified(&server_chain)))
            .unwrap();
        assert_eq!(
            client
                .validate_authenticator(Some(&early), &answer)
                .unwrap(),
            Some(server_chain.cert_chain())
        );
        // Once per context.
        assert!(
            client
                .validate_authenticator(Some(&early), &answer)
                .is_err()
        );
        assert!(
            server
                .authenticator(Some(&early), Some(&certified(&server_chain)))
                .is_err()
        );
        // A spontaneous one from the server.
        let spontaneous = server
            .authenticator(None, Some(&certified(&server_chain)))
            .unwrap();
        assert_eq!(
            client.validate_authenticator(None, &spontaneous).unwrap(),
            Some(server_chain.cert_chain())
        );

        let request = server
            .request_authenticator(b"server", &extensions)
            .unwrap();
        let answer = client
            .authenticator(&request, Some(&certified(&client_chain)))
            .unwrap();
        assert_eq!(
            server.validate_authenticator(&request, &answer).unwrap(),
            Some(client_chain.cert_chain())
        );
        // Nothing of this touches the records.
        assert!(!client.has_output() && !server.has_output());
    }
}

/// What each side reports about a handshake that used none of the optional
/// features, and the offer of post-handshake authentication.
#[test]
fn accessors_report_the_handshake_after_the_handover() {
    use browntls_core::ech::EchStatus;
    init_logging();
    let server_chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::Ed25519);
    for offered in [true, false] {
        let mut client_config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&server_chain))
            .with_client_auth_cert(client_chain.cert_chain(), client_chain.private_key())
            .unwrap();
        client_config.enable_post_handshake_auth = offered;
        client_config.enable_secret_extraction = true;
        let mut server_config = server_config(&server_chain);
        server_config.enable_secret_extraction = true;
        let mut client = ClientConnection::new(Arc::new(client_config), server_name()).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        transfer(&mut server, &mut client);
        client.process_new_packets().unwrap();
        let name = server.server_name().unwrap().to_owned();

        let (_, client) = client.dangerous_into_kernel_connection().unwrap();
        assert_eq!(client.ech_status(), EchStatus::NotOffered);
        assert!(client.delegated_credential().is_none());
        assert!(client.peer_transparency_info().is_none());
        assert!(client.peer_transparency_status().is_none());
        assert!(!client.is_early_data_accepted());
        assert!(client.early_data_alpn().is_none());
        assert!(!client.trusted_ca_keys_acknowledged());
        assert!(!client.user_mapping_hint_sent());
        assert!(client.peer_authorization_data().is_empty());
        assert_eq!(client.post_handshake_auth_responses(), 0);

        let (_, mut server) = server.dangerous_into_kernel_connection().unwrap();
        assert_eq!(server.server_name(), Some(&*name));
        assert_eq!(server.ech_status(), EchStatus::NotOffered);
        assert!(server.received_resumption_data().is_none());
        assert!(server.pwd_username().is_none());
        assert!(!server.is_early_data_accepted());
        assert!(server.user_mapping_hint().is_none());
        assert!(server.peer_authorization_data().is_empty());
        assert_eq!(server.post_handshake_auth_offered(), offered);
        // This verifier offers no client authentication.
        assert!(server.request_client_auth().is_err());
        assert!(!server.has_output());
    }
}
