// Included by `cases/heartbeat.rs`: what a connection does with the
// heartbeat records the peer sends after the handshake. Records reach a
// kernel-offloaded connection as plaintext, so a test can send any
// message; the answers come back the same way.

mod kernel_cases {
    use browntls_core::ContentType;
    use browntls_core::SupportedCipherSuite;
    use browntls_core::kernel::{KernelConnection, KernelOutput};

    use super::*;

    fn suites() -> Vec<SupportedCipherSuite> {
        vec![
            prov::cipher_suite::TLS13_AES_128_GCM_SHA256,
            #[cfg(feature = "tls12")]
            prov::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ]
    }

    /// The client of a completed handshake, handed to the kernel.
    fn offloaded(
        suite: SupportedCipherSuite,
        client_mode: Option<HeartbeatMode>,
        server_mode: Option<HeartbeatMode>,
    ) -> KernelConnection<browntls_core::client::ClientConnectionData> {
        offloaded_after(suite, client_mode, server_mode, |_| {})
    }

    /// Likewise, `before` acting on the client before the handover.
    fn offloaded_after(
        suite: SupportedCipherSuite,
        client_mode: Option<HeartbeatMode>,
        server_mode: Option<HeartbeatMode>,
        before: impl FnOnce(&mut ClientConnection),
    ) -> KernelConnection<browntls_core::client::ClientConnectionData> {
        let chain = server_chain(KeyType::EcdsaP256);
        let mut provider = prov::default_provider();
        provider.cipher_suites = vec![suite];
        let provider = Arc::new(provider);
        let versions: &[&'static SupportedProtocolVersion] = match suite {
            #[cfg(feature = "tls12")]
            SupportedCipherSuite::Tls12(_) => &[&version::TLS12],
            _ => &[&version::TLS13],
        };
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
            .with_no_client_auth();
        client_config.enable_secret_extraction = true;
        client_config.heartbeat = client_mode;
        let mut server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        server_config.heartbeat = server_mode;
        let (mut client, mut server) = connect(client_config, server_config);
        do_handshake(&mut client, &mut server).unwrap();
        before(&mut client);
        while client.wants_write() {
            client.write_tls(&mut Vec::new()).unwrap();
        }
        client.dangerous_into_kernel_connection().unwrap().1
    }

    fn outputs<D: browntls_core::SideData>(
        conn: &mut KernelConnection<D>,
    ) -> Vec<(ContentType, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(output) = conn.pop_output() {
            match output {
                KernelOutput::Record { typ, payload } => out.push((typ, payload)),
                other => panic!("{other:?}"),
            }
        }
        out
    }

    #[test]
    fn a_request_is_answered_with_its_payload_and_16_bytes_of_padding() {
        init_logging();
        for suite in suites() {
            let mut conn = offloaded(suite, Some(ALLOWED), Some(ALLOWED));
            conn.handle_record(ContentType::Heartbeat, &message(1, 5, b"hello", 300))
                .unwrap();
            let out = outputs(&mut conn);
            assert_eq!(out.len(), 1, "{suite:?}");
            let (typ, response) = &out[0];
            assert_eq!(*typ, ContentType::Heartbeat);
            assert_eq!(response.len(), 3 + 5 + 16);
            assert_eq!(&response[..8], &[2, 0, 5, b'h', b'e', b'l', b'l', b'o']);
        }
    }

    /// A request in flight at the handover: its response, read by the
    /// application from the kernel, is matched and taken from the kernel
    /// connection.
    #[test]
    fn a_request_in_flight_at_the_handover_takes_its_response() {
        init_logging();
        for suite in suites() {
            let mut conn = offloaded_after(suite, Some(ALLOWED), Some(ALLOWED), |client| {
                client.send_heartbeat_request(b"kept", 16).unwrap();
            });
            assert!(conn.common_state().heartbeat_request_in_flight());
            conn.handle_record(ContentType::Heartbeat, &message(2, 4, b"lost", 16))
                .unwrap();
            assert_eq!(conn.take_heartbeat_response(), None, "{suite:?}");
            conn.handle_record(ContentType::Heartbeat, &message(2, 4, b"kept", 16))
                .unwrap();
            assert_eq!(
                conn.take_heartbeat_response().as_deref(),
                Some(&b"kept"[..])
            );
            assert!(!conn.common_state().heartbeat_request_in_flight());
            assert!(!conn.has_output());
        }
    }

    /// RFC 6520 §4 and §2: what is discarded silently, leaving the
    /// connection as it was.
    #[test]
    fn what_rfc_6520_discards_is_discarded_silently() {
        init_logging();
        for suite in suites() {
            let mut conn = offloaded(suite, Some(ALLOWED), Some(ALLOWED));
            for record in [
                // Heartbleed: a payload_length beyond the record.
                message(1, 0x4000, b"bleed", 16),
                message(1, 0xffff, b"", 0),
                // Less than 16 bytes of padding.
                message(1, 5, b"hello", 15),
                // A response to no request of ours.
                message(2, 5, b"hello", 16),
                // Unknown types.
                message(0, 5, b"hello", 16),
                message(3, 5, b"hello", 16),
                message(255, 5, b"hello", 16),
                // Too short for the header.
                vec![1],
            ] {
                conn.handle_record(ContentType::Heartbeat, &record).unwrap();
                assert!(!conn.has_output(), "{suite:?} {record:?}");
            }
            assert!(conn.may_send_application_data());
            // A well-formed request is still answered.
            conn.handle_record(ContentType::Heartbeat, &message(1, 0, b"", 16))
                .unwrap();
            assert_eq!(outputs(&mut conn).len(), 1);
        }
    }

    /// RFC 6520 §2: we said peer_not_allowed_to_send, so requests are
    /// dropped.
    #[test]
    fn requests_to_an_endpoint_that_forbids_them_are_dropped() {
        init_logging();
        for suite in suites() {
            let mut conn = offloaded(suite, Some(NOT_ALLOWED), Some(ALLOWED));
            conn.handle_record(ContentType::Heartbeat, &message(1, 5, b"hello", 16))
                .unwrap();
            assert!(!conn.has_output(), "{suite:?}");
            assert!(conn.may_send_application_data());
        }
    }

    /// Not negotiated: a heartbeat record is an unexpected message, as it
    /// always was.
    #[test]
    fn without_negotiation_a_heartbeat_record_fails_the_connection() {
        init_logging();
        for suite in suites() {
            for (client_mode, server_mode) in [(None, None), (Some(ALLOWED), None)] {
                let mut conn = offloaded(suite, client_mode, server_mode);
                assert!(
                    conn.handle_record(ContentType::Heartbeat, &message(1, 5, b"hello", 16))
                        .is_err()
                );
                assert_eq!(
                    outputs(&mut conn),
                    [(ContentType::Alert, vec![2, ALERT_UNEXPECTED_MESSAGE_ANY])]
                );
            }
        }
    }

    const ALERT_UNEXPECTED_MESSAGE_ANY: u8 = 10;
}
