// Shared cases, included after `cases/dtls.rs` by `tests/dtls.rs`
// (RustCrypto provider) and `tests/dtls_native.rs` (native provider).
//
// A ClientHello that returns a cookie the stateless `dtls::Acceptor` cannot
// verify: forged, issued to another address, or sealed under a cookie key
// the server no longer has. A DTLS 1.3 client is refused with
// `illegal_parameter` (RFC 9147 §5.1), a DTLS 1.2 client challenged again
// (RFC 6347 §4.2.1), which it answers a bounded number of times.

/// The unprotected fatal `illegal_parameter` alert answering `hello`'s
/// first record, under its record sequence number.
fn illegal_parameter_answer(hello: &[u8]) -> Vec<u8> {
    let mut alert = vec![21, 0xfe, 0xfd, 0, 0];
    alert.extend_from_slice(&hello[5..11]);
    alert.extend_from_slice(&[0, 2, 2, 47]);
    alert
}

/// The body of the `cookie` extension of the unfragmented ClientHello
/// starting `datagram`.
fn cookie_extension(datagram: &mut [u8]) -> &mut [u8] {
    // Record and handshake headers, client_version and random.
    let mut at = 13 + 12 + 2 + 32;
    // legacy_session_id, legacy_cookie
    for _ in 0..2 {
        at += 1 + usize::from(datagram[at]);
    }
    // cipher_suites
    at += 2 + usize::from(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
    // legacy_compression_methods, then the extensions' length
    at += 1 + usize::from(datagram[at]) + 2;
    loop {
        let typ = u16::from_be_bytes([datagram[at], datagram[at + 1]]);
        let len = usize::from(u16::from_be_bytes([datagram[at + 2], datagram[at + 3]]));
        if typ == 44 {
            return &mut datagram[at + 4..at + 4 + len];
        }
        at += 4 + len;
    }
}

/// A server configuration serving `chain` with `suite` alone, and cookies.
fn dtls_server_config_with_suite(chain: &Chain, suite: browntls_core::CipherSuite) -> ServerConfig {
    let mut provider = prov::default_provider();
    provider.cipher_suites.retain(|s| s.suite() == suite);
    assert_eq!(provider.cipher_suites.len(), 1);
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    config
}

#[test]
fn a_cookie_sealed_under_another_key_ends_the_dtls13_handshake() {
    let chain = server_chain(KeyType::EcdsaP256);
    let now = Duration::from_secs(5);
    let issuing = dtls::Acceptor::new(Arc::new(dtls_server_config(&chain))).unwrap();
    // The same server after its cookie key changed.
    let rotated = dtls::Acceptor::new(Arc::new(dtls_server_config(&chain))).unwrap();
    let mut client =
        dtls::ClientConnection::new(Arc::new(client_config(&chain)), server_name()).unwrap();
    let mut first = client_datagrams(&mut client, now).remove(0);
    let mut retry = Vec::new();
    assert!(matches!(
        issuing.accept(&mut first, PEER, &mut retry, now).unwrap(),
        dtls::Accepted::Retry
    ));
    client.read_datagram(&mut retry, now).unwrap();
    let second = client_datagrams(&mut client, now).remove(0);

    // RFC 9147 §5.1: illegal_parameter, unprotected, no larger than the
    // ClientHello, and nothing kept.
    let mut reply = Vec::new();
    assert!(matches!(
        rotated
            .accept(&mut second.clone(), PEER, &mut reply, now)
            .unwrap(),
        dtls::Accepted::Rejected
    ));
    assert_eq!(reply, illegal_parameter_answer(&second));
    assert!(reply.len() <= second.len());
    // A damaged cookie, too, from the server that issued it.
    let mut damaged = second.clone();
    *cookie_extension(&mut damaged).last_mut().unwrap() ^= 1;
    let mut reply_to_damaged = Vec::new();
    assert!(matches!(
        issuing
            .accept(&mut damaged, PEER, &mut reply_to_damaged, now)
            .unwrap(),
        dtls::Accepted::Rejected
    ));
    assert_eq!(reply_to_damaged, illegal_parameter_answer(&second));

    // The client's handshake fails; a new one starts without a cookie.
    let err = client.read_datagram(&mut reply, now).unwrap_err();
    assert_eq!(
        err,
        Error::AlertReceived(browntls_core::AlertDescription::IllegalParameter)
    );
    let mut fresh =
        dtls::ClientConnection::new(Arc::new(client_config(&chain)), server_name()).unwrap();
    let mut first = client_datagrams(&mut fresh, now).remove(0);
    let mut retry = Vec::new();
    assert!(matches!(
        rotated.accept(&mut first, PEER, &mut retry, now).unwrap(),
        dtls::Accepted::Retry
    ));
    fresh.read_datagram(&mut retry, now).unwrap();
    let mut second = client_datagrams(&mut fresh, now).into_iter();
    let dtls::Accepted::Connection(server) = rotated
        .accept(&mut second.next().unwrap(), PEER, &mut Vec::new(), now)
        .unwrap()
    else {
        panic!("a cookie of the rotated key is refused");
    };
    let mut server = *server;
    for mut datagram in second {
        server.read_datagram(&mut datagram, now).unwrap();
    }
    let mut pair = Pair {
        client: fresh,
        server,
    };
    let mut sim = Sim::perfect();
    sim.now = now;
    pair.handshake(&mut sim).unwrap();
}

#[test]
fn a_valid_cookie_whose_hello_then_fails_is_answered_with_the_alert() {
    use browntls_core::CipherSuite;
    let chain = server_chain(KeyType::EcdsaP256);
    let now = Duration::from_secs(5);
    let issuing = dtls_server_config_with_suite(&chain, CipherSuite::TLS13_AES_128_GCM_SHA256);
    // The configuration changed since: same cookie key, the suite the
    // cookie committed to is gone.
    let mut changed =
        dtls_server_config_with_suite(&chain, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    changed.hello_retry_cookies = issuing.hello_retry_cookies.clone();
    let issuing = dtls::Acceptor::new(Arc::new(issuing)).unwrap();
    let changed = dtls::Acceptor::new(Arc::new(changed)).unwrap();
    // One key share: the second ClientHello fits one datagram, so the
    // acceptor processes all of it.
    let mut provider = prov::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == browntls_core::NamedGroup::X25519);
    let client_config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_no_client_auth();
    let mut client = dtls::ClientConnection::new(Arc::new(client_config), server_name()).unwrap();
    let mut first = client_datagrams(&mut client, now).remove(0);
    let mut retry = Vec::new();
    assert!(matches!(
        issuing.accept(&mut first, PEER, &mut retry, now).unwrap(),
        dtls::Accepted::Retry
    ));
    client.read_datagram(&mut retry, now).unwrap();
    let mut second = client_datagrams(&mut client, now);
    assert_eq!(second.len(), 1);
    let mut second = second.remove(0);
    let second_len = second.len();
    let mut reply = Vec::new();
    let accepted = changed.accept(&mut second, PEER, &mut reply, now).unwrap();
    assert!(matches!(accepted, dtls::Accepted::Rejected), "{accepted:?}");
    assert!(!reply.is_empty() && reply.len() <= second_len);
    assert_eq!(
        client.read_datagram(&mut reply, now).unwrap_err(),
        Error::AlertReceived(browntls_core::AlertDescription::IllegalParameter)
    );
}

#[cfg(feature = "tls12")]
mod dtls12_cookie_cases {
    use super::*;

    /// The 32-byte random of the ClientHello starting `datagram` (record
    /// header, handshake header, `client_version`).
    fn random(datagram: &[u8]) -> &[u8] {
        &datagram[13 + 12 + 2..13 + 12 + 2 + 32]
    }

    /// The `message_seq` of the handshake message starting `datagram`.
    fn message_seq(datagram: &[u8]) -> u16 {
        u16::from_be_bytes([datagram[17], datagram[18]])
    }

    fn client(chain: &Chain) -> dtls::ClientConnection {
        dtls::ClientConnection::new_with_versions(
            Arc::new(client_config(chain)),
            server_name(),
            dtls::Versions::V1_2,
        )
        .unwrap()
    }

    fn acceptor(chain: &Chain, versions: dtls::Versions) -> dtls::Acceptor {
        dtls::Acceptor::new_with_versions(Arc::new(dtls_server_config(chain)), versions).unwrap()
    }

    #[test]
    fn a_stale_dtls12_cookie_is_challenged_again_and_the_handshake_completes() {
        let chain = server_chain(KeyType::EcdsaP256);
        let now = Duration::from_secs(5);
        for versions in [dtls::Versions::V1_2, dtls::Versions::V1_2And1_3] {
            let issuing = acceptor(&chain, versions);
            let rotated = acceptor(&chain, versions);
            let mut client = client(&chain);
            let first = client_datagrams(&mut client, now).remove(0);
            let mut challenge = Vec::new();
            assert!(matches!(
                issuing
                    .accept(&mut first.clone(), PEER, &mut challenge, now)
                    .unwrap(),
                dtls::Accepted::Retry
            ));
            client.read_datagram(&mut challenge, now).unwrap();
            let second = client_datagrams(&mut client, now).remove(0);
            assert_eq!(message_seq(&second), 1);

            // RFC 6347 §4.2.1: treated as a ClientHello without a cookie,
            // under the ClientHello's message and record sequence numbers.
            let mut again = Vec::new();
            assert!(matches!(
                rotated
                    .accept(&mut second.clone(), PEER, &mut again, now)
                    .unwrap(),
                dtls::Accepted::Retry
            ));
            assert!(again.len() <= second.len());
            assert_eq!(again[0], 22);
            assert_eq!(again[5..11], second[5..11]);
            assert_eq!(again[13], 3, "a HelloVerifyRequest");
            assert_eq!(message_seq(&again), 1);

            // The client answers with the same ClientHello and the new
            // cookie; the handshake completes, so neither the first two
            // ClientHellos nor the HelloVerifyRequests entered the
            // transcripts.
            client.read_datagram(&mut again, now).unwrap();
            let mut third = client_datagrams(&mut client, now).into_iter();
            let mut head = third.next().unwrap();
            assert_eq!(message_seq(&head), 2);
            assert_eq!(random(&head), random(&first));
            assert_eq!(random(&head), random(&second));
            let dtls::Accepted::Connection(server) = rotated
                .accept(&mut head, PEER, &mut Vec::new(), now)
                .unwrap()
            else {
                panic!("the fresh cookie is refused");
            };
            let mut server = *server;
            for mut datagram in third {
                server.read_datagram(&mut datagram, now).unwrap();
            }
            let mut pair = Pair { client, server };
            let mut sim = Sim::perfect();
            sim.now = now;
            pair.handshake(&mut sim).unwrap();
            assert_eq!(
                pair.client.protocol_version(),
                Some(ProtocolVersion::DTLSv1_2)
            );
            pair.exchange(&mut sim, "after two HelloVerifyRequests");
        }
    }

    #[test]
    fn a_dtls12_client_answers_a_bounded_number_of_hello_verify_requests() {
        let chain = server_chain(KeyType::EcdsaP256);
        let now = Duration::from_secs(5);
        let mut client = client(&chain);
        let mut hello = client_datagrams(&mut client, now).remove(0);
        // Every ClientHello meets a server whose cookie key changed: the
        // client answers four HelloVerifyRequests, then gives up.
        for round in 0..5u16 {
            assert_eq!(message_seq(&hello), round);
            let mut challenge = Vec::new();
            let accepted = acceptor(&chain, dtls::Versions::V1_2)
                .accept(&mut hello, PEER, &mut challenge, now)
                .unwrap();
            assert!(matches!(accepted, dtls::Accepted::Retry), "{accepted:?}");
            assert_eq!(message_seq(&challenge), round);
            let read = client.read_datagram(&mut challenge, now);
            if round == 4 {
                assert!(read.is_err(), "a fifth HelloVerifyRequest is answered");
                return;
            }
            read.unwrap();
            hello = client_datagrams(&mut client, now).remove(0);
        }
        unreachable!();
    }

    #[test]
    fn the_acceptor_checks_dtls12_cookies_up_to_the_client_bound() {
        let chain = server_chain(KeyType::EcdsaP256);
        let now = Duration::from_secs(5);
        let acceptor = acceptor(&chain, dtls::Versions::V1_2);
        let mut client = client(&chain);
        let mut first = client_datagrams(&mut client, now).remove(0);
        let mut challenge = Vec::new();
        acceptor
            .accept(&mut first, PEER, &mut challenge, now)
            .unwrap();
        client.read_datagram(&mut challenge, now).unwrap();
        let second = client_datagrams(&mut client, now).remove(0);
        // The same valid cookie relabelled as an answer to the fourth
        // HelloVerifyRequest is admitted, one past the client's bound is
        // ignored.
        for (seq, admitted) in [(4u16, true), (5, false)] {
            let mut relabelled = second.clone();
            relabelled[17..19].copy_from_slice(&seq.to_be_bytes());
            let mut out = Vec::new();
            let accepted = acceptor
                .accept(&mut relabelled, PEER, &mut out, now)
                .unwrap();
            if admitted {
                assert!(matches!(accepted, dtls::Accepted::Connection(_)));
            } else {
                assert!(matches!(accepted, dtls::Accepted::Ignored));
                assert!(out.is_empty());
            }
        }
    }
}
