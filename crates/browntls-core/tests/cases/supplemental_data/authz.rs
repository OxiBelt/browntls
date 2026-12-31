// Included by `cases/supplemental_data.rs`: the `client_authz` and
// `server_authz` extensions and their authorization data (RFC 5878).

mod authz {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::supplemental::{AuthorizationData, AuthzConfig, AuthzDataFormat};

    use super::*;

    const ALERT_BAD_CERTIFICATE: u8 = 42;
    const ALERT_UNSUPPORTED_CERTIFICATE: u8 = 43;
    const ALERT_CERTIFICATE_UNKNOWN: u8 = 46;
    /// RFC 5878 §2.
    const EXT_CLIENT_AUTHZ: u16 = 7;
    const EXT_SERVER_AUTHZ: u16 = 8;
    /// `authz_data` (RFC 5878 §3).
    const AUTHZ_DATA: u16 = 0x4002;

    /// The client's attribute certificate URL, sent in the second test.
    fn client_url() -> AuthorizationData {
        AuthorizationData::x509_attr_cert_url(
            "http://ac.example/alice",
            HashAlgorithm::SHA256,
            &[0x11; 32],
        )
        .unwrap()
    }

    fn client_saml() -> AuthorizationData {
        AuthorizationData::saml_assertion(b"<Assertion/>").unwrap()
    }

    /// The server's attribute certificate (a stand-in: never parsed).
    fn server_ac() -> AuthorizationData {
        AuthorizationData::x509_attr_cert(&[0x30, 0x03, 0x02, 0x01, 0x05]).unwrap()
    }

    fn server_saml_url() -> AuthorizationData {
        AuthorizationData::saml_assertion_url(
            "https://idp.example/s",
            HashAlgorithm::SHA384,
            &[0x22; 48],
        )
        .unwrap()
    }

    struct Pki {
        server: Chain,
    }

    fn pki() -> Pki {
        Pki {
            server: server_chain(KeyType::EcdsaP256),
        }
    }

    impl Pki {
        fn client(
            &self,
            versions: &[&'static SupportedProtocolVersion],
            authz: AuthzConfig,
        ) -> ClientConfig {
            let mut config = ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(versions)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(PinnedServerVerifier::new(&self.server))
                .with_no_client_auth();
            config.authz = authz;
            config
        }

        fn server(
            &self,
            versions: &[&'static SupportedProtocolVersion],
            authz: AuthzConfig,
        ) -> ServerConfig {
            let mut config = ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(self.server.cert_chain(), self.server.private_key())
                .unwrap();
            config.authz = authz;
            config
        }
    }

    /// Provides the client's SAML assertion and URL; accepts attribute
    /// certificates and SAML assertions.
    fn client_authz() -> AuthzConfig {
        AuthzConfig::new(
            vec![client_saml(), client_url()],
            &[
                AuthzDataFormat::X509AttrCert,
                AuthzDataFormat::SamlAssertion,
            ],
        )
        .unwrap()
    }

    /// Provides an attribute certificate and a SAML assertion URL; accepts
    /// SAML assertions.
    fn server_authz() -> AuthzConfig {
        AuthzConfig::new(
            vec![server_ac(), server_saml_url()],
            &[AuthzDataFormat::SamlAssertion],
        )
        .unwrap()
    }

    fn connect(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
        (
            ClientConnection::new(Arc::new(client), server_name()).unwrap(),
            ServerConnection::new(Arc::new(server)).unwrap(),
        )
    }

    struct Flights {
        client_hello: Vec<u8>,
        server_hello: Vec<u8>,
        client_second: Vec<u8>,
    }

    /// Drives a handshake by hand; checks on the way that nothing is
    /// reported before the end.
    fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> Flights {
        let client_hello = take_flight(c);
        give(s, &client_hello);
        s.process_new_packets().unwrap();
        let server_hello = take_flight(s);
        give(c, &server_hello);
        c.process_new_packets().unwrap();
        assert!(c.peer_authorization_data().is_empty());
        let client_second = take_flight(c);
        give(s, &client_second);
        s.process_new_packets().unwrap();
        do_handshake(c, s).unwrap();
        Flights {
            client_hello,
            server_hello,
            client_second,
        }
    }

    fn extension(flight: &[u8], client: bool, typ: u16) -> Option<Vec<u8>> {
        hello_extensions(flight, client)
            .into_iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, body)| body)
    }

    /// The SupplementalData body of the record at `index`, if it is one.
    fn supplemental_at(flight: &[u8], index: usize) -> Option<Vec<u8>> {
        let record = records(flight).remove(index);
        (record[5] == SUPPLEMENTAL_DATA).then(|| record[9..].to_vec())
    }

    #[test]
    fn data_flows_both_ways() {
        let p = pki();
        let (mut c, mut s) = connect(
            p.client(&TLS12, client_authz()),
            p.server(&TLS12, server_authz()),
        );
        let f = handshake(&mut c, &mut s);
        // RFC 5878 §2.1, §2.2: the client offers the formats it provides
        // (saml_assertion, x509_attr_cert_url) and those it accepts
        // (x509_attr_cert, saml_assertion); the server keeps those it
        // accepts and those it provides, in the client's order.
        assert_eq!(
            extension(&f.client_hello, true, EXT_CLIENT_AUTHZ),
            Some(vec![2, 1, 2])
        );
        assert_eq!(
            extension(&f.client_hello, true, EXT_SERVER_AUTHZ),
            Some(vec![2, 0, 1])
        );
        assert_eq!(
            extension(&f.server_hello, false, EXT_CLIENT_AUTHZ),
            Some(vec![1, 1])
        );
        assert_eq!(
            extension(&f.server_hello, false, EXT_SERVER_AUTHZ),
            Some(vec![1, 0])
        );
        // RFC 5878 Figure 1: the server's directly after its ServerHello,
        // with its attribute certificate only (no SAML URL was agreed).
        assert_eq!(
            handshake_types(&f.server_hello)[..3],
            [SERVER_HELLO, SUPPLEMENTAL_DATA, CERTIFICATE]
        );
        assert_eq!(
            supplemental_at(&f.server_hello, 1).unwrap(),
            [
                &[0, 0, 14, 0x40, 0x02, 0, 10, 0, 8, 0, 0, 5][..],
                &[0x30, 0x03, 0x02, 0x01, 0x05],
            ]
            .concat()
        );
        // The client's before its ClientKeyExchange, with its SAML
        // assertion only.
        assert_eq!(
            handshake_types(&f.client_second)[..2],
            [SUPPLEMENTAL_DATA, CLIENT_KEY_EXCHANGE]
        );
        let mut want = vec![0, 0, 21, 0x40, 0x02, 0, 17, 0, 15, 1, 0, 12];
        want.extend_from_slice(b"<Assertion/>");
        assert_eq!(supplemental_at(&f.client_second, 0).unwrap(), want);
        assert_eq!(c.peer_authorization_data(), [server_ac()]);
        assert_eq!(s.peer_authorization_data(), [client_saml()]);
        assert_eq!(s.user_mapping_hint(), None);
    }

    #[test]
    fn url_formats_carry_url_and_hash() {
        let p = pki();
        let client =
            AuthzConfig::new(vec![client_url()], &[AuthzDataFormat::SamlAssertionUrl]).unwrap();
        let server =
            AuthzConfig::new(vec![server_saml_url()], &[AuthzDataFormat::X509AttrCertUrl]).unwrap();
        let (mut c, mut s) = connect(p.client(&TLS12, client), p.server(&TLS12, server));
        let f = handshake(&mut c, &mut s);
        // URLandHash: url<1..2^16-1>, hash_alg, then the hash itself.
        let mut want = vec![0, 0, 65, 0x40, 0x02, 0, 61, 0, 59, 2, 0, 23];
        want.extend_from_slice(b"http://ac.example/alice");
        want.push(4);
        want.extend_from_slice(&[0x11; 32]);
        assert_eq!(supplemental_at(&f.client_second, 0).unwrap(), want);
        let got = &s.peer_authorization_data()[0];
        assert_eq!(got.format(), AuthzDataFormat::X509AttrCertUrl);
        assert_eq!(got.url(), Some("http://ac.example/alice"));
        assert_eq!(got.hash(), Some((HashAlgorithm::SHA256, &[0x11; 32][..])));
        assert_eq!(c.peer_authorization_data(), [server_saml_url()]);
    }

    /// Whoever offloads the record layer still decides on the data, which
    /// arrives in the handshake (also with a handover that completes it).
    #[test]
    fn data_stays_available_on_a_kernel_connection() {
        let p = pki();
        let mut client = p.client(&TLS12, client_authz());
        let mut server = p.server(&TLS12, server_authz());
        client.enable_secret_extraction = true;
        server.enable_secret_extraction = true;
        let (mut c, mut s) = connect(client, server);
        handshake(&mut c, &mut s);
        let (_, c) = c.dangerous_into_kernel_connection().unwrap();
        let (_, s) = s.dangerous_into_kernel_connection().unwrap();
        assert_eq!(c.peer_authorization_data(), [server_ac()]);
        assert_eq!(s.peer_authorization_data(), [client_saml()]);
    }

    #[test]
    fn a_client_offering_tls13_too_exchanges_data_over_tls12() {
        let p = pki();
        let (mut c, mut s) = connect(
            p.client(&BOTH, client_authz()),
            p.server(&TLS12, server_authz()),
        );
        let f = handshake(&mut c, &mut s);
        assert_eq!(
            extension(&f.server_hello, false, EXT_SERVER_AUTHZ),
            Some(vec![1, 0])
        );
        assert_eq!(
            c.protocol_version(),
            Some(browntls_core::ProtocolVersion::TLSv1_2)
        );
        assert_eq!(c.peer_authorization_data(), [server_ac()]);
        assert_eq!(s.peer_authorization_data(), [client_saml()]);
    }

    #[test]
    fn answers_in_a_resumed_server_hello_are_ignored() {
        // The server takes no part, so the session is resumable. A
        // resumed ServerHello that nonetheless answers both extensions
        // (the client offered them again) is not refused: an abbreviated
        // handshake has no SupplementalData, and the resumed session keeps
        // the original's (empty) authorization (RFC 5878 §2).
        let p = pki();
        let client = Arc::new(p.client(&TLS12, client_authz()));
        let server = Arc::new(p.server(&TLS12, AuthzConfig::default()));
        let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
        let mut s = ServerConnection::new(server.clone()).unwrap();
        handshake(&mut c, &mut s);
        let mut c = ClientConnection::new(client, server_name()).unwrap();
        let mut s = ServerConnection::new(server).unwrap();
        let client_hello = take_flight(&mut c);
        assert!(extension(&client_hello, true, EXT_SERVER_AUTHZ).is_some());
        give(&mut s, &client_hello);
        s.process_new_packets().unwrap();
        let mut server_hello = records(&take_flight(&mut s)).remove(0);
        assert_eq!(server_hello[5], SERVER_HELLO);
        add_hello_extension(&mut server_hello, false, EXT_CLIENT_AUTHZ, &[1, 1]);
        add_hello_extension(&mut server_hello, false, EXT_SERVER_AUTHZ, &[1, 0]);
        give(&mut c, &server_hello);
        c.process_new_packets().unwrap();
        // Waiting for the server's ChangeCipherSpec, with nothing to send
        // and nothing expected.
        assert!(take_flight(&mut c).is_empty());
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed));
        assert!(c.peer_authorization_data().is_empty());
    }

    #[test]
    fn a_session_with_authorization_data_is_not_resumed() {
        let p = pki();
        let client = Arc::new(p.client(&TLS12, client_authz()));
        let server = Arc::new(p.server(&TLS12, server_authz()));
        for round in 0..2 {
            let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
            let mut s = ServerConnection::new(server.clone()).unwrap();
            let f = handshake(&mut c, &mut s);
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full), "{round}");
            assert!(hello_session_id(&f.server_hello).is_empty());
            assert!(!hello_extension_types(&f.server_hello, false).contains(&35));
            assert_eq!(c.peer_authorization_data(), [server_ac()]);
        }
        // Only one direction agreed is enough.
        let server = Arc::new(p.server(&TLS12, AuthzConfig::new(vec![server_ac()], &[]).unwrap()));
        let kinds: Vec<_> = (0..2)
            .map(|_| {
                let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
                let mut s = ServerConnection::new(server.clone()).unwrap();
                handshake(&mut c, &mut s);
                c.handshake_kind()
            })
            .collect();
        assert_eq!(kinds, [Some(HandshakeKind::Full); 2]);
        // With nothing agreed the same client resumes, and the abbreviated
        // handshake carries no answer.
        let server = Arc::new(p.server(&TLS12, AuthzConfig::default()));
        for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
            let mut s = ServerConnection::new(server.clone()).unwrap();
            give(&mut s, &take_flight(&mut c));
            s.process_new_packets().unwrap();
            let server_hello = take_flight(&mut s);
            assert_eq!(extension(&server_hello, false, EXT_CLIENT_AUTHZ), None);
            give(&mut c, &server_hello);
            do_handshake(&mut c, &mut s).unwrap();
            assert_eq!(c.handshake_kind(), Some(kind));
            assert!(c.peer_authorization_data().is_empty());
        }
    }

    #[test]
    fn nothing_is_agreed_without_both_sides() {
        let p = pki();
        let saml_only = || AuthzConfig::new(vec![client_saml()], &[]).unwrap();
        let accept = |f| AuthzConfig::new(Vec::new(), &[f]).unwrap();
        // (client, server, client_authz offered, server_authz offered)
        let cases = [
            (AuthzConfig::default(), server_authz(), false, false),
            (client_authz(), AuthzConfig::default(), true, true),
            // The server accepts no format the client provides, and
            // provides none the client accepts.
            (
                saml_only(),
                accept(AuthzDataFormat::X509AttrCert),
                true,
                false,
            ),
            (
                accept(AuthzDataFormat::SamlAssertion),
                AuthzConfig::new(vec![server_ac()], &[]).unwrap(),
                false,
                true,
            ),
        ];
        for (index, (client, server, client_offer, server_offer)) in cases.into_iter().enumerate() {
            let (mut c, mut s) = connect(p.client(&TLS12, client), p.server(&TLS12, server));
            let f = handshake(&mut c, &mut s);
            assert_eq!(
                extension(&f.client_hello, true, EXT_CLIENT_AUTHZ).is_some(),
                client_offer,
                "{index}"
            );
            assert_eq!(
                extension(&f.client_hello, true, EXT_SERVER_AUTHZ).is_some(),
                server_offer,
                "{index}"
            );
            // RFC 5878 §1.2: no extension when nothing is left.
            for typ in [EXT_CLIENT_AUTHZ, EXT_SERVER_AUTHZ] {
                assert_eq!(extension(&f.server_hello, false, typ), None, "{index}");
            }
            assert!(!handshake_types(&f.server_hello).contains(&SUPPLEMENTAL_DATA));
            assert!(!handshake_types(&f.client_second).contains(&SUPPLEMENTAL_DATA));
            assert!(c.peer_authorization_data().is_empty());
            assert!(s.peer_authorization_data().is_empty());
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
        }
    }

    #[test]
    fn tls13_never_uses_it() {
        let p = pki();
        for (client_versions, server_versions) in [(&BOTH[..], &TLS13[..]), (&TLS13, &BOTH)] {
            let (mut c, mut s) = connect(
                p.client(client_versions, client_authz()),
                p.server(server_versions, server_authz()),
            );
            let client_hello = take_flight(&mut c);
            let offered = client_versions.len() == 2;
            assert_eq!(
                extension(&client_hello, true, EXT_CLIENT_AUTHZ).is_some(),
                offered
            );
            assert_eq!(
                extension(&client_hello, true, EXT_SERVER_AUTHZ).is_some(),
                offered
            );
            give(&mut s, &client_hello);
            do_handshake(&mut c, &mut s).unwrap();
            assert_eq!(
                c.protocol_version(),
                Some(browntls_core::ProtocolVersion::TLSv1_3)
            );
            assert!(c.peer_authorization_data().is_empty());
            assert!(s.peer_authorization_data().is_empty());
        }
    }

    /// A PSK suite (RFC 4279) sends no server Certificate, so the client
    /// has no state in which to check the server's SupplementalData:
    /// neither side negotiates supplemental data with one, and a client
    /// refuses an answer that comes with one.
    #[test]
    fn psk_suites_never_negotiate_supplemental_data() {
        use browntls_core::psk::Tls12Psk;
        let p = pki();
        let psk = Arc::new(Tls12Psk::new(b"client-1".to_vec(), vec![0x5a; 32]).unwrap());
        let provider = || {
            let mut provider = prov::default_provider();
            provider.cipher_suites = prov::TLS12_PSK_CIPHER_SUITES
                .iter()
                .copied()
                .chain(provider.cipher_suites)
                .collect();
            Arc::new(provider)
        };
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&TLS12)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&p.server))
            .with_no_client_auth();
        client.tls12_psks = vec![psk.clone()];
        client.authz = client_authz();
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&TLS12)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(p.server.cert_chain(), p.server.private_key())
            .unwrap();
        server.tls12_psks = Some(Arc::new(vec![psk]));
        server.authz = server_authz();
        // An answer with a PSK suite is refused as unsolicited.
        for typ in [EXT_CLIENT_AUTHZ, EXT_SERVER_AUTHZ] {
            let (mut c, mut s) = connect(client.clone(), server.clone());
            give(&mut s, &take_flight(&mut c));
            s.process_new_packets().unwrap();
            let mut flight = take_flight(&mut s);
            add_hello_extension(&mut flight, false, typ, &[1, 1]);
            let failure = fails_with(&mut c, &flight);
            assert_eq!(failure.alert, Some(ALERT_UNSUPPORTED_EXTENSION), "{typ}");
        }
        let (mut c, mut s) = connect(client, server);
        let client_hello = take_flight(&mut c);
        assert!(extension(&client_hello, true, EXT_CLIENT_AUTHZ).is_some());
        give(&mut s, &client_hello);
        s.process_new_packets().unwrap();
        let flight = take_flight(&mut s);
        for typ in [EXT_CLIENT_AUTHZ, EXT_SERVER_AUTHZ] {
            assert_eq!(extension(&flight, false, typ), None);
        }
        assert!(!handshake_types(&flight).contains(&SUPPLEMENTAL_DATA));
        give(&mut c, &flight);
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.external_psk_identity(), Some(&b"client-1"[..]));
        assert!(c.peer_certificates().is_none());
        assert!(c.peer_authorization_data().is_empty());
        assert!(s.peer_authorization_data().is_empty());
    }

    /// The extension types of the first ClientHello a DTLS client sends.
    fn dtls_hello_extension_types(datagram: &[u8]) -> Vec<u16> {
        // Record header (13), handshake header (12), version and random.
        let mut at = 13 + 12 + 2 + 32;
        at += 1 + usize::from(datagram[at]); // session_id
        at += 1 + usize::from(datagram[at]); // cookie
        at += 2 + usize::from(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
        at += 1 + usize::from(datagram[at]); // compression methods
        let end = at + 2 + usize::from(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
        at += 2;
        let mut types = Vec::new();
        while at < end {
            types.push(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
            at += 4 + usize::from(u16::from_be_bytes([datagram[at + 2], datagram[at + 3]]));
        }
        types
    }

    #[test]
    fn dtls_never_offers_supplemental_data() {
        use browntls_core::dtls;
        let p = pki();
        let mut config = p.client(&BOTH, client_authz());
        config.user_mapping_hint = Some(UpnDomainHint::new(None, Some("corp.example")).unwrap());
        let config = Arc::new(config);
        for versions in [dtls::Versions::V1_2, dtls::Versions::V1_2And1_3] {
            let mut conn =
                dtls::ClientConnection::new_with_versions(config.clone(), server_name(), versions)
                    .unwrap();
            let mut datagram = Vec::new();
            assert!(
                conn.write_datagram(&mut datagram, std::time::Duration::from_secs(1))
                    .unwrap()
            );
            let types = dtls_hello_extension_types(&datagram);
            assert!(types.contains(&10), "not a parsed ClientHello: {types:?}");
            for typ in [EXT_USER_MAPPING, EXT_CLIENT_AUTHZ, EXT_SERVER_AUTHZ] {
                assert!(!types.contains(&typ), "{versions:?} {types:?}");
            }
        }
    }

    /// Runs the ClientHello to the server, then gives the client the
    /// server's flight changed by `change`.
    fn client_fails_on(
        client: AuthzConfig,
        server: AuthzConfig,
        change: impl FnOnce(&mut Vec<u8>),
    ) -> Failure {
        let p = pki();
        let (mut c, mut s) = connect(p.client(&TLS12, client), p.server(&TLS12, server));
        give(&mut s, &take_flight(&mut c));
        s.process_new_packets().unwrap();
        let mut flight = take_flight(&mut s);
        change(&mut flight);
        fails_with(&mut c, &flight)
    }

    #[test]
    fn a_bad_answer_fails_the_client() {
        // Unsolicited (RFC 4366 §2.3).
        for typ in [EXT_CLIENT_AUTHZ, EXT_SERVER_AUTHZ] {
            let failure = client_fails_on(AuthzConfig::default(), server_authz(), |flight| {
                add_hello_extension(flight, false, typ, &[1, 1])
            });
            assert_eq!(
                failure.alert,
                Some(ALERT_UNSUPPORTED_EXTENSION),
                "{typ} {failure:?}"
            );
        }
        // A format the client did not offer (RFC 5878 §2.1, §2.2), and
        // malformed lists.
        for (typ, body, alert) in [
            (EXT_CLIENT_AUTHZ, &[1, 0][..], ALERT_ILLEGAL_PARAMETER),
            (EXT_CLIENT_AUTHZ, &[2, 1, 200], ALERT_ILLEGAL_PARAMETER),
            (EXT_SERVER_AUTHZ, &[1, 3], ALERT_ILLEGAL_PARAMETER),
            (EXT_CLIENT_AUTHZ, &[0], ALERT_DECODE_ERROR),
            (EXT_SERVER_AUTHZ, &[], ALERT_DECODE_ERROR),
            (EXT_SERVER_AUTHZ, &[2, 0], ALERT_DECODE_ERROR),
            (EXT_CLIENT_AUTHZ, &[1, 1, 1], ALERT_DECODE_ERROR),
        ] {
            let failure = client_fails_on(client_authz(), server_authz(), |flight| {
                assert!(remove_hello_extension(flight, false, typ));
                add_hello_extension(flight, false, typ, body);
            });
            assert_eq!(failure.alert, Some(alert), "{typ} {body:?} {failure:?}");
            if alert == ALERT_ILLEGAL_PARAMETER {
                assert_eq!(
                    failure.error,
                    Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedAuthzDataFormat)
                );
            }
        }
    }

    #[test]
    fn a_bad_offer_matters_only_to_a_server_that_takes_part() {
        let p = pki();
        for (typ, body, server, alert) in [
            (
                EXT_CLIENT_AUTHZ,
                &[0][..],
                server_authz(),
                Some(ALERT_DECODE_ERROR),
            ),
            (
                EXT_SERVER_AUTHZ,
                &[2, 0],
                server_authz(),
                Some(ALERT_DECODE_ERROR),
            ),
            (EXT_CLIENT_AUTHZ, &[0], AuthzConfig::default(), None),
            (EXT_SERVER_AUTHZ, &[2, 0], AuthzConfig::default(), None),
            // Unknown formats only: nothing to answer.
            (EXT_CLIENT_AUTHZ, &[2, 9, 224], server_authz(), None),
        ] {
            let (mut c, mut s) = connect(
                p.client(&TLS12, AuthzConfig::default()),
                p.server(&TLS12, server),
            );
            let mut hello = take_flight(&mut c);
            add_hello_extension(&mut hello, true, typ, body);
            match alert {
                Some(alert) => {
                    let failure = fails_with(&mut s, &hello);
                    assert_eq!(failure.alert, Some(alert), "{typ} {body:?} {failure:?}");
                }
                None => {
                    give(&mut s, &hello);
                    s.process_new_packets().unwrap();
                    let flight = take_flight(&mut s);
                    assert_eq!(extension(&flight, false, typ), None, "{typ} {body:?}");
                    assert!(!handshake_types(&flight).contains(&SUPPLEMENTAL_DATA));
                }
            }
        }
    }

    /// An `AuthorizationData` record of the given encoded entries.
    fn authz_record(entries: &[&[u8]]) -> Vec<u8> {
        let list = entries.concat();
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        handshake_record(
            SUPPLEMENTAL_DATA,
            &supplemental_body(&[(AUTHZ_DATA, &data)]),
        )
    }

    /// Bad data from either side, and the alert for it (RFC 5878 §4).
    fn bad_data() -> Vec<(Vec<u8>, u8, PeerMisbehaved)> {
        let unnegotiated = |record| {
            (
                record,
                ALERT_UNSUPPORTED_CERTIFICATE,
                PeerMisbehaved::UnnegotiatedAuthzDataFormat,
            )
        };
        let unparsed = |record| {
            (
                record,
                ALERT_CERTIFICATE_UNKNOWN,
                PeerMisbehaved::InvalidAuthorizationData,
            )
        };
        vec![
            // A format not agreed on, known (x509_attr_cert_url) or not.
            unnegotiated(authz_record(&[&[2, 0, 1, b'u', 4]])),
            unnegotiated(authz_record(&[&[9, 0, 1, 1]])),
            // An empty object, an empty list, a cut entry.
            unparsed(authz_record(&[&[1, 0, 0]])),
            unparsed(authz_record(&[])),
            unparsed(authz_record(&[&[1, 0, 9, 1]])),
        ]
    }

    #[test]
    fn bad_server_data_fails_the_client() {
        let accept_saml =
            || AuthzConfig::new(Vec::new(), &[AuthzDataFormat::SamlAssertion]).unwrap();
        let provide_saml = || AuthzConfig::new(vec![client_saml()], &[]).unwrap();
        for (record, alert, err) in bad_data() {
            let failure = client_fails_on(accept_saml(), provide_saml(), |flight| {
                let mut parts = records(flight);
                assert_eq!(parts[1][5], SUPPLEMENTAL_DATA);
                parts[1] = record.clone();
                *flight = parts.concat();
            });
            assert_eq!(
                (failure.alert, &failure.error),
                (Some(alert), &Error::PeerMisbehaved(err)),
                "{record:02x?}"
            );
        }
        // RFC 5878 §4: agreed on, but nothing arrived.
        let failure = client_fails_on(accept_saml(), provide_saml(), |flight| {
            let mut parts = records(flight);
            parts.remove(1);
            *flight = parts.concat();
        });
        assert_eq!(failure.alert, Some(ALERT_BAD_CERTIFICATE), "{failure:?}");
        assert_eq!(
            failure.error,
            Error::PeerMisbehaved(PeerMisbehaved::MissingAuthorizationData)
        );
    }

    /// Runs a handshake in which the client provides a SAML assertion that
    /// the server accepts, up to the client's second flight; gives the
    /// server that flight changed by `change`.
    fn server_fails_on(change: impl FnOnce(Vec<Vec<u8>>) -> Vec<Vec<u8>>) -> Failure {
        let p = pki();
        let (mut c, mut s) = connect(
            p.client(&TLS12, AuthzConfig::new(vec![client_saml()], &[]).unwrap()),
            p.server(
                &TLS12,
                AuthzConfig::new(Vec::new(), &[AuthzDataFormat::SamlAssertion]).unwrap(),
            ),
        );
        give(&mut s, &take_flight(&mut c));
        s.process_new_packets().unwrap();
        give(&mut c, &take_flight(&mut s));
        c.process_new_packets().unwrap();
        let flight = records(&take_flight(&mut c));
        assert_eq!(flight[0][5], SUPPLEMENTAL_DATA);
        fails_with(&mut s, &change(flight).concat())
    }

    #[test]
    fn bad_client_data_fails_the_server() {
        for (record, alert, err) in bad_data() {
            let failure = server_fails_on(|mut flight| {
                flight[0] = record.clone();
                flight
            });
            assert_eq!(
                (failure.alert, &failure.error),
                (Some(alert), &Error::PeerMisbehaved(err)),
                "{record:02x?}"
            );
        }
        let failure = server_fails_on(|mut flight| {
            flight.remove(0);
            flight
        });
        assert_eq!(failure.alert, Some(ALERT_BAD_CERTIFICATE), "{failure:?}");
        // A second message, and one after the ClientKeyExchange.
        let failure = server_fails_on(|mut flight| {
            let again = flight[0].clone();
            flight.insert(1, again);
            flight
        });
        assert_unexpected(&failure);
        let failure = server_fails_on(|mut flight| {
            let moved = flight.remove(0);
            flight.insert(1, moved);
            flight
        });
        assert_eq!(failure.alert, Some(ALERT_BAD_CERTIFICATE), "{failure:?}");
    }

    #[test]
    fn the_unbuffered_api_carries_the_data() {
        use browntls_core::client::UnbufferedClientConnection;
        use browntls_core::server::UnbufferedServerConnection;
        let p = pki();
        let mut c = UnbufferedClientConnection::new(
            Arc::new(p.client(&TLS12, client_authz())),
            server_name(),
        )
        .unwrap();
        let mut s =
            UnbufferedServerConnection::new(Arc::new(p.server(&TLS12, server_authz()))).unwrap();
        assert!(c.peer_authorization_data().is_empty());
        unbuffered_handshake(&mut c, &mut s);
        assert_eq!(c.peer_authorization_data(), [server_ac()]);
        assert_eq!(s.peer_authorization_data(), [client_saml()]);
    }
}
