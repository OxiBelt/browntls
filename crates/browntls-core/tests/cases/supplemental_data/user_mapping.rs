// Included by `cases/supplemental_data.rs`: the `user_mapping` extension
// and its UPN domain hint (RFC 4681).

mod user_mapping {
    use super::*;

    /// The server's and the client's certificates.
    struct Pki {
        server: Chain,
        client: Chain,
    }

    /// How the server treats client certificates.
    #[derive(Clone, Copy, Debug)]
    enum ClientAuth {
        None,
        Optional,
        Mandatory,
    }

    fn pki() -> Pki {
        Pki {
            server: server_chain(KeyType::EcdsaP256),
            client: client_chain(KeyType::EcdsaP256),
        }
    }

    fn hint() -> UpnDomainHint {
        UpnDomainHint::new(Some("alice@corp.example"), Some("corp.example")).unwrap()
    }

    /// A resolver that claims a certificate but never has one to send.
    #[derive(Debug)]
    struct NoCertificate;

    impl ResolvesClientCert for NoCertificate {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[SignatureScheme],
        ) -> Option<Arc<CertifiedKey>> {
            None
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    impl Pki {
        fn client_builder(
            &self,
            versions: &[&'static SupportedProtocolVersion],
        ) -> browntls_core::ConfigBuilder<ClientConfig, browntls_core::client::WantsClientCert>
        {
            ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(versions)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(PinnedServerVerifier::new(&self.server))
        }

        fn client(
            &self,
            versions: &[&'static SupportedProtocolVersion],
            hint: Option<UpnDomainHint>,
        ) -> ClientConfig {
            let mut config = self
                .client_builder(versions)
                .with_client_auth_cert(self.client.cert_chain(), self.client.private_key())
                .unwrap();
            config.user_mapping_hint = hint;
            config
        }

        fn server(
            &self,
            versions: &[&'static SupportedProtocolVersion],
            accept: bool,
            client_auth: ClientAuth,
        ) -> ServerConfig {
            let builder = ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(versions)
                .unwrap();
            let builder = match client_auth {
                ClientAuth::None => builder.with_no_client_auth(),
                ClientAuth::Optional => builder
                    .with_client_cert_verifier(PinnedClientVerifier::new(&self.client, false)),
                ClientAuth::Mandatory => {
                    builder.with_client_cert_verifier(PinnedClientVerifier::new(&self.client, true))
                }
            };
            let mut config = builder
                .with_single_cert(self.server.cert_chain(), self.server.private_key())
                .unwrap();
            config.accept_user_mapping = accept;
            config
        }
    }

    fn connect(
        client: &Arc<ClientConfig>,
        server: &Arc<ServerConfig>,
    ) -> (ClientConnection, ServerConnection) {
        (
            ClientConnection::new(client.clone(), server_name()).unwrap(),
            ServerConnection::new(server.clone()).unwrap(),
        )
    }

    /// The flights of a handshake driven by hand to its end.
    struct Flights {
        client_hello: Vec<u8>,
        server_hello: Vec<u8>,
        client_second: Vec<u8>,
    }

    fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Flights {
        let client_hello = take_flight(client);
        give(server, &client_hello);
        server.process_new_packets().unwrap();
        let server_hello = take_flight(server);
        give(client, &server_hello);
        client.process_new_packets().unwrap();
        let client_second = take_flight(client);
        give(server, &client_second);
        server.process_new_packets().unwrap();
        do_handshake(client, server).unwrap();
        Flights {
            client_hello,
            server_hello,
            client_second,
        }
    }

    fn offers(flight: &[u8], client: bool) -> Option<Vec<u8>> {
        hello_extensions(flight, client)
            .into_iter()
            .find(|(typ, _)| *typ == EXT_USER_MAPPING)
            .map(|(_, body)| body)
    }

    /// The SupplementalData body that the client's flight starts with.
    fn client_supplemental_body(flight: &[u8]) -> Option<Vec<u8>> {
        let first = records(flight).remove(0);
        (first[5] == SUPPLEMENTAL_DATA).then(|| first[9..].to_vec())
    }

    #[test]
    fn the_hint_reaches_the_server() {
        let p = pki();
        for client_auth in [ClientAuth::Optional, ClientAuth::Mandatory] {
            let client = Arc::new(p.client(&TLS12, Some(hint())));
            let server = Arc::new(p.server(&TLS12, true, client_auth));
            let (mut c, mut s) = connect(&client, &server);
            let flights = handshake(&mut c, &mut s);
            // RFC 4681 §2: the client lists upn_domain_hint(64), the server
            // answers with the same list.
            assert_eq!(offers(&flights.client_hello, true), Some(vec![1, 64]));
            assert_eq!(offers(&flights.server_hello, false), Some(vec![1, 64]));
            // RFC 4680 §3: SupplementalData directly before Certificate;
            // the server sends none.
            assert_eq!(
                handshake_types(&flights.client_second)[..2],
                [SUPPLEMENTAL_DATA, CERTIFICATE]
            );
            assert!(!handshake_types(&flights.server_hello).contains(&SUPPLEMENTAL_DATA));
            // RFC 4681 §3, §6: one entry, user_mapping_data(0), with one
            // upn_domain_hint.
            let body = client_supplemental_body(&flights.client_second).unwrap();
            // Lengths: SupplementalData 43, entry 39, list 37, hint 34
            // and its user principal name 18.
            let mut want = vec![0, 0, 43, 0, 0, 0, 39, 0, 37, 64, 0, 34, 0, 18];
            want.extend_from_slice(b"alice@corp.example");
            want.extend_from_slice(&[0, 12]);
            want.extend_from_slice(b"corp.example");
            assert_eq!(body, want);
            assert!(c.user_mapping_hint_sent());
            assert_eq!(s.user_mapping_hint(), Some(&hint()));
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
        }
    }

    #[test]
    fn a_session_with_a_hint_is_not_resumed() {
        let p = pki();
        let client = Arc::new(p.client(&TLS12, Some(hint())));
        let server = Arc::new(p.server(&TLS12, true, ClientAuth::Mandatory));
        for round in 0..2 {
            let (mut c, mut s) = connect(&client, &server);
            let flights = handshake(&mut c, &mut s);
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full), "{round}");
            // No session ID, no ticket: nothing to resume with.
            assert!(hello_session_id(&flights.server_hello).is_empty());
            assert!(!hello_extension_types(&flights.server_hello, false).contains(&35));
            assert_eq!(s.user_mapping_hint(), Some(&hint()));
        }
        // Without the agreement the same pair resumes.
        let server = Arc::new(p.server(&TLS12, false, ClientAuth::Mandatory));
        let kinds: Vec<_> = (0..2)
            .map(|_| {
                let (mut c, mut s) = connect(&client, &server);
                handshake(&mut c, &mut s);
                assert!(!c.user_mapping_hint_sent());
                assert_eq!(s.user_mapping_hint(), None);
                c.handshake_kind()
            })
            .collect();
        assert_eq!(
            kinds,
            [Some(HandshakeKind::Full), Some(HandshakeKind::Resumed)]
        );
    }

    #[test]
    fn a_client_offering_tls13_too_sends_the_hint_over_tls12() {
        let p = pki();
        let client = p.client(&BOTH, Some(hint()));
        let server = p.server(&TLS12, true, ClientAuth::Mandatory);
        let (mut c, mut s) = connect(&Arc::new(client), &Arc::new(server));
        let flights = handshake(&mut c, &mut s);
        assert_eq!(offers(&flights.server_hello, false), Some(vec![1, 64]));
        assert_eq!(
            c.protocol_version(),
            Some(browntls_core::ProtocolVersion::TLSv1_2)
        );
        assert!(c.user_mapping_hint_sent());
        assert_eq!(s.user_mapping_hint(), Some(&hint()));
    }

    #[test]
    fn an_answer_in_a_resumed_server_hello_is_ignored() {
        // The server does not accept hints, so the session is resumable.
        // A resumed ServerHello that nonetheless answers user_mapping
        // (the client offered it again) is not refused: an abbreviated
        // handshake has no SupplementalData, so there is nothing to agree
        // on (RFC 4680 §3).
        let p = pki();
        let client = Arc::new(p.client(&TLS12, Some(hint())));
        let server = Arc::new(p.server(&TLS12, false, ClientAuth::Mandatory));
        let (mut c, mut s) = connect(&client, &server);
        handshake(&mut c, &mut s);
        let (mut c, mut s) = connect(&client, &server);
        let client_hello = take_flight(&mut c);
        assert_eq!(offers(&client_hello, true), Some(vec![1, 64]));
        give(&mut s, &client_hello);
        s.process_new_packets().unwrap();
        let mut server_hello = records(&take_flight(&mut s)).remove(0);
        assert_eq!(server_hello[5], SERVER_HELLO);
        add_hello_extension(&mut server_hello, false, EXT_USER_MAPPING, &[1, 64]);
        give(&mut c, &server_hello);
        c.process_new_packets().unwrap();
        // Waiting for the server's ChangeCipherSpec: an abbreviated
        // handshake, with nothing to send.
        assert!(take_flight(&mut c).is_empty());
        assert!(c.is_handshaking());
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed));
        assert!(!c.user_mapping_hint_sent());
    }

    /// A TLS 1.2 PSK suite sends no Certificate (RFC 4279 §2), so a
    /// ServerHello that selects one and answers user_mapping is refused.
    #[test]
    fn an_answer_with_a_psk_suite_is_refused() {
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
            .with_client_auth_cert(p.client.cert_chain(), p.client.private_key())
            .unwrap();
        client.tls12_psks = vec![psk.clone()];
        client.user_mapping_hint = Some(hint());
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&TLS12)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(p.server.cert_chain(), p.server.private_key())
            .unwrap();
        server.tls12_psks = Some(Arc::new(vec![psk]));
        server.accept_user_mapping = true;
        let (mut c, mut s) = connect(&Arc::new(client), &Arc::new(server));
        let client_hello = take_flight(&mut c);
        assert!(offers(&client_hello, true).is_some());
        give(&mut s, &client_hello);
        s.process_new_packets().unwrap();
        let mut flight = take_flight(&mut s);
        assert_eq!(offers(&flight, false), None);
        add_hello_extension(&mut flight, false, EXT_USER_MAPPING, &[1, 64]);
        let failure = fails_with(&mut c, &flight);
        assert_eq!(
            failure.alert,
            Some(ALERT_UNSUPPORTED_EXTENSION),
            "{failure:?}"
        );
        assert_eq!(
            failure.error,
            Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedServerHelloExtension)
        );
    }

    #[test]
    fn nothing_is_agreed_without_both_sides() {
        let p = pki();
        // (client hint, client has a certificate, server accepts, server
        // asks for a certificate): what the ClientHello and ServerHello
        // carry.
        let cases = [
            (false, true, true, ClientAuth::Mandatory, false, false),
            (true, true, false, ClientAuth::Mandatory, true, false),
            (true, true, true, ClientAuth::None, true, false),
            (true, false, true, ClientAuth::Optional, false, false),
        ];
        for (with_hint, with_cert, accept, client_auth, offered, answered) in cases {
            let client = match with_cert {
                true => p.client(&TLS12, with_hint.then(hint)),
                false => {
                    let mut config = p.client_builder(&TLS12).with_no_client_auth();
                    config.user_mapping_hint = with_hint.then(hint);
                    config
                }
            };
            let server = p.server(&TLS12, accept, client_auth);
            let (mut c, mut s) = connect(&Arc::new(client), &Arc::new(server));
            let flights = handshake(&mut c, &mut s);
            let case = (with_hint, with_cert, accept, client_auth);
            assert_eq!(
                offers(&flights.client_hello, true).is_some(),
                offered,
                "{case:?}"
            );
            assert_eq!(
                offers(&flights.server_hello, false).is_some(),
                answered,
                "{case:?}"
            );
            assert!(client_supplemental_body(&flights.client_second).is_none());
            assert!(!c.user_mapping_hint_sent());
            assert_eq!(s.user_mapping_hint(), None);
        }
    }

    #[test]
    fn no_hint_goes_with_an_empty_certificate() {
        let p = pki();
        let mut client = p
            .client_builder(&TLS12)
            .with_client_cert_resolver(Arc::new(NoCertificate));
        client.user_mapping_hint = Some(hint());
        let server = p.server(&TLS12, true, ClientAuth::Optional);
        let (mut c, mut s) = connect(&Arc::new(client), &Arc::new(server));
        let flights = handshake(&mut c, &mut s);
        // Agreed on, but RFC 4681 §4 lets the client send nothing, and the
        // server goes on.
        assert!(offers(&flights.server_hello, false).is_some());
        assert_eq!(handshake_types(&flights.client_second)[0], CERTIFICATE);
        assert!(!c.user_mapping_hint_sent());
        assert_eq!(s.user_mapping_hint(), None);
        assert!(s.peer_certificates().is_none());
    }

    #[test]
    fn tls13_never_uses_it() {
        let p = pki();
        for (client_versions, server_versions) in [(&BOTH[..], &TLS13[..]), (&TLS13, &BOTH)] {
            let client = p.client(client_versions, Some(hint()));
            let server = p.server(server_versions, true, ClientAuth::Mandatory);
            let (mut c, mut s) = connect(&Arc::new(client), &Arc::new(server));
            let flights = handshake(&mut c, &mut s);
            // Offered only with TLS 1.2 (RFC 4681 predates TLS 1.3).
            let offered = client_versions.len() == 2;
            assert_eq!(offers(&flights.client_hello, true).is_some(), offered);
            assert!(!c.user_mapping_hint_sent());
            assert_eq!(s.user_mapping_hint(), None);
            assert_eq!(
                c.protocol_version(),
                Some(browntls_core::ProtocolVersion::TLSv1_3)
            );
        }
    }

    /// Runs the client hello to the server, then gives the client the
    /// server's flight changed by `change`; returns how the client failed.
    fn client_fails_on(
        client: ClientConfig,
        server: ServerConfig,
        change: impl FnOnce(&mut Vec<u8>),
    ) -> Failure {
        let (mut c, mut s) = connect(&Arc::new(client), &Arc::new(server));
        give(&mut s, &take_flight(&mut c));
        s.process_new_packets().unwrap();
        let mut flight = take_flight(&mut s);
        change(&mut flight);
        fails_with(&mut c, &flight)
    }

    #[test]
    fn a_bad_answer_fails_the_client() {
        let p = pki();
        // Unsolicited: the client sent no hint offer (RFC 4366 §2.3).
        let failure = client_fails_on(
            p.client(&TLS12, None),
            p.server(&TLS12, true, ClientAuth::Mandatory),
            |flight| add_hello_extension(flight, false, EXT_USER_MAPPING, &[1, 64]),
        );
        assert_eq!(
            failure.alert,
            Some(ALERT_UNSUPPORTED_EXTENSION),
            "{failure:?}"
        );
        // A type the client did not offer (RFC 4681 §2: a subset), and
        // malformed lists.
        for (body, alert) in [
            (&[1, 65][..], ALERT_ILLEGAL_PARAMETER),
            (&[2, 64, 65], ALERT_ILLEGAL_PARAMETER),
            (&[0], ALERT_DECODE_ERROR),
            (&[], ALERT_DECODE_ERROR),
            (&[2, 64], ALERT_DECODE_ERROR),
            (&[1, 64, 0], ALERT_DECODE_ERROR),
        ] {
            let failure = client_fails_on(
                p.client(&TLS12, Some(hint())),
                p.server(&TLS12, true, ClientAuth::Mandatory),
                |flight| {
                    assert!(remove_hello_extension(flight, false, EXT_USER_MAPPING));
                    add_hello_extension(flight, false, EXT_USER_MAPPING, body);
                },
            );
            assert_eq!(failure.alert, Some(alert), "{body:?} {failure:?}");
        }
    }

    #[test]
    fn a_bad_offer_matters_only_to_a_server_that_accepts() {
        let p = pki();
        for (body, accept, alert) in [
            (&[0][..], true, Some(ALERT_DECODE_ERROR)),
            (&[1, 64, 64, 64], true, Some(ALERT_DECODE_ERROR)),
            (&[0], false, None),
            (&[1, 64, 64, 64], false, None),
            // Without upn_domain_hint there is nothing to answer.
            (&[1, 65], true, None),
        ] {
            let (mut c, mut s) = connect(
                &Arc::new(p.client(&TLS12, None)),
                &Arc::new(p.server(&TLS12, accept, ClientAuth::Mandatory)),
            );
            let mut hello = take_flight(&mut c);
            add_hello_extension(&mut hello, true, EXT_USER_MAPPING, body);
            match alert {
                Some(alert) => {
                    let failure = fails_with(&mut s, &hello);
                    assert_eq!(failure.alert, Some(alert), "{body:?} {failure:?}");
                }
                None => {
                    give(&mut s, &hello);
                    s.process_new_packets().unwrap();
                    assert_eq!(offers(&take_flight(&mut s), false), None, "{body:?}");
                }
            }
        }
    }

    /// Runs a handshake that agrees on the hint up to the client's second
    /// flight, gives the server that flight changed by `change`, and
    /// returns how the server failed.
    fn server_fails_on(change: impl FnOnce(Vec<Vec<u8>>) -> Vec<Vec<u8>>) -> Failure {
        let p = pki();
        let (mut c, mut s) = connect(
            &Arc::new(p.client(&TLS12, Some(hint()))),
            &Arc::new(p.server(&TLS12, true, ClientAuth::Mandatory)),
        );
        give(&mut s, &take_flight(&mut c));
        s.process_new_packets().unwrap();
        give(&mut c, &take_flight(&mut s));
        c.process_new_packets().unwrap();
        let flight = records(&take_flight(&mut c));
        assert_eq!(flight[0][5], SUPPLEMENTAL_DATA);
        fails_with(&mut s, &change(flight).concat())
    }

    fn user_mapping_record(list: &[u8]) -> Vec<u8> {
        handshake_record(SUPPLEMENTAL_DATA, &supplemental_body(&[(0, list)]))
    }

    /// A `UserMappingDataList` with one `upn_domain_hint`.
    fn hint_list(upn: &[u8], domain: &[u8]) -> Vec<u8> {
        let mut hint = (upn.len() as u16).to_be_bytes().to_vec();
        hint.extend_from_slice(upn);
        hint.extend_from_slice(&(domain.len() as u16).to_be_bytes());
        hint.extend_from_slice(domain);
        let mut entry = vec![64];
        entry.extend_from_slice(&(hint.len() as u16).to_be_bytes());
        entry.extend_from_slice(&hint);
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        list
    }

    #[test]
    fn a_bad_hint_fails_the_server() {
        for (list, alert) in [
            (hint_list(b"no-at-sign", b""), ALERT_ILLEGAL_PARAMETER),
            (hint_list(b"", b""), ALERT_ILLEGAL_PARAMETER),
            (
                hint_list(b"a@b.example", b"bad domain"),
                ALERT_ILLEGAL_PARAMETER,
            ),
            (hint_list(b"\xff@b.example", b""), ALERT_ILLEGAL_PARAMETER),
            (
                [
                    hint_list(b"a@b.example", b""),
                    hint_list(b"a@b.example", b"")[2..].to_vec(),
                ]
                .concat(),
                ALERT_DECODE_ERROR,
            ),
            (vec![0, 0], ALERT_DECODE_ERROR),
            (vec![0, 3, 64, 0, 9], ALERT_DECODE_ERROR),
        ] {
            let failure = server_fails_on(|mut flight| {
                flight[0] = user_mapping_record(&list);
                flight
            });
            assert_eq!(failure.alert, Some(alert), "{list:02x?} {failure:?}");
            if alert == ALERT_ILLEGAL_PARAMETER {
                assert_eq!(
                    failure.error,
                    Error::PeerMisbehaved(PeerMisbehaved::InvalidUserMappingData)
                );
            }
        }
    }

    #[test]
    fn two_hints_in_one_list_fail_the_server() {
        let one = hint_list(b"a@b.example", b"");
        let mut list = ((one.len() - 2) as u16 * 2).to_be_bytes().to_vec();
        list.extend_from_slice(&one[2..]);
        list.extend_from_slice(&one[2..]);
        let failure = server_fails_on(|mut flight| {
            flight[0] = user_mapping_record(&list);
            flight
        });
        assert_eq!(failure.alert, Some(ALERT_ILLEGAL_PARAMETER), "{failure:?}");
    }

    #[test]
    fn misplaced_supplemental_data_fails_the_server() {
        // A second message (RFC 4680 §2), one after the Certificate, and
        // an entry of a type not agreed on.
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
        assert_unexpected(&failure);
        let failure = server_fails_on(|mut flight| {
            flight[0] = handshake_record(
                SUPPLEMENTAL_DATA,
                &supplemental_body(&[(0, &hint_list(b"a@b.example", b"")), (0x4002, &[])]),
            );
            flight
        });
        assert_eq!(failure.alert, Some(ALERT_UNEXPECTED_MESSAGE), "{failure:?}");
        assert_eq!(
            failure.error,
            Error::PeerMisbehaved(PeerMisbehaved::UnnegotiatedSupplementalDataType)
        );
        let failure = server_fails_on(|mut flight| {
            flight[0] = handshake_record(
                SUPPLEMENTAL_DATA,
                &supplemental_body(&[(0, &hint_list(b"a@b.example", b"")[..]); 2]),
            );
            flight
        });
        assert_eq!(failure.alert, Some(ALERT_ILLEGAL_PARAMETER), "{failure:?}");
    }

    #[test]
    fn the_server_never_sends_user_mapping_data() {
        // A client that agreed on the hint takes no SupplementalData from
        // the server: RFC 4681 has the client send it.
        let p = pki();
        let failure = client_fails_on(
            p.client(&TLS12, Some(hint())),
            p.server(&TLS12, true, ClientAuth::Mandatory),
            |flight| {
                let body = supplemental_body(&[(0, &hint_list(b"a@b.example", b""))]);
                *flight = insert_record(flight, 1, &handshake_record(SUPPLEMENTAL_DATA, &body));
            },
        );
        assert_unexpected(&failure);
    }

    #[test]
    fn the_unbuffered_api_carries_the_hint() {
        use browntls_core::client::UnbufferedClientConnection;
        use browntls_core::server::UnbufferedServerConnection;
        let p = pki();
        for accept in [true, false] {
            let mut c = UnbufferedClientConnection::new(
                Arc::new(p.client(&TLS12, Some(hint()))),
                server_name(),
            )
            .unwrap();
            let mut s = UnbufferedServerConnection::new(Arc::new(p.server(
                &TLS12,
                accept,
                ClientAuth::Mandatory,
            )))
            .unwrap();
            unbuffered_handshake(&mut c, &mut s);
            assert_eq!(c.user_mapping_hint_sent(), accept);
            assert_eq!(s.user_mapping_hint(), accept.then(hint).as_ref());
        }
    }

    #[test]
    fn the_hint_stays_available_on_a_kernel_connection() {
        let p = pki();
        for accept in [true, false] {
            let mut client = p.client(&TLS12, Some(hint()));
            let mut server = p.server(&TLS12, accept, ClientAuth::Mandatory);
            client.enable_secret_extraction = true;
            server.enable_secret_extraction = true;
            let (mut c, mut s) = connect(&Arc::new(client), &Arc::new(server));
            handshake(&mut c, &mut s);
            let (_, c) = c.dangerous_into_kernel_connection().unwrap();
            let (_, s) = s.dangerous_into_kernel_connection().unwrap();
            assert_eq!(c.user_mapping_hint_sent(), accept);
            assert_eq!(s.user_mapping_hint(), accept.then(hint).as_ref());
        }
    }
}
