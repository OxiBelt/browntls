// Pure ML-KEM groups (draft-ietf-tls-mlkem): opt-in policy, negotiation,
// HelloRetryRequest and alerts, shared by both provider targets. The
// failing-share helpers come from `tls13/rfc10024.rs`.

fn pure_ml_kem_groups() -> [&'static dyn SupportedKxGroup; 3] {
    use prov::kx_group as kx;
    [kx::MLKEM512, kx::MLKEM768, kx::MLKEM1024]
}

#[test]
fn pure_ml_kem_groups_are_opt_in_tls13_groups() {
    for (group, name, client_len, server_len) in [
        (prov::kx_group::MLKEM512, NamedGroup::MLKEM512, 800, 768),
        (prov::kx_group::MLKEM768, NamedGroup::MLKEM768, 1184, 1088),
        (prov::kx_group::MLKEM1024, NamedGroup::MLKEM1024, 1568, 1568),
    ] {
        assert_eq!(group.name(), name);
        assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(group.usable_for_version(ProtocolVersion::DTLSv1_3));
        assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(!group.usable_for_version(ProtocolVersion::DTLSv1_2));
        let client = group.start().unwrap();
        assert_eq!(client.pub_key().len(), client_len);
        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), server_len);
        assert_eq!(
            client.complete(&server.pub_key).unwrap().secret_bytes(),
            server.secret.secret_bytes()
        );

        // Never enabled by default, offered only through ALL_KX_GROUPS or an
        // explicit list.
        for list in [
            prov::DEFAULT_KX_GROUPS,
            prov::COMPAT_KX_GROUPS,
            &prov::library_default_provider().kx_groups[..],
        ] {
            assert!(list.iter().all(|g| g.name() != name), "{name:?}");
        }
        assert!(prov::ALL_KX_GROUPS.iter().any(|g| g.name() == name));
    }
    // The pure groups follow the RFC 10024 hybrids in ALL_KX_GROUPS.
    let names: Vec<_> = prov::ALL_KX_GROUPS.iter().map(|g| g.name()).collect();
    let pos = |n: NamedGroup| names.iter().position(|x| *x == n).unwrap();
    assert!(pos(NamedGroup::secp384r1MLKEM1024) < pos(NamedGroup::MLKEM768));
    assert!(pos(NamedGroup::MLKEM768) < pos(NamedGroup::MLKEM1024));
    assert!(pos(NamedGroup::MLKEM1024) < pos(NamedGroup::MLKEM512));
}

#[test]
fn pure_ml_kem_first_shares_retry_and_refusal() {
    let chain = server_chain(KeyType::Ed25519);
    let classical = prov::kx_group::X25519;
    for group in pure_ml_kem_groups() {
        for (client_groups, server_group, kind) in [
            (&[group][..], group, HandshakeKind::Full),
            (
                &[classical, group][..],
                group,
                HandshakeKind::FullWithHelloRetryRequest,
            ),
            // The client sends a share for its first group alone: a pure
            // ML-KEM share carries no classical component to fall back on.
            (
                &[group, classical][..],
                classical,
                HandshakeKind::FullWithHelloRetryRequest,
            ),
        ] {
            let (mut client, mut server) = connect(
                tls13_only_client(&chain, None, Some(client_groups)),
                rfc10024_server(&chain, &[server_group]),
            );
            do_handshake(&mut client, &mut server).unwrap();
            for side in [&**client as &browntls_core::CommonState, &**server] {
                assert_eq!(side.handshake_kind(), Some(kind));
                assert_eq!(
                    side.negotiated_key_exchange_group().unwrap().name(),
                    server_group.name()
                );
            }
            assert_eq!(send_and_receive(&mut client, &mut server, b"ping"), b"ping");
        }

        // A server with only the library defaults refuses a client that
        // offers a pure ML-KEM group alone.
        let (mut client, mut server) = connect(
            tls13_only_client(&chain, None, Some(&[group])),
            rfc10024_server(&chain, prov::DEFAULT_KX_GROUPS),
        );
        let (client_result, server_result) = do_handshake_until_error(&mut client, &mut server);
        assert_eq!(
            client_result,
            Err(Error::AlertReceived(AlertDescription::HandshakeFailure)),
        );
        assert!(matches!(server_result, Err(Error::PeerIncompatible(_))));
    }

    // The client's preference decides among the three pure groups.
    let (mut client, mut server) = connect(
        tls13_only_client(
            &chain,
            None,
            Some(&[prov::kx_group::MLKEM1024, prov::kx_group::MLKEM512]),
        ),
        rfc10024_server(&chain, &pure_ml_kem_groups()),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(
        server.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::MLKEM1024
    );
}

/// A client group whose share is replaced by `share`, for the server's
/// encapsulation key check.
#[derive(Debug)]
struct ForgedShareClient {
    inner: &'static dyn SupportedKxGroup,
    share: fn(usize) -> Vec<u8>,
}

impl SupportedKxGroup for ForgedShareClient {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let inner = self.inner.start()?;
        Ok(Box::new(ForgedShare {
            share: (self.share)(inner.pub_key().len()),
            inner,
        }))
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }
}

struct ForgedShare {
    inner: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ForgedShare {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.inner.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

#[test]
fn pure_ml_kem_server_answers_a_bad_encapsulation_key_with_illegal_parameter() {
    let chain = server_chain(KeyType::Ed25519);
    let shares: [fn(usize) -> Vec<u8>; 3] = [
        // Coefficients >= q fail the FIPS 203 §7.2 modulus check.
        |len| vec![0xff; len],
        |len| vec![0; len - 1],
        |len| vec![0; len + 1],
    ];
    for group in pure_ml_kem_groups() {
        for share in shares {
            let forged = Box::leak(Box::new(ForgedShareClient {
                inner: group,
                share,
            }));
            let (mut client, mut server) = connect(
                tls13_only_client(&chain, None, Some(&[forged])),
                rfc10024_server(&chain, &[group]),
            );
            transfer(&mut client, &mut server);
            assert_eq!(
                server.process_new_packets(),
                Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
            );
            assert_eq!(
                take_tls(&mut server),
                [
                    0x15,
                    0x03,
                    0x03,
                    0x00,
                    0x02,
                    0x02,
                    u8::from(AlertDescription::IllegalParameter)
                ],
            );
        }
    }
}

#[test]
fn pure_ml_kem_client_alerts_distinguish_peer_input_and_local_failure() {
    let chain = server_chain(KeyType::Ed25519);
    for group in pure_ml_kem_groups() {
        let cases: [(fn() -> Error, AlertDescription); 2] = [
            (
                || Error::from(PeerMisbehaved::InvalidKeyShare),
                AlertDescription::IllegalParameter,
            ),
            (
                || Error::General("injected ML-KEM failure".into()),
                AlertDescription::InternalError,
            ),
        ];
        for (error, alert) in cases {
            let failing = Box::leak(Box::new(FailingHybridClient {
                inner: group,
                error,
            }));
            let (mut client, mut server) = connect(
                tls13_only_client(&chain, None, Some(&[failing])),
                rfc10024_server(&chain, &[group]),
            );
            transfer(&mut client, &mut server);
            server.process_new_packets().unwrap();
            transfer(&mut server, &mut client);
            assert_eq!(client.process_new_packets(), Err(error()));
            assert_eq!(
                take_tls(&mut client),
                [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, u8::from(alert)],
            );
        }
    }
}
