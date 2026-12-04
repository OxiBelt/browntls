// DTLS-SRTP (RFC 5764) between browntls endpoints, DTLS 1.3 and DTLS 1.2:
// negotiation, the MKI, resumption and the exported SRTP keys. Included by
// `tests/dtls.rs` and `tests/dtls_native.rs` after `cases/dtls.rs`.

mod srtp_cases {
    use super::*;
    use dtls::{SrtpProtectionProfile as P, SrtpSettings};

    const LABEL: &[u8] = b"EXTRACTOR-dtls_srtp";

    fn srtp(profiles: &[P]) -> SrtpSettings {
        SrtpSettings::new(profiles).unwrap()
    }

    fn settings(versions: dtls::Versions, srtp: Option<SrtpSettings>) -> dtls::Settings {
        let settings = dtls::Settings::default().with_versions(versions);
        match srtp {
            Some(srtp) => settings.with_srtp(srtp),
            None => settings,
        }
    }

    fn versions() -> Vec<(dtls::Versions, ProtocolVersion)> {
        vec![
            (dtls::Versions::V1_3, ProtocolVersion::DTLSv1_3),
            #[cfg(feature = "tls12")]
            (dtls::Versions::V1_2, ProtocolVersion::DTLSv1_2),
        ]
    }

    fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let chain = server_chain(KeyType::EcdsaP256);
        let client = client_config(&chain);
        #[allow(unused_mut)]
        let mut server = dtls_server_config(&chain);
        #[cfg(feature = "tls12")]
        server.enable_dtls12_resumption().unwrap();
        (Arc::new(client), Arc::new(server))
    }

    fn pair_with(
        client: &Arc<ClientConfig>,
        server: &Arc<ServerConfig>,
        client_settings: dtls::Settings,
        server_settings: dtls::Settings,
    ) -> Pair {
        Pair {
            client: dtls::ClientConnection::new_with_settings(
                client.clone(),
                server_name(),
                client_settings,
            )
            .unwrap(),
            server: dtls::ServerConnection::new_with_settings(
                server.clone(),
                PEER,
                server_settings,
            )
            .unwrap(),
        }
    }

    /// Both ends agree on the profile, the MKI and the keys, and the keys
    /// are the exporter's output for the RFC 5764 label.
    fn check_agreed(pair: &Pair, profile: Option<P>, mki: Option<&[u8]>) {
        assert_eq!(pair.client.srtp_protection_profile(), profile);
        assert_eq!(pair.server.srtp_protection_profile(), profile);
        assert_eq!(pair.client.srtp_mki(), mki);
        assert_eq!(pair.server.srtp_mki(), mki);
        let Some(profile) = profile else {
            assert!(matches!(
                pair.client.srtp_keying_material(),
                Err(Error::General(_))
            ));
            assert!(matches!(
                pair.server.srtp_keying_material(),
                Err(Error::General(_))
            ));
            return;
        };
        let client = pair.client.srtp_keying_material().unwrap();
        let server = pair.server.srtp_keying_material().unwrap();
        assert_eq!(client.profile(), profile);
        assert_eq!(client.as_bytes(), server.as_bytes());
        let (key, salt) = match profile {
            P::SRTP_AEAD_AES_256_GCM => (32, 12),
            P::SRTP_AEAD_AES_128_GCM => (16, 12),
            _ => (16, 14),
        };
        let len = 2 * (key + salt);
        let direct = pair
            .client
            .export_keying_material(vec![0; len], LABEL, None)
            .unwrap();
        assert_eq!(client.as_bytes(), direct);
        assert_eq!(
            server.as_bytes(),
            pair.server
                .export_keying_material(vec![0; len], LABEL, None)
                .unwrap()
        );
        assert_eq!(client.client_write_master_key(), &direct[..key]);
        assert_eq!(client.server_write_master_key(), &direct[key..2 * key]);
        assert_eq!(
            client.client_write_master_salt(),
            &direct[2 * key..2 * key + salt]
        );
        assert_eq!(client.server_write_master_salt(), &direct[2 * key + salt..]);
        // An empty context is not the absent one of RFC 5764 §4.2 in a
        // DTLS 1.2 exporter (RFC 5705 §4); in DTLS 1.3 they are the same.
        if pair.client.protocol_version() == Some(ProtocolVersion::DTLSv1_2) {
            let empty = pair
                .client
                .export_keying_material(vec![0; len], LABEL, Some(&[]))
                .unwrap();
            assert_ne!(client.as_bytes(), empty);
        }
    }

    #[test]
    fn srtp_negotiation_matrix() {
        let (client, server) = configs();
        let all = [
            P::SRTP_AEAD_AES_256_GCM,
            P::SRTP_AEAD_AES_128_GCM,
            P::SRTP_AES128_CM_HMAC_SHA1_80,
            P::SRTP_AES128_CM_HMAC_SHA1_32,
            P::SRTP_NULL_HMAC_SHA1_80,
            P::SRTP_NULL_HMAC_SHA1_32,
        ];
        for (versions, version) in versions() {
            for (client_srtp, server_srtp, expected) in [
                // Off on either side, or both.
                (None, None, None),
                (Some(srtp(&all)), None, None),
                (None, Some(srtp(&all)), None),
                // Nothing in common: the handshake goes on without SRTP.
                (
                    Some(srtp(&[P::SRTP_AEAD_AES_128_GCM])),
                    Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80])),
                    None,
                ),
                // The client's preference wins.
                (
                    Some(srtp(&[
                        P::SRTP_AES128_CM_HMAC_SHA1_32,
                        P::SRTP_AEAD_AES_128_GCM,
                    ])),
                    Some(srtp(&[
                        P::SRTP_AEAD_AES_128_GCM,
                        P::SRTP_AES128_CM_HMAC_SHA1_32,
                    ])),
                    Some(P::SRTP_AES128_CM_HMAC_SHA1_32),
                ),
                (
                    Some(srtp(&all)),
                    Some(srtp(&all)),
                    Some(P::SRTP_AEAD_AES_256_GCM),
                ),
                (
                    Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80])),
                    Some(srtp(&all)),
                    Some(P::SRTP_AES128_CM_HMAC_SHA1_80),
                ),
                (
                    Some(srtp(&[P::SRTP_AEAD_AES_128_GCM])),
                    Some(srtp(&all)),
                    Some(P::SRTP_AEAD_AES_128_GCM),
                ),
                (
                    Some(srtp(&[P::SRTP_NULL_HMAC_SHA1_32])),
                    Some(srtp(&[P::SRTP_NULL_HMAC_SHA1_32])),
                    Some(P::SRTP_NULL_HMAC_SHA1_32),
                ),
            ] {
                let mut pair = pair_with(
                    &client,
                    &server,
                    settings(versions, client_srtp),
                    settings(versions, server_srtp),
                );
                assert!(matches!(
                    pair.client.srtp_keying_material(),
                    Err(Error::HandshakeNotComplete)
                ));
                let mut sim = Sim::perfect();
                pair.handshake(&mut sim).unwrap();
                assert_eq!(pair.client.protocol_version(), Some(version));
                check_agreed(&pair, expected, None);
                // DTLS records still carry the application's data.
                pair.exchange(&mut sim, "beside SRTP");
            }
        }
    }

    #[test]
    fn srtp_mki_is_echoed_only_when_the_server_accepts_it() {
        let (client, server) = configs();
        let profile = [P::SRTP_AES128_CM_HMAC_SHA1_80];
        for (versions, _) in versions() {
            for (client_mki, accepted, expected) in [
                (&[][..], false, None),
                (&[][..], true, None),
                (&[7, 7, 7][..], false, None),
                (&[7, 7, 7][..], true, Some(&[7, 7, 7][..])),
                (&[0x42; 255][..], true, Some(&[0x42; 255][..])),
            ] {
                let mut pair = pair_with(
                    &client,
                    &server,
                    settings(versions, Some(srtp(&profile).with_mki(client_mki).unwrap())),
                    settings(versions, Some(srtp(&profile).with_mki_accepted(accepted))),
                );
                pair.handshake(&mut Sim::perfect()).unwrap();
                check_agreed(&pair, Some(profile[0]), expected);
            }
        }
    }

    #[test]
    fn srtp_survives_loss_and_a_dtls12_or_13_choice() {
        // Both versions allowed on both sides: DTLS 1.3 wins and answers in
        // EncryptedExtensions; a lossy network repeats every flight.
        let (client, server) = configs();
        #[cfg(feature = "tls12")]
        let both = dtls::Versions::V1_2And1_3;
        #[cfg(not(feature = "tls12"))]
        let both = dtls::Versions::V1_3;
        let mut pair = pair_with(
            &client,
            &server,
            settings(
                both,
                Some(srtp(&[
                    P::SRTP_AEAD_AES_128_GCM,
                    P::SRTP_AES128_CM_HMAC_SHA1_80,
                ])),
            ),
            settings(both, Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80]))),
        );
        let mut sim = Sim::new(
            Link::new(|n, _| if n < 2 { Fate::Drop } else { Fate::Deliver }),
            Link::new(|n, _| match n {
                0 => Fate::Drop,
                1 => Fate::Duplicate,
                2 => Fate::Hold,
                _ => Fate::Deliver,
            }),
        );
        pair.handshake(&mut sim).unwrap();
        assert_dtls13(&pair);
        check_agreed(&pair, Some(P::SRTP_AES128_CM_HMAC_SHA1_80), None);
    }

    #[test]
    fn srtp_is_negotiated_afresh_on_resumption() {
        // RFC 5764 keeps nothing of the extension with a session: each
        // handshake, resumed or not, negotiates it again.
        for (versions, _) in versions() {
            let (client, server) = configs();
            for (n, case) in [
                (
                    Some(srtp(&[P::SRTP_AEAD_AES_128_GCM])),
                    Some(srtp(&[P::SRTP_AEAD_AES_128_GCM])),
                    Some(P::SRTP_AEAD_AES_128_GCM),
                ),
                (
                    Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_32])),
                    Some(srtp(&[
                        P::SRTP_AEAD_AES_128_GCM,
                        P::SRTP_AES128_CM_HMAC_SHA1_32,
                    ])),
                    Some(P::SRTP_AES128_CM_HMAC_SHA1_32),
                ),
                (Some(srtp(&[P::SRTP_AEAD_AES_128_GCM])), None, None),
                (None, Some(srtp(&[P::SRTP_AEAD_AES_128_GCM])), None),
            ]
            .into_iter()
            .enumerate()
            {
                let (client_srtp, server_srtp, expected) = case;
                let mut pair = pair_with(
                    &client,
                    &server,
                    settings(versions, client_srtp),
                    settings(versions, server_srtp),
                );
                pair.handshake(&mut Sim::perfect()).unwrap();
                let resumed = pair.server.handshake_kind() == Some(HandshakeKind::Resumed);
                assert_eq!(resumed, n > 0, "{versions:?} {n}");
                check_agreed(&pair, expected, None);
            }
        }
    }

    // ------------------------------------------------- forged hello bytes

    /// Replaces the first `from` in `datagram` with `to`, of equal length.
    fn replace(datagram: &mut [u8], from: &[u8], to: &[u8]) -> bool {
        assert_eq!(from.len(), to.len());
        let Some(at) = datagram.windows(from.len()).position(|w| w == from) else {
            return false;
        };
        datagram[at..at + to.len()].copy_from_slice(to);
        true
    }

    /// Runs the handshake, letting `to_server` and `to_client` change each
    /// datagram on its way; stops at the first error.
    fn run_tampered(
        pair: &mut Pair,
        mut to_server: impl FnMut(&mut Vec<u8>),
        mut to_client: impl FnMut(&mut Vec<u8>),
    ) -> Result<(), Failure> {
        let now = Duration::from_secs(1000);
        for _ in 0..64 {
            let mut moved = false;
            let mut out = Vec::new();
            while pair.client.write_datagram(&mut out, now).unwrap() {
                to_server(&mut out);
                pair.server
                    .read_datagram(&mut out, now)
                    .map_err(Failure::Server)?;
                out.clear();
                moved = true;
            }
            while pair.server.write_datagram(&mut out, now).unwrap() {
                to_client(&mut out);
                pair.client
                    .read_datagram(&mut out, now)
                    .map_err(Failure::Client)?;
                out.clear();
                moved = true;
            }
            if !moved {
                return Ok(());
            }
        }
        Err(Failure::Stalled)
    }

    /// The client's answer to a forged server `use_srtp`; DTLS 1.2 only,
    /// where the ServerHello is in the clear.
    #[cfg(feature = "tls12")]
    #[test]
    fn a_client_refuses_a_forged_server_answer() {
        use browntls_core::PeerMisbehaved;

        let (client, server) = configs();
        let v12 = dtls::Versions::V1_2;
        for (client_mki, sent, forged, expected) in [
            // A profile the client did not offer.
            (
                &[][..],
                &[0, 0x0e, 0, 5, 0, 2, 0, 1, 0][..],
                &[0, 0x0e, 0, 5, 0, 2, 0, 2, 0][..],
                PeerMisbehaved::SelectedUnofferedSrtpProfile,
            ),
            // An MKI other than the client's.
            (
                &[1, 2][..],
                &[0, 0x0e, 0, 7, 0, 2, 0, 1, 2, 1, 2][..],
                &[0, 0x0e, 0, 7, 0, 2, 0, 1, 2, 1, 3][..],
                PeerMisbehaved::SrtpMkiMismatch,
            ),
        ] {
            let mut pair = pair_with(
                &client,
                &server,
                settings(
                    v12,
                    Some(
                        srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80])
                            .with_mki(client_mki)
                            .unwrap(),
                    ),
                ),
                settings(
                    v12,
                    Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80]).with_mki_accepted(true)),
                ),
            );
            let mut forged_once = false;
            let result = run_tampered(
                &mut pair,
                |_| {},
                |datagram| forged_once |= replace(datagram, sent, forged),
            );
            assert!(forged_once);
            match result {
                Err(Failure::Client(err)) => {
                    assert_eq!(err, Error::PeerMisbehaved(expected))
                }
                other => panic!("{other:?}"),
            }
            assert!(pair.client.srtp_protection_profile().is_none());
        }
    }

    /// Appends `extension` to the extensions of a DTLS 1.3 ServerHello in
    /// the first (plaintext) record of `datagram`, fixing every length;
    /// whether there was one (not a HelloRetryRequest).
    fn add_to_server_hello(datagram: &mut Vec<u8>, extension: &[u8]) -> bool {
        const HRR_RANDOM: [u8; 4] = [0xcf, 0x21, 0xad, 0x74];
        // Record header (13 bytes), then the handshake header (12).
        if datagram.len() < 13 + 12 + 35 || datagram[0] != 22 || datagram[13] != 2 {
            return false;
        }
        let body = 13 + 12;
        if datagram[body + 2..body + 6] == HRR_RANDOM {
            return false;
        }
        let session_id = usize::from(datagram[body + 34]);
        let ext_len_at = body + 35 + session_id + 3;
        let ext_len = u16::from_be_bytes([datagram[ext_len_at], datagram[ext_len_at + 1]]);
        let end = ext_len_at + 2 + usize::from(ext_len);
        datagram.splice(end..end, extension.iter().copied());
        let grow = |bytes: &mut [u8]| {
            let mut value = 0u32;
            for byte in bytes.iter() {
                value = value << 8 | u32::from(*byte);
            }
            value += extension.len() as u32;
            let len = bytes.len();
            bytes.copy_from_slice(&value.to_be_bytes()[4 - len..]);
        };
        grow(&mut datagram[ext_len_at..ext_len_at + 2]);
        // The record length, the message length and the fragment length.
        grow(&mut datagram[11..13]);
        grow(&mut datagram[14..17]);
        grow(&mut datagram[22..25]);
        true
    }

    /// RFC 9846 §4.2 (Table 1): `use_srtp` belongs in DTLS 1.3
    /// EncryptedExtensions, never in the ServerHello, even when offered.
    #[test]
    fn a_dtls13_client_refuses_use_srtp_in_the_server_hello() {
        use browntls_core::PeerMisbehaved;

        let (client, server) = configs();
        let v13 = dtls::Versions::V1_3;
        let offer = srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80]);
        let mut pair = Pair {
            client: dtls::ClientConnection::new_with_settings(
                client,
                server_name(),
                settings(v13, Some(offer.clone())),
            )
            .unwrap(),
            server: dtls::ServerConnection::new_without_cookie_exchange_with_settings(
                server,
                PEER,
                settings(v13, Some(offer)),
            )
            .unwrap(),
        };
        let mut added = false;
        let result = run_tampered(
            &mut pair,
            |_| {},
            |datagram| {
                if !added {
                    added = add_to_server_hello(datagram, &[0, 0x0e, 0, 5, 0, 2, 0, 1, 0]);
                }
            },
        );
        assert!(added);
        match result {
            Err(Failure::Client(err)) => assert_eq!(
                err,
                Error::PeerMisbehaved(PeerMisbehaved::UnexpectedCleartextExtension)
            ),
            other => panic!("{other:?}"),
        }
        assert!(pair.client.srtp_protection_profile().is_none());
        // The server hears illegal_parameter.
        let mut out = Vec::new();
        let now = Duration::from_secs(1000);
        assert!(pair.client.write_datagram(&mut out, now).unwrap());
        assert_eq!(
            pair.server.read_datagram(&mut out, now).unwrap_err(),
            Error::AlertReceived(browntls_core::AlertDescription::IllegalParameter)
        );
    }

    #[test]
    fn a_server_refuses_a_malformed_offer_with_decode_error() {
        let (client, server) = configs();
        for (versions, _) in versions() {
            let mut pair = pair_with(
                &client,
                &server,
                settings(versions, Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80]))),
                settings(versions, Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80]))),
            );
            // An odd profile list length.
            let result = run_tampered(
                &mut pair,
                |datagram| {
                    replace(
                        datagram,
                        &[0, 0x0e, 0, 5, 0, 2, 0, 1, 0],
                        &[0, 0x0e, 0, 5, 0, 3, 0, 1, 0],
                    );
                },
                |_| {},
            );
            match result {
                Err(Failure::Server(Error::InvalidMessage(_))) => {}
                other => panic!("{versions:?}: {other:?}"),
            }
            // The client hears decode_error.
            let mut out = Vec::new();
            let now = Duration::from_secs(1000);
            assert!(pair.server.write_datagram(&mut out, now).unwrap());
            assert_eq!(
                pair.client.read_datagram(&mut out, now).unwrap_err(),
                Error::AlertReceived(browntls_core::AlertDescription::DecodeError)
            );
        }
    }

    /// A server that has not enabled DTLS-SRTP ignores the extension, even
    /// malformed, as before.
    #[test]
    fn a_server_without_srtp_ignores_even_a_malformed_offer() {
        let (client, server) = configs();
        for (versions, _) in versions() {
            let mut pair = pair_with(
                &client,
                &server,
                settings(versions, Some(srtp(&[P::SRTP_AES128_CM_HMAC_SHA1_80]))),
                settings(versions, None),
            );
            let mut checked = 0;
            run_tampered(
                &mut pair,
                |datagram| {
                    checked += usize::from(replace(
                        datagram,
                        &[0, 0x0e, 0, 5, 0, 2, 0, 1, 0],
                        &[0, 0x0e, 0, 5, 0, 3, 0, 1, 0],
                    ));
                },
                |_| {},
            )
            .unwrap_or_else(|err| {
                // The forged ClientHello breaks the transcript, which the
                // Finished messages detect, but never the extension itself.
                assert!(
                    !matches!(err, Failure::Server(Error::InvalidMessage(_))),
                    "{versions:?}: {err:?}"
                );
            });
            assert!(checked > 0);
            assert!(pair.server.srtp_protection_profile().is_none());
        }
    }
}
