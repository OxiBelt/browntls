use super::*;
use crate::error::InvalidMessage;

fn read(bytes: &[u8]) -> Result<UseSrtpData, InvalidMessage> {
    UseSrtpData::read(&mut Reader::init(bytes))
}

#[test]
fn use_srtp_data_round_trips() {
    // RFC 5764 §4.1.1: profiles<2..2^16-1>, srtp_mki<0..255>.
    let data = UseSrtpData {
        profiles: alloc::vec![
            SrtpProtectionProfile::SRTP_AEAD_AES_128_GCM,
            SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_80,
        ],
        mki: alloc::vec![0xaa, 0xbb],
    };
    let bytes = data.get_encoding();
    assert_eq!(bytes, [0, 4, 0, 7, 0, 1, 2, 0xaa, 0xbb]);
    assert_eq!(read(&bytes).unwrap(), data);

    let empty_mki = [0, 2, 0, 2, 0];
    let back = read(&empty_mki).unwrap();
    assert_eq!(
        back.profiles,
        [SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_32]
    );
    assert!(back.mki.is_empty());
    assert_eq!(back.get_encoding(), empty_mki);

    // A profile this library does not know reads back as such.
    let unknown = read(&[0, 2, 0xff, 0x01, 0]).unwrap();
    assert_eq!(unknown.profiles, [SrtpProtectionProfile::Unknown(0xff01)]);

    // The longest MKI.
    let mut long = alloc::vec![0, 2, 0, 1, 255];
    long.extend_from_slice(&[7; 255]);
    assert_eq!(read(&long).unwrap().mki.len(), 255);
}

#[test]
fn malformed_use_srtp_data_is_refused() {
    for bytes in [
        &[][..],
        // Empty profile list.
        &[0, 0, 0],
        // Odd profile list length.
        &[0, 3, 0, 1, 0, 0],
        &[0, 1, 0, 0],
        // List longer than the body.
        &[0, 4, 0, 1],
        // MKI missing or truncated.
        &[0, 2, 0, 1],
        &[0, 2, 0, 1, 2, 0xaa],
        // Trailing byte.
        &[0, 2, 0, 1, 0, 0],
        &[0, 2, 0, 1, 1, 0xaa, 0xbb],
    ] {
        assert!(read(bytes).is_err(), "{bytes:?}");
    }
    assert_eq!(
        read(&[0, 0, 0]),
        Err(InvalidMessage::IllegalEmptyList("SRTPProtectionProfiles"))
    );
    assert_eq!(
        read(&[0, 2, 0, 1, 0, 0]),
        Err(InvalidMessage::TrailingData("UseSRTPData"))
    );
}

#[test]
fn profile_lengths_follow_the_registry() {
    use SrtpProtectionProfile as P;
    for (profile, code, lengths) in [
        (P::SRTP_AES128_CM_HMAC_SHA1_80, 1, Some((16, 14))),
        (P::SRTP_AES128_CM_HMAC_SHA1_32, 2, Some((16, 14))),
        (P::SRTP_NULL_HMAC_SHA1_80, 5, Some((16, 14))),
        (P::SRTP_NULL_HMAC_SHA1_32, 6, Some((16, 14))),
        (P::SRTP_AEAD_AES_128_GCM, 7, Some((16, 12))),
        (P::SRTP_AEAD_AES_256_GCM, 8, Some((32, 12))),
        (P::Unknown(3), 3, None),
    ] {
        assert_eq!(u16::from(profile), code);
        assert_eq!(P::from(code), profile);
        assert_eq!(profile.master_lengths(), lengths);
    }
}

#[test]
fn settings_are_checked() {
    use SrtpProtectionProfile as P;
    assert!(SrtpSettings::new(&[]).is_err());
    assert!(SrtpSettings::new(&[P::Unknown(3)]).is_err());
    assert!(
        SrtpSettings::new(&[
            P::SRTP_AES128_CM_HMAC_SHA1_80,
            P::SRTP_AES128_CM_HMAC_SHA1_80
        ])
        .is_err()
    );
    let all = [
        P::SRTP_AEAD_AES_256_GCM,
        P::SRTP_AEAD_AES_128_GCM,
        P::SRTP_AES128_CM_HMAC_SHA1_80,
        P::SRTP_AES128_CM_HMAC_SHA1_32,
        P::SRTP_NULL_HMAC_SHA1_80,
        P::SRTP_NULL_HMAC_SHA1_32,
    ];
    let settings = SrtpSettings::new(&all).unwrap();
    assert_eq!(settings.profiles, all);
    assert!(settings.mki.is_empty());
    assert!(!settings.mki_accepted);
    let settings = settings.with_mki(&[1; 255]).unwrap();
    assert_eq!(settings.mki.len(), 255);
    assert!(settings.clone().with_mki(&[1; 256]).is_err());
    assert!(settings.with_mki_accepted(true).mki_accepted);
}

#[test]
fn keying_material_splits_in_rfc_order() {
    for (profile, key, salt) in [
        (SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_80, 16, 14),
        (SrtpProtectionProfile::SRTP_AEAD_AES_256_GCM, 32, 12),
    ] {
        let keys = SrtpKeyingMaterial::new(profile, |out| {
            for (i, b) in out.iter_mut().enumerate() {
                *b = i as u8;
            }
            Ok(())
        })
        .unwrap();
        let all: Vec<u8> = (0..2 * (key + salt) as u8).collect();
        assert_eq!(keys.as_bytes(), all);
        assert_eq!(keys.profile(), profile);
        assert_eq!(keys.client_write_master_key(), &all[..key]);
        assert_eq!(keys.server_write_master_key(), &all[key..2 * key]);
        assert_eq!(
            keys.client_write_master_salt(),
            &all[2 * key..2 * key + salt]
        );
        assert_eq!(keys.server_write_master_salt(), &all[2 * key + salt..]);
        // Debug output never shows the keys.
        let debug = alloc::format!("{keys:?}");
        assert!(debug.contains("SrtpKeyingMaterial"));
        assert!(!debug.contains("material"));
    }
    assert!(SrtpKeyingMaterial::new(SrtpProtectionProfile::Unknown(9), |_| Ok(())).is_err());
    assert_eq!(
        SrtpKeyingMaterial::new(SrtpProtectionProfile::SRTP_AEAD_AES_128_GCM, |_| {
            Err(Error::HandshakeNotComplete)
        })
        .unwrap_err(),
        Error::HandshakeNotComplete
    );
}

mod negotiation {
    use alloc::boxed::Box;

    use super::super::super::state::Dtls;
    use super::*;
    use crate::common_state::Side;
    use crate::enums::AlertDescription;

    use SrtpProtectionProfile as P;

    /// The error of an unsolicited DTLS 1.2 answer.
    const SH: PeerMisbehaved = PeerMisbehaved::UnsolicitedServerHelloExtension;

    fn common(side: Side, srtp: Option<SrtpSettings>) -> CommonState {
        let mut settings = Settings::default();
        if let Some(srtp) = srtp {
            settings = settings.with_srtp(srtp);
        }
        let mut common = CommonState::new(side);
        common.dtls = Some(Box::new(Dtls::new(side, settings)));
        common
    }

    fn body(profiles: &[u16], mki: &[u8]) -> Payload<'static> {
        let mut out = Vec::new();
        out.extend_from_slice(&((2 * profiles.len()) as u16).to_be_bytes());
        for p in profiles {
            out.extend_from_slice(&p.to_be_bytes());
        }
        out.push(mki.len() as u8);
        out.extend_from_slice(mki);
        Payload::new(out)
    }

    fn negotiated(common: &CommonState) -> Option<Negotiated> {
        common.dtls.as_ref().unwrap().srtp.clone()
    }

    fn alert(common: &CommonState) -> Option<AlertDescription> {
        common
            .dtls
            .as_ref()
            .unwrap()
            .alerts
            .front()
            .map(|(_, desc)| *desc)
    }

    fn settings(profiles: &[P]) -> SrtpSettings {
        SrtpSettings::new(profiles).unwrap()
    }

    #[test]
    fn client_offers_only_on_dtls_with_settings() {
        assert!(client_offer(&CommonState::new(Side::Client)).is_none());
        assert!(client_offer(&common(Side::Client, None)).is_none());
        let srtp = settings(&[P::SRTP_AEAD_AES_128_GCM, P::SRTP_AES128_CM_HMAC_SHA1_80])
            .with_mki(&[9, 8])
            .unwrap();
        let offer = client_offer(&common(Side::Client, Some(srtp))).unwrap();
        assert_eq!(offer.bytes(), body(&[7, 1], &[9, 8]).bytes());
    }

    #[test]
    fn server_selects_the_clients_first_shared_profile() {
        for (server, client, expected) in [
            // The client's order wins over the server's.
            (
                &[P::SRTP_AES128_CM_HMAC_SHA1_80, P::SRTP_AEAD_AES_128_GCM][..],
                &[7u16, 1][..],
                Some(P::SRTP_AEAD_AES_128_GCM),
            ),
            // Unknown values are skipped.
            (
                &[P::SRTP_AES128_CM_HMAC_SHA1_32],
                &[0xff00, 2],
                Some(P::SRTP_AES128_CM_HMAC_SHA1_32),
            ),
            // Nothing in common: no answer, no alert.
            (&[P::SRTP_AEAD_AES_256_GCM], &[1, 2, 7], None),
            // A NULL profile only when the server lists it.
            (&[P::SRTP_AES128_CM_HMAC_SHA1_80], &[5], None),
            (
                &[P::SRTP_NULL_HMAC_SHA1_80],
                &[5],
                Some(P::SRTP_NULL_HMAC_SHA1_80),
            ),
        ] {
            let mut common = common(Side::Server, Some(settings(server)));
            server_select(&mut common, Some(&body(client, &[]))).unwrap();
            assert_eq!(negotiated(&common).map(|n| n.profile), expected);
            assert_eq!(alert(&common), None);
            match expected {
                Some(p) => assert_eq!(
                    server_answer(&common).unwrap().bytes(),
                    body(&[p.into()], &[]).bytes()
                ),
                None => assert!(server_answer(&common).is_none()),
            }
        }
    }

    #[test]
    fn server_echoes_the_mki_only_when_accepted() {
        for (accepted, answer) in [(false, &[][..]), (true, &[1, 2, 3][..])] {
            let srtp = settings(&[P::SRTP_AES128_CM_HMAC_SHA1_80]).with_mki_accepted(accepted);
            let mut common = common(Side::Server, Some(srtp));
            server_select(&mut common, Some(&body(&[1], &[1, 2, 3]))).unwrap();
            assert_eq!(negotiated(&common).unwrap().mki, answer);
            assert_eq!(
                server_answer(&common).unwrap().bytes(),
                body(&[1], answer).bytes()
            );
        }
    }

    #[test]
    fn a_server_without_settings_ignores_the_offer_even_malformed() {
        let malformed = Payload::new(alloc::vec![0, 3, 0]);
        for mut common in [CommonState::new(Side::Server), common(Side::Server, None)] {
            server_select(&mut common, Some(&malformed)).unwrap();
            server_select(&mut common, Some(&body(&[1], &[]))).unwrap();
            assert!(server_answer(&common).is_none());
            assert!(!common.sent_fatal_alert);
        }
        let mut common = common(Side::Server, Some(settings(&[P::SRTP_AEAD_AES_128_GCM])));
        server_select(&mut common, None).unwrap();
        assert!(server_answer(&common).is_none());
    }

    #[test]
    fn a_malformed_offer_is_a_decode_error() {
        for bytes in [
            &[0, 3, 0, 1, 0, 0][..],
            &[0, 0, 0],
            &[0, 2, 0, 1],
            &[0, 2, 0, 1, 0, 9],
        ] {
            let mut common = common(Side::Server, Some(settings(&[P::SRTP_AEAD_AES_128_GCM])));
            let err = server_select(&mut common, Some(&Payload::new(bytes.to_vec()))).unwrap_err();
            assert!(matches!(err, Error::InvalidMessage(_)), "{bytes:?}");
            assert_eq!(alert(&common), Some(AlertDescription::DecodeError));
            assert!(negotiated(&common).is_none());
        }
    }

    #[test]
    fn client_accepts_a_valid_answer() {
        let srtp = settings(&[P::SRTP_AEAD_AES_128_GCM, P::SRTP_AES128_CM_HMAC_SHA1_80])
            .with_mki(&[4, 2])
            .unwrap();
        for (answer, mki) in [
            (body(&[1], &[]), Vec::new()),
            (body(&[7], &[4, 2]), alloc::vec![4, 2]),
        ] {
            let mut common = common(Side::Client, Some(srtp.clone()));
            client_check(&mut common, Some(&answer), SH).unwrap();
            let got = negotiated(&common).unwrap();
            assert_eq!(got.mki, mki);
            assert!(!common.sent_fatal_alert);
        }
        // No answer: nothing negotiated, the handshake goes on.
        let mut common = common(Side::Client, Some(srtp));
        client_check(&mut common, None, SH).unwrap();
        assert!(negotiated(&common).is_none());
    }

    #[test]
    fn client_refuses_a_bad_answer() {
        let srtp = settings(&[P::SRTP_AES128_CM_HMAC_SHA1_80, P::SRTP_AEAD_AES_128_GCM])
            .with_mki(&[4, 2])
            .unwrap();
        for (answer, desc, error) in [
            // A profile we did not offer, or more than one.
            (
                body(&[2], &[]),
                AlertDescription::IllegalParameter,
                Some(PeerMisbehaved::SelectedUnofferedSrtpProfile),
            ),
            (
                body(&[1, 7], &[]),
                AlertDescription::IllegalParameter,
                Some(PeerMisbehaved::SelectedUnofferedSrtpProfile),
            ),
            (
                body(&[0xff00], &[]),
                AlertDescription::IllegalParameter,
                Some(PeerMisbehaved::SelectedUnofferedSrtpProfile),
            ),
            // An MKI other than ours.
            (
                body(&[1], &[4]),
                AlertDescription::IllegalParameter,
                Some(PeerMisbehaved::SrtpMkiMismatch),
            ),
            (
                body(&[1], &[4, 2, 0]),
                AlertDescription::IllegalParameter,
                Some(PeerMisbehaved::SrtpMkiMismatch),
            ),
            // Malformed.
            (
                Payload::new(alloc::vec![0, 1, 0, 0]),
                AlertDescription::DecodeError,
                None,
            ),
            (
                Payload::new(alloc::vec![0, 0, 0]),
                AlertDescription::DecodeError,
                None,
            ),
        ] {
            let mut common = common(Side::Client, Some(srtp.clone()));
            let err = client_check(&mut common, Some(&answer), SH).unwrap_err();
            assert_eq!(alert(&common), Some(desc), "{answer:?}");
            match error {
                Some(expected) => assert_eq!(err, Error::PeerMisbehaved(expected)),
                None => assert!(matches!(err, Error::InvalidMessage(_))),
            }
            assert!(negotiated(&common).is_none());
        }
        // Without an MKI of ours, any MKI in the answer is refused.
        let mut common = common(
            Side::Client,
            Some(settings(&[P::SRTP_AES128_CM_HMAC_SHA1_80])),
        );
        assert_eq!(
            client_check(&mut common, Some(&body(&[1], &[1])), SH).unwrap_err(),
            Error::PeerMisbehaved(PeerMisbehaved::SrtpMkiMismatch)
        );
    }

    #[test]
    fn an_unsolicited_answer_is_refused() {
        // With the error of the message that carried it.
        for unsolicited in [SH, PeerMisbehaved::UnsolicitedEncryptedExtension] {
            for mut common in [CommonState::new(Side::Client), common(Side::Client, None)] {
                let answer = body(&[1], &[]);
                let err = client_check(&mut common, Some(&answer), unsolicited.clone());
                assert_eq!(err.unwrap_err(), Error::PeerMisbehaved(unsolicited.clone()));
                assert!(common.sent_fatal_alert);
            }
        }
        // With nothing to check, nothing happens on any connection.
        let mut stream = CommonState::new(Side::Client);
        client_check(&mut stream, None, SH).unwrap();
    }
}
