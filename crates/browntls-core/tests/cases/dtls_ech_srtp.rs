// DTLS-SRTP (RFC 5764) with Encrypted Client Hello (RFC 9849) over DTLS
// 1.3, native provider only; included after `cases/dtls_ech.rs`, whose
// certificates and keys it uses. The outer ClientHello is a copy of the
// inner one, so it carries `use_srtp` (profiles and MKI) in the clear,
// whether or not the inner hello refers to it with
// `ech_outer_extensions`; whichever hello the server answers, SRTP is
// negotiated from it.

mod ech_srtp_cases {
    use super::*;
    use browntls_core::dtls::{SrtpProtectionProfile as P, SrtpSettings};

    const MKI: &[u8] = b"ech-mki";

    fn settings() -> dtls::Settings {
        let srtp = SrtpSettings::new(&[P::SRTP_AEAD_AES_256_GCM, P::SRTP_AES128_CM_HMAC_SHA1_80])
            .unwrap()
            .with_mki(MKI)
            .unwrap()
            .with_mki_accepted(true);
        dtls::Settings::default()
            .with_versions(dtls::Versions::V1_3)
            .with_srtp(srtp)
    }

    /// The client's `use_srtp` extension as it appears on the wire.
    fn offer() -> Vec<u8> {
        let len = (2 + 4 + 1 + MKI.len()) as u8;
        let mut offer = vec![0x00, 0x0e, 0x00, len, 0x00, 0x04, 0x00, 0x08, 0x00, 0x01];
        offer.push(MKI.len() as u8);
        offer.extend_from_slice(MKI);
        offer
    }

    fn pair(client: Arc<ClientConfig>, name: &str, server: Arc<ServerConfig>) -> Pair {
        let name = ServerName::try_from(name.to_owned()).unwrap();
        Pair {
            client: dtls::ClientConnection::new_with_settings(client, name, settings()).unwrap(),
            server: dtls::ServerConnection::new_with_settings(server, PEER, settings()).unwrap(),
        }
    }

    /// The first ClientHello, which must show the offer in the clear, then
    /// the rest of the handshake.
    fn run(pair: &mut Pair, sim: &mut Sim) -> Result<(), Failure> {
        let mut first = client_datagrams(&mut pair.client, sim.now);
        assert!(
            first
                .iter()
                .any(|d| d.windows(offer().len()).any(|w| w == offer())),
            "use_srtp is visible in the outer ClientHello"
        );
        for datagram in &mut first {
            pair.server.read_datagram(datagram, sim.now).unwrap();
        }
        pair.handshake(sim)
    }

    /// Both sides negotiated AEAD_256 with the MKI and derived the same
    /// keys, equal to the exporter's.
    fn assert_srtp(pair: &Pair) {
        for (profile, mki) in [
            (
                pair.client.srtp_protection_profile(),
                pair.client.srtp_mki(),
            ),
            (
                pair.server.srtp_protection_profile(),
                pair.server.srtp_mki(),
            ),
        ] {
            assert_eq!(profile, Some(P::SRTP_AEAD_AES_256_GCM));
            assert_eq!(mki, Some(MKI));
        }
        let keys = pair.client.srtp_keying_material().unwrap();
        let server_keys = pair.server.srtp_keying_material().unwrap();
        assert_eq!(keys.as_bytes(), server_keys.as_bytes());
        let mut direct = [0; 2 * (32 + 12)];
        pair.client
            .export_keying_material(&mut direct, b"EXTRACTOR-dtls_srtp", None)
            .unwrap();
        assert_eq!(keys.as_bytes(), direct);
    }

    #[test]
    fn srtp_is_negotiated_in_an_accepted_ech_handshake() {
        let certs = EchCerts::new();
        let keys = ech_keys(41);
        let mut pair = pair(
            certs.client(ech_enable(&keys)),
            ECH_SECRET,
            certs.server(&keys),
        );
        let mut sim = Sim::perfect();
        run(&mut pair, &mut sim).unwrap();
        assert_ech_accepted(&pair);
        assert_srtp(&pair);
        pair.exchange(&mut sim, "ech srtp");
    }

    #[test]
    fn srtp_is_negotiated_in_a_grease_ech_handshake() {
        let certs = EchCerts::new();
        let keys = ech_keys(42);
        let mut pair = pair(certs.client(ech_grease()), ECH_PUBLIC, certs.server(&keys));
        let mut sim = Sim::perfect();
        run(&mut pair, &mut sim).unwrap();
        assert_eq!(pair.client.ech_status(), EchStatus::Grease);
        assert_eq!(pair.server.ech_status(), EchStatus::Rejected);
        assert_srtp(&pair);
        pair.exchange(&mut sim, "grease srtp");
    }

    /// A rejected offer: the server answers the outer hello, so it selects
    /// SRTP from the outer offer; the client then fails with the retry
    /// configurations, as without SRTP.
    #[test]
    fn a_rejected_ech_offer_answers_the_outer_srtp_offer() {
        let certs = EchCerts::new();
        let keys = ech_keys(43);
        let stale = ech_keys(44);
        let mut pair = pair(
            certs.client(ech_enable(&stale)),
            ECH_SECRET,
            certs.server(&keys),
        );
        let mut sim = Sim::perfect();
        match run(&mut pair, &mut sim) {
            Err(Failure::Client(Error::RejectedEch(_))) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(pair.server.ech_status(), EchStatus::Rejected);
        assert_eq!(pair.server.server_name(), Some(ECH_PUBLIC));
        assert_eq!(
            pair.server.srtp_protection_profile(),
            Some(P::SRTP_AEAD_AES_256_GCM)
        );
        assert_eq!(
            pair.client.srtp_protection_profile(),
            Some(P::SRTP_AEAD_AES_256_GCM)
        );
    }
}
