// Included inside dtls12_cases: DTLS 1.2 with the TLS 1.2 ECDHE AES-CBC
// suites, which use Encrypt-then-MAC only (RFC 7366) and, with a
// connection ID, the MAC input of RFC 9146 §5.2. The CBC suites exist in
// the native provider only; the RustCrypto target checks that it has none.
mod cbc_cases {
    use super::*;
    use browntls_core::client::{ClientSessionMemoryCache, Resumption};
    use browntls_core::server::NoServerSessionStorage;
    use browntls_core::{PeerIncompatible, SignatureAlgorithm, SupportedCipherSuite};

    const MTU: usize = 300;

    fn cbc_suites() -> Vec<SupportedCipherSuite> {
        provider()
            .cipher_suites
            .iter()
            .copied()
            .filter(|s| s.is_tls12_block_cipher())
            .collect()
    }

    fn chain_for(suite: SupportedCipherSuite) -> Chain {
        server_chain(
            if suite.usable_for_signature_algorithm(SignatureAlgorithm::ECDSA) {
                KeyType::EcdsaP256
            } else {
                KeyType::Rsa2048
            },
        )
    }

    /// TLS 1.2-only configurations whose provider has `suites` alone.
    fn configs(
        suites: &[SupportedCipherSuite],
        chain: &Chain,
        allow_mac_then_encrypt: bool,
    ) -> (ClientConfig, ServerConfig) {
        let mut provider = (*provider()).clone();
        provider.cipher_suites = suites.to_vec();
        let provider = Arc::new(provider);
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
            .with_no_client_auth();
        client.allow_mac_then_encrypt = allow_mac_then_encrypt;
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        server.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        server.allow_mac_then_encrypt = allow_mac_then_encrypt;
        (client, server)
    }

    fn settings(cid: Option<u8>) -> dtls::Settings {
        let settings = dtls::Settings::default().with_versions(dtls::Versions::V1_2);
        match cid {
            Some(len) => {
                settings.with_connection_ids(dtls::ConnectionIdPolicy::new(len, true).unwrap())
            }
            None => settings,
        }
    }

    fn pair_with(
        client: &Arc<ClientConfig>,
        server: &Arc<ServerConfig>,
        client_cid: Option<u8>,
        server_cid: Option<u8>,
    ) -> Pair {
        Pair {
            client: dtls::ClientConnection::new_with_settings(
                client.clone(),
                server_name(),
                settings(client_cid),
            )
            .unwrap(),
            server: dtls::ServerConnection::new_with_settings(
                server.clone(),
                PEER,
                settings(server_cid),
            )
            .unwrap(),
        }
    }

    fn assert_cbc(pair: &Pair, suite: SupportedCipherSuite, kind: HandshakeKind) {
        for common in [
            &**pair.client as &browntls_core::CommonState,
            &**pair.server,
        ] {
            assert_eq!(common.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
            assert_eq!(common.negotiated_cipher_suite(), Some(suite));
            assert_eq!(common.handshake_kind(), Some(kind));
        }
    }

    /// The MAC length of a CBC suite, from its name (RFC 5246, RFC 5289).
    fn mac_len(suite: SupportedCipherSuite) -> usize {
        let name = format!("{:?}", suite.suite());
        if name.ends_with("SHA384") {
            48
        } else if name.ends_with("SHA256") {
            32
        } else {
            20
        }
    }

    /// The offset of the length field in a DTLS 1.2 record header.
    fn length_at(cid_len: usize) -> usize {
        11 + cid_len
    }

    #[test]
    fn cbc_suites_are_native_only() {
        let count = cbc_suites().len();
        if prov::NAME == "rustcrypto" {
            // Nothing to negotiate: the provider has no block cipher suite,
            // so DTLS 1.2 stays AEAD-only there.
            assert_eq!(count, 0);
        } else {
            assert_eq!(count, 8);
        }
    }

    #[test]
    fn every_cbc_suite_with_and_without_connection_ids() {
        for suite in cbc_suites() {
            let chain = chain_for(suite);
            let (client, server) = configs(&[suite], &chain, false);
            let (client, server) = (Arc::new(client), Arc::new(server));
            for (client_cid, server_cid) in [
                (None, None),
                (Some(8), Some(16)),
                (Some(0), Some(8)),
                (Some(32), Some(0)),
            ] {
                let mut pair = pair_with(&client, &server, client_cid, server_cid);
                pair.client.set_mtu(MTU).unwrap();
                pair.server.set_mtu(MTU).unwrap();
                let mut sim = Sim::perfect();
                pair.handshake(&mut sim)
                    .unwrap_or_else(|e| panic!("{suite:?} {client_cid:?}: {e:?}"));
                assert_cbc(&pair, suite, HandshakeKind::Full);
                pair.exchange(&mut sim, "cbc");

                // RFC 7366 on the wire: IV, the content (and with a CID
                // its inner type) padded to a block, then the MAC.
                let cid_len = pair
                    .server
                    .local_connection_ids()
                    .next()
                    .map_or(0, <[u8]>::len);
                let content = [7u8; 12];
                let mut data = Vec::new();
                pair.client.send(&content, &mut data).unwrap();
                let inner = content.len() + usize::from(cid_len != 0);
                let body = 16 + (inner + 1).div_ceil(16) * 16 + mac_len(suite);
                assert_eq!(data.len(), 13 + cid_len + body, "{suite:?}");
                assert_eq!(data[0], if cid_len == 0 { 23 } else { 25 });

                // The largest application data fills the datagram size.
                let max = pair.client.max_application_data().unwrap();
                let mut data = Vec::new();
                pair.client.send(&vec![1; max], &mut data).unwrap();
                assert!(data.len() <= MTU && data.len() > MTU - 16, "{suite:?}");
                let received = pair.server.read_datagram(&mut data, sim.now).unwrap();
                assert_eq!(received.app_data().len(), 1);
                assert!(
                    pair.client
                        .send(&vec![1; max + 1], &mut Vec::new())
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn damaged_cbc_records_are_silently_discarded() {
        let Some(&suite) = cbc_suites().first() else {
            return;
        };
        let chain = chain_for(suite);
        let (client, server) = configs(&[suite], &chain, false);
        let (client, server) = (Arc::new(client), Arc::new(server));
        for cid in [None, Some(8)] {
            let mut pair = pair_with(&client, &server, cid, cid);
            let mut sim = Sim::perfect();
            pair.handshake(&mut sim).unwrap();
            let cid_len = usize::from(cid.unwrap_or(0));
            let mut record = Vec::new();
            pair.client.send(b"protected", &mut record).unwrap();
            let len_at = length_at(cid_len);
            let body = len_at + 2;
            let truncated = |cut: usize| {
                let mut short = record[..record.len() - cut].to_vec();
                let len = (short.len() - body) as u16;
                short[len_at..body].copy_from_slice(&len.to_be_bytes());
                short
            };
            let mut flipped = Vec::new();
            for at in [body, body + 16, record.len() - 1] {
                // IV (a different padding and content), ciphertext, MAC.
                let mut bad = record.clone();
                bad[at] ^= 1;
                flipped.push(bad);
            }
            for mut bad in flipped.into_iter().chain([truncated(1), truncated(16)]) {
                let received = pair.server.read_datagram(&mut bad, sim.now).unwrap();
                assert!(received.app_data().is_empty());
                assert!(received.authenticated_records().is_empty());
            }
            // The damaged copies did not take the record's number.
            let mut replay = record.clone();
            let received = pair.server.read_datagram(&mut record, sim.now).unwrap();
            assert_eq!(&record[received.app_data()[0].clone()], b"protected");
            let received = pair.server.read_datagram(&mut replay, sim.now).unwrap();
            assert!(received.app_data().is_empty());
            pair.exchange(&mut sim, "after damaged records");
        }
    }

    #[test]
    fn cbc_resumption_keeps_encrypt_then_mac() {
        let Some(&suite) = cbc_suites().first() else {
            return;
        };
        let chain = chain_for(suite);
        for tickets in [false, true] {
            let (mut client, mut server) = configs(&[suite], &chain, false);
            client.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(8)));
            server.enable_dtls12_resumption().unwrap();
            if tickets {
                server.dtls12_ticketer = prov::Ticketer::new().unwrap();
                server.session_storage = Arc::new(NoServerSessionStorage {});
            }
            let (client, server) = (Arc::new(client), Arc::new(server));
            for kind in [
                HandshakeKind::Full,
                HandshakeKind::Resumed,
                HandshakeKind::Resumed,
            ] {
                for cid in [None, Some(8)] {
                    let mut pair = pair_with(&client, &server, cid, cid);
                    let mut sim = Sim::perfect();
                    pair.handshake(&mut sim).unwrap();
                    let kind = if cid.is_some() && kind == HandshakeKind::Full {
                        HandshakeKind::Resumed
                    } else {
                        kind
                    };
                    assert_cbc(&pair, suite, kind);
                    pair.exchange(&mut sim, "resumed cbc");
                }
            }
        }
    }

    #[test]
    fn aead_suites_stay_preferred() {
        let suites = provider().cipher_suites.clone();
        let chain = server_chain(KeyType::EcdsaP256);
        // The client lists the CBC suites first; the server still picks
        // from its preferred tier.
        let mut reordered: Vec<SupportedCipherSuite> = cbc_suites();
        reordered.extend(suites.iter().filter(|s| !s.is_tls12_block_cipher()));
        let (_, server) = configs(&suites, &chain, false);
        let (client, _) = configs(&reordered, &chain, false);
        let mut pair = pair_with(&Arc::new(client), &Arc::new(server), None, None);
        pair.handshake(&mut Sim::perfect()).unwrap();
        let suite = pair.client.negotiated_cipher_suite().unwrap();
        assert!(!suite.is_tls12_block_cipher(), "{suite:?}");
    }

    /// Removes `ext` from the complete ClientHello (1) or ServerHello (2)
    /// in a datagram of plaintext DTLS 1.2 records, fixing every length.
    fn strip_extension(datagram: &mut Vec<u8>, msg_type: u8, ext: u16) -> bool {
        let mut record = 0;
        while record + 13 <= datagram.len() {
            let len = usize::from(u16::from_be_bytes([
                datagram[record + 11],
                datagram[record + 12],
            ]));
            let hs = record + 13;
            let header = |at: usize| {
                u32::from_be_bytes([0, datagram[at], datagram[at + 1], datagram[at + 2]]) as usize
            };
            if datagram[record] == 22
                && datagram[record + 3..record + 5] == [0, 0]
                && datagram[hs] == msg_type
                && header(hs + 6) == 0
                && header(hs + 1) == header(hs + 9)
            {
                let mut at = hs + 12 + 2 + 32;
                at += 1 + usize::from(datagram[at]);
                if msg_type == 1 {
                    at += 1 + usize::from(datagram[at]);
                    at += 2 + usize::from(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
                    at += 1 + usize::from(datagram[at]);
                } else {
                    at += 3;
                }
                let exts_len = at;
                let end =
                    at + 2 + usize::from(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
                at += 2;
                while at + 4 <= end {
                    let typ = u16::from_be_bytes([datagram[at], datagram[at + 1]]);
                    let size =
                        4 + usize::from(u16::from_be_bytes([datagram[at + 2], datagram[at + 3]]));
                    if typ == ext {
                        datagram.drain(at..at + size);
                        let shrink = |bytes: &mut [u8]| {
                            let mut value = [0u8; 4];
                            value[4 - bytes.len()..].copy_from_slice(bytes);
                            let new = (u32::from_be_bytes(value) as usize - size) as u32;
                            bytes.copy_from_slice(&new.to_be_bytes()[4 - bytes.len()..]);
                        };
                        shrink(&mut datagram[exts_len..exts_len + 2]);
                        shrink(&mut datagram[hs + 9..hs + 12]);
                        shrink(&mut datagram[hs + 1..hs + 4]);
                        shrink(&mut datagram[record + 11..record + 13]);
                        return true;
                    }
                    at += size;
                }
            }
            record = hs + len;
        }
        false
    }

    /// Runs a handshake whose ClientHellos (`msg_type` 1) or ServerHello
    /// (2) lose `encrypt_then_mac`, and returns the first failure.
    fn handshake_without_etm(pair: &mut Pair, msg_type: u8) -> Failure {
        const ENCRYPT_THEN_MAC: u16 = 22;
        let now = Duration::from_secs(1000);
        let mut stripped = 0;
        for _ in 0..16 {
            let mut out = Vec::new();
            while pair.client.write_datagram(&mut out, now).unwrap() {
                if msg_type == 1 && strip_extension(&mut out, 1, ENCRYPT_THEN_MAC) {
                    stripped += 1;
                }
                if let Err(e) = pair.server.read_datagram(&mut out, now) {
                    assert!(stripped > 0);
                    return Failure::Server(e);
                }
                out.clear();
            }
            while pair.server.write_datagram(&mut out, now).unwrap() {
                if msg_type == 2 && strip_extension(&mut out, 2, ENCRYPT_THEN_MAC) {
                    stripped += 1;
                }
                if let Err(e) = pair.client.read_datagram(&mut out, now) {
                    assert!(stripped > 0);
                    return Failure::Client(e);
                }
                out.clear();
            }
        }
        Failure::Stalled
    }

    #[test]
    fn cbc_without_encrypt_then_mac_is_refused_even_when_mac_then_encrypt_is_allowed() {
        let Some(&suite) = cbc_suites().first() else {
            return;
        };
        let chain = chain_for(suite);
        for allow_mac_then_encrypt in [false, true] {
            let (client, server) = configs(&[suite], &chain, allow_mac_then_encrypt);
            let (client, server) = (Arc::new(client), Arc::new(server));

            // A server never selects a CBC suite for a client without
            // encrypt_then_mac: nothing else is shared here.
            let mut pair = pair_with(&client, &server, None, None);
            match handshake_without_etm(&mut pair, 1) {
                Failure::Server(e) => assert_eq!(
                    e,
                    Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon)
                ),
                other => panic!("{other:?}"),
            }

            // A client refuses a CBC suite selected without it.
            let mut pair = pair_with(&client, &server, None, None);
            match handshake_without_etm(&mut pair, 2) {
                Failure::Client(e) => assert_eq!(
                    e,
                    Error::PeerIncompatible(PeerIncompatible::EncryptThenMacExtensionRequired)
                ),
                other => panic!("{other:?}"),
            }

            // Unmodified, the same configurations use Encrypt-then-MAC.
            let mut pair = pair_with(&client, &server, None, None);
            let mut sim = Sim::perfect();
            pair.handshake(&mut sim).unwrap();
            assert_cbc(&pair, suite, HandshakeKind::Full);
            pair.exchange(&mut sim, "encrypt-then-mac");
        }
    }
}
