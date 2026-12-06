// RFC 8701 GREASE over DTLS. A client with `enable_grease` puts reserved
// values in its ClientHello (cipher suites, extensions, groups, signature
// schemes, versions, PSK modes, a key share) and keeps them in the
// ClientHello that answers the server's cookie exchange (a DTLS 1.3
// HelloRetryRequest or a DTLS 1.2 HelloVerifyRequest); a DTLS 1.3 or DTLS
// 1.2 server ignores them. A server with `enable_grease` puts
// them in its DTLS 1.3 CertificateRequest and NewSessionTicket messages
// (§4.1), which a client ignores in turn.

use browntls_core::SignatureScheme;
use browntls_core::client::ResolvesClientCert;
use browntls_core::sign::CertifiedKey;

use super::*;
use common::grease_wire;

const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_COOKIE: u16 = 0x002c;
const EXT_KEY_SHARE: u16 = 0x0033;

fn u16_at(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

/// The two-byte entries of a list with a two-byte length.
fn u16_list(body: &[u8]) -> Vec<u16> {
    assert_eq!(usize::from(u16_at(body, 0)), body.len() - 2);
    (1..body.len() / 2).map(|i| u16_at(body, 2 * i)).collect()
}

fn is_grease(v: u16) -> bool {
    grease_wire::is_grease(v)
}

/// Checks the GREASE values of a ClientHello body: a GREASE suite first,
/// an empty GREASE extension first and a non-empty one later, a GREASE
/// group, scheme, version, PSK mode and one-byte key share.
fn assert_greased(body: &[u8]) {
    let suites = client_hello_suites(body);
    assert!(is_grease(suites[0]));
    assert!(suites[1..].iter().all(|s| !is_grease(*s)));

    let mut exts = client_hello_extensions(body);
    // The DTLS 1.3 cookie goes first in the second ClientHello.
    if exts[0].0 == EXT_COOKIE {
        exts.remove(0);
    }
    assert!(is_grease(exts[0].0) && exts[0].1.is_empty());
    let others: Vec<_> = exts[1..].iter().filter(|e| is_grease(e.0)).collect();
    assert_eq!(others.len(), 1);
    assert_ne!(others[0].0, exts[0].0);
    assert!(!others[0].1.is_empty());

    let groups = u16_list(find(&exts, EXT_SUPPORTED_GROUPS).unwrap());
    assert!(is_grease(groups[0]));
    let schemes = u16_list(find(&exts, EXT_SIGNATURE_ALGORITHMS).unwrap());
    assert!(is_grease(schemes[0]));
    let versions = find(&exts, EXT_SUPPORTED_VERSIONS).unwrap();
    assert!(is_grease(u16_at(versions, 1)));
    // The real versions are DTLS's.
    let real: Vec<u16> = (1..versions.len() / 2)
        .map(|i| u16_at(versions, 1 + 2 * i))
        .collect();
    assert!(real.contains(&0xfefc), "{real:x?}");
    // A DTLS 1.2 retry leaves the TLS 1.3 PSK extensions out.
    if let Some(modes) = find(&exts, EXT_PSK_KEY_EXCHANGE_MODES) {
        assert!(
            modes[1] >= 0x0b && (modes[1] - 0x0b).is_multiple_of(0x1f),
            "{:#x}",
            modes[1]
        );
    }
    // A GREASE key share, if any, is the GREASE group of supported_groups,
    // first, with one byte. (A first ClientHello that leaves its shares out
    // to fit one datagram, RFC 9147 §5.1, has none; the one answering a
    // HelloRetryRequest has the requested share alone.)
    let shares = find(&exts, EXT_KEY_SHARE).unwrap();
    let mut at = 2;
    while at < shares.len() {
        let (group, len) = (u16_at(shares, at), usize::from(u16_at(shares, at + 2)));
        if is_grease(group) {
            assert_eq!((at, group, len), (2, groups[0], 1));
        }
        at += 4 + len;
    }
}

fn grease_client(chain: &Chain) -> Arc<ClientConfig> {
    let mut config = client_config(chain);
    config.enable_grease = true;
    Arc::new(config)
}

#[test]
fn dtls13_client_grease_survives_the_cookie_retry_and_resumption() {
    let chain = server_chain(KeyType::EcdsaP256);
    let cc = grease_client(&chain);
    let sc = Arc::new(dtls_server_config(&chain));
    for resuming in [false, true] {
        let wire = Wire::default();
        let mut sim = wire.sim();
        let mut pair = Pair::new(&cc, &sc);
        pair.handshake(&mut sim).unwrap();
        assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_3);
        assert_eq!(
            pair.client.handshake_kind(),
            Some(match resuming {
                false => HandshakeKind::FullWithHelloRetryRequest,
                true => HandshakeKind::Resumed,
            })
        );
        let messages = wire.client_messages();
        let hellos = bodies_of(&messages, 1);
        assert_eq!(hellos.len(), 2, "the server always asks for a cookie");
        for hello in &hellos {
            assert_greased(hello);
        }
        // The second ClientHello keeps the first one's values (RFC 9846
        // §4.2.2).
        assert_eq!(
            client_hello_suites(hellos[0]),
            client_hello_suites(hellos[1])
        );
        let (first, second) = (
            client_hello_extensions(hellos[0]),
            client_hello_extensions(hellos[1]),
        );
        assert!(find(&first, EXT_COOKIE).is_none());
        assert_eq!(second[0].0, EXT_COOKIE);
        assert_eq!(first[0].0, second[1].0);
        for typ in [
            EXT_SUPPORTED_GROUPS,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_SUPPORTED_VERSIONS,
        ] {
            assert_eq!(find(&first, typ), find(&second, typ));
        }
        pair.exchange(&mut sim, &format!("resuming {resuming}"));
    }
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_server_ignores_client_grease() {
    let chain = server_chain(KeyType::EcdsaP256);
    let cc = grease_client(&chain);
    let sc = Arc::new(dtls_server_config(&chain));
    let wire = Wire::default();
    let mut sim = wire.sim();
    let mut pair = Pair {
        client: dtls::ClientConnection::new_with_versions(
            cc,
            server_name(),
            dtls::Versions::V1_2And1_3,
        )
        .unwrap(),
        server: dtls::ServerConnection::new_with_versions(sc, PEER, dtls::Versions::V1_2).unwrap(),
    };
    pair.handshake(&mut sim).unwrap();
    assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_2);
    let messages = wire.client_messages();
    let hellos = bodies_of(&messages, 1);
    assert_eq!(hellos.len(), 2);
    for hello in &hellos {
        assert_greased(hello);
    }
    // The DTLS 1.2 cookie exchange: the second hello returns the cookie
    // in an otherwise unchanged hello, GREASE values included (RFC 6347
    // §4.2.1 only requires the version, random, session ID, suites and
    // compression to stay); only the TLS 1.3 PSK modes go, as a TLS 1.3
    // PSK would.
    assert!(client_hello_cookie(hellos[0]).is_empty());
    assert!(!client_hello_cookie(hellos[1]).is_empty());
    assert_eq!(
        client_hello_suites(hellos[0]),
        client_hello_suites(hellos[1])
    );
    let mut first = client_hello_extensions(hellos[0]);
    first.retain(|(typ, _)| *typ != EXT_PSK_KEY_EXCHANGE_MODES);
    assert_eq!(first, client_hello_extensions(hellos[1]));
    pair.exchange(&mut sim, "dtls12");
}

/// A client certificate resolver that records the signature schemes of
/// every CertificateRequest it answers.
#[derive(Debug)]
struct RecordingResolver {
    key: Arc<CertifiedKey>,
    seen: std::sync::Mutex<Vec<Vec<u16>>>,
}

impl ResolvesClientCert for RecordingResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.seen
            .lock()
            .unwrap()
            .push(sigschemes.iter().map(|s| u16::from(*s)).collect());
        Some(self.key.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[test]
fn dtls13_server_grease_reaches_the_client_and_is_ignored() {
    let chain = server_chain(KeyType::EcdsaP256);
    let auth = client_chain(KeyType::EcdsaP256);
    for grease in [false, true] {
        let resolver = Arc::new(RecordingResolver {
            key: Arc::new(
                CertifiedKey::from_der(auth.cert_chain(), auth.private_key(), &provider()).unwrap(),
            ),
            seen: Default::default(),
        });
        let mut cc = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
            .with_client_cert_resolver(resolver.clone());
        cc.enable_post_handshake_auth = true;
        let cc = Arc::new(cc);
        let mut sc = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&auth, true))
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        sc.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        sc.ticketer = prov::Ticketer::new().unwrap();
        sc.send_tls13_tickets = 2;
        sc.enable_grease = grease;
        let sc = Arc::new(sc);

        // The handshake's CertificateRequest and the tickets after it.
        let mut sim = Sim::perfect();
        let mut pair = Pair::new(&cc, &sc);
        pair.handshake(&mut sim).unwrap();
        assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_3);
        assert_eq!(
            pair.server.peer_certificates().unwrap(),
            auth.cert_chain().as_slice()
        );
        assert_eq!(pair.client.tls13_tickets_received(), 2);
        pair.exchange(&mut sim, "handshake");

        // A post-handshake CertificateRequest (RFC 9147 §5.8.4).
        pair.server.request_client_auth().unwrap();
        pair.run(&mut sim, settled).unwrap();
        assert_eq!(pair.client.post_handshake_auth_responses(), 1);
        pair.exchange(&mut sim, "post-handshake");

        // The schemes of both requests as the client read them: a GREASE
        // scheme first only when the server greases (RFC 8701 §4.1).
        let seen = resolver.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        for schemes in &seen {
            assert_eq!(is_grease(schemes[0]), grease, "{schemes:x?}");
            assert!(schemes[1..].iter().all(|s| !is_grease(*s)));
        }
        drop(seen);

        // The tickets, GREASE extensions and all, resume.
        let mut sim = Sim::perfect();
        let mut pair = Pair::new(&cc, &sc);
        pair.handshake(&mut sim).unwrap();
        assert_eq!(pair.client.handshake_kind(), Some(HandshakeKind::Resumed));
        pair.exchange(&mut sim, "resumed");
    }
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_retry_leaves_the_tls13_psk_offer_out() {
    use browntls_core::crypto::hash::HashAlgorithm;
    use browntls_core::psk::ExternalPsk;

    const EXT_PRE_SHARED_KEY: u16 = 0x0029;
    // A client offering both versions and an external PSK, whose TLS 1.3
    // binders cover the first ClientHello only, meets a DTLS 1.2 server.
    let chain = server_chain(KeyType::EcdsaP256);
    let mut cc = client_config(&chain);
    cc.external_psks = vec![Arc::new(
        ExternalPsk::new(b"epsk".to_vec(), vec![0x42; 32], HashAlgorithm::SHA256).unwrap(),
    )];
    let sc = Arc::new(dtls_server_config(&chain));
    let wire = Wire::default();
    let mut sim = wire.sim();
    let mut pair = Pair {
        client: dtls::ClientConnection::new_with_versions(
            Arc::new(cc),
            server_name(),
            dtls::Versions::V1_2And1_3,
        )
        .unwrap(),
        server: dtls::ServerConnection::new_with_versions(sc, PEER, dtls::Versions::V1_2).unwrap(),
    };
    pair.handshake(&mut sim).unwrap();
    assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_2);
    let first = wire.first_client_hello();
    assert_eq!(types(&first).last(), Some(&EXT_PRE_SHARED_KEY));
    assert!(find(&first, EXT_PSK_KEY_EXCHANGE_MODES).is_some());
    let mut expected = first;
    expected.retain(|(typ, _)| ![EXT_PRE_SHARED_KEY, EXT_PSK_KEY_EXCHANGE_MODES].contains(typ));
    assert_eq!(wire.client_hello(), expected);
    pair.exchange(&mut sim, "dtls12 after a PSK offer");
}
