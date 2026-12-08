// RFC 9258 imported external PSKs over DTLS 1.3. An imported identity
// names its target protocol (§5.1): a DTLS client imports for DTLS 1.3
// (0xfefc), and a DTLS server takes no identity imported for TLS 1.3, so
// that one external PSK yields different keys for the two protocols. The
// importer is TLS 1.3's: DTLS 1.2 has no use for it.

use browntls_core::crypto::hash::HashAlgorithm;
use browntls_core::psk::{ExternalPsk, ImportedIdentity, ResolvesExternalPsk};
use browntls_core::{PeerIncompatible, version};

use super::*;

/// The `pre_shared_key` extension code point (RFC 9846 §4.3.11).
const EXT_PRE_SHARED_KEY: u16 = 0x0029;

fn psk(identity: &[u8], hash: HashAlgorithm) -> ExternalPsk {
    ExternalPsk::new(identity.to_vec(), vec![0x42; 32], hash).unwrap()
}

fn imported(identity: &[u8], hash: HashAlgorithm, context: &[u8]) -> ExternalPsk {
    psk(identity, hash).imported(context.to_vec()).unwrap()
}

/// A DTLS 1.3 client offering `psks`, trusting `chain` should the server
/// use a certificate instead.
fn client(chain: &Chain, psks: Vec<ExternalPsk>) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    config.external_psks = psks.into_iter().map(Arc::new).collect();
    Arc::new(config)
}

/// A server without a certificate that resolves identities with
/// `resolver`.
fn psk_only_server(resolver: Arc<dyn ResolvesExternalPsk>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_external_psks_only(resolver);
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    Arc::new(config)
}

fn keys(psks: Vec<ExternalPsk>) -> Arc<dyn ResolvesExternalPsk> {
    Arc::new(psks.into_iter().map(Arc::new).collect::<Vec<_>>())
}

/// A resolver that records the identities it is asked for.
#[derive(Debug, Default)]
struct Recording {
    keys: Vec<Arc<ExternalPsk>>,
    asked: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl ResolvesExternalPsk for Recording {
    fn resolve(&self, identity: &[u8]) -> Option<Arc<ExternalPsk>> {
        self.asked.lock().unwrap().push(identity.to_vec());
        self.keys.iter().find(|k| k.identity() == identity).cloned()
    }
}

/// The identities of a `pre_shared_key` extension body (RFC 9846
/// §4.3.11).
fn identities(body: &[u8]) -> Vec<Vec<u8>> {
    let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut at = 2;
    let mut out = Vec::new();
    while at < 2 + len {
        let id_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
        out.push(body[at + 2..at + 2 + id_len].to_vec());
        // The identity, then its obfuscated_ticket_age.
        at += 2 + id_len + 4;
    }
    out
}

#[test]
fn imported_psk_handshake_for_each_hash() {
    let chain = server_chain(KeyType::EcdsaP256);
    for hash in [HashAlgorithm::SHA256, HashAlgorithm::SHA384] {
        let cc = client(&chain, vec![imported(b"epsk", hash, b"app ctx")]);
        let sc = psk_only_server(keys(vec![imported(b"epsk", hash, b"app ctx")]));
        let wire = Wire::default();
        let mut sim = wire.sim();
        let mut pair = Pair::new(&cc, &sc);
        pair.handshake(&mut sim).unwrap();
        assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_3);
        assert_eq!(pair.client.external_psk_identity(), Some(&b"epsk"[..]));
        assert_eq!(pair.server.external_psk_identity(), Some(&b"epsk"[..]));
        assert!(pair.client.peer_certificates().is_none());

        // RFC 9258 §5.1: on the wire, an ImportedIdentity for DTLS 1.3 per
        // hash of the client's suites (SHA-384 first). After the
        // HelloRetryRequest browntls keeps only the one for the chosen
        // suite's hash (RFC 9846 §4.2.2 allows dropping the others).
        let retried = identities(find(&wire.client_hello(), EXT_PRE_SHARED_KEY).unwrap());
        assert_eq!(retried.len(), 1);
        let offered = identities(find(&wire.first_client_hello(), EXT_PRE_SHARED_KEY).unwrap());
        assert!(offered.contains(&retried[0]));
        let decoded: Vec<_> = offered
            .iter()
            .map(|id| ImportedIdentity::decode(id).unwrap())
            .collect();
        assert_eq!(
            decoded.iter().map(|id| id.target_kdf).collect::<Vec<_>>(),
            [ImportedIdentity::HKDF_SHA384, ImportedIdentity::HKDF_SHA256]
        );
        for id in &decoded {
            assert_eq!(id.external_identity, b"epsk");
            assert_eq!(id.context, b"app ctx");
            assert_eq!(id.target_protocol, ProtocolVersion::DTLSv1_3);
        }
        pair.exchange(&mut sim, &format!("{hash:?}"));
    }
}

#[test]
fn the_context_must_match() {
    let chain = server_chain(KeyType::EcdsaP256);
    let cc = client(
        &chain,
        vec![imported(b"epsk", HashAlgorithm::SHA256, b"one")],
    );
    let sc = psk_only_server(keys(vec![imported(b"epsk", HashAlgorithm::SHA256, b"two")]));
    let mut pair = Pair::new(&cc, &sc);
    match pair.handshake(&mut Sim::perfect()) {
        Err(Failure::Server(Error::PeerIncompatible(
            PeerIncompatible::NoUsablePskForServerWithoutCertificate,
        ))) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn imported_and_direct_uses_do_not_mix() {
    let chain = server_chain(KeyType::EcdsaP256);
    for (offered, accepted) in [
        (
            psk(b"epsk", HashAlgorithm::SHA256),
            imported(b"epsk", HashAlgorithm::SHA256, b""),
        ),
        (
            imported(b"epsk", HashAlgorithm::SHA256, b""),
            psk(b"epsk", HashAlgorithm::SHA256),
        ),
    ] {
        let cc = client(&chain, vec![offered]);
        let sc = psk_only_server(keys(vec![accepted]));
        let mut pair = Pair::new(&cc, &sc);
        assert!(pair.handshake(&mut Sim::perfect()).is_err());
    }
}

#[test]
fn an_identity_imported_for_tls13_is_not_taken_over_dtls() {
    let chain = server_chain(KeyType::EcdsaP256);
    let key = || imported(b"epsk", HashAlgorithm::SHA256, b"ctx");
    let cc = client(&chain, vec![key()]);
    let resolver = Arc::new(Recording {
        keys: vec![Arc::new(key())],
        asked: Default::default(),
    });
    let sc = psk_only_server(resolver.clone());
    let now = Duration::from_secs(1);
    let mut client = dtls::ClientConnection::new(cc, server_name()).unwrap();
    let mut server = dtls::ServerConnection::new_without_cookie_exchange(sc, PEER).unwrap();
    // The same identities as a TLS 1.3 client would send them: only the
    // target protocol differs (the binders, made with the DTLS keys, then
    // fail too, but the server must not get that far).
    let forms: Vec<_> = [ImportedIdentity::HKDF_SHA256, ImportedIdentity::HKDF_SHA384]
        .into_iter()
        .map(|target_kdf| {
            let mut id = ImportedIdentity {
                external_identity: b"epsk".to_vec(),
                context: b"ctx".to_vec(),
                target_protocol: ProtocolVersion::DTLSv1_3,
                target_kdf,
            };
            let dtls_form = id.encode();
            id.target_protocol = ProtocolVersion::TLSv1_3;
            (dtls_form, id.encode())
        })
        .collect();
    let mut result = Ok(());
    // The server may answer the first ClientHello with a HelloRetryRequest
    // (for another key share) before it looks at the PSKs: patch the
    // second one, which then spans two datagrams, too.
    for _ in 0..2 {
        let mut patched = 0;
        for datagram in &mut client_datagrams(&mut client, now) {
            for (dtls_form, tls_form) in &forms {
                while let Some(at) = datagram
                    .windows(dtls_form.len())
                    .position(|window| window == &dtls_form[..])
                {
                    datagram[at..at + tls_form.len()].copy_from_slice(tls_form);
                    patched += 1;
                }
            }
            result = result.and_then(|()| server.read_datagram(datagram, now).map(|_| ()));
        }
        assert!(patched >= 1);
        if result.is_err() {
            break;
        }
        let mut out = Vec::new();
        while server.write_datagram(&mut out, now).unwrap() {
            client.read_datagram(&mut out, now).unwrap();
            out.clear();
        }
    }
    assert_eq!(
        result,
        Err(Error::PeerIncompatible(
            PeerIncompatible::NoUsablePskForServerWithoutCertificate
        ))
    );
    // The resolver was asked for each identity as a whole (a direct
    // external PSK could have it), never for the external identity inside:
    // the target protocol refused the import first.
    let asked = resolver.asked.lock().unwrap();
    assert!(!asked.is_empty());
    assert!(
        asked
            .iter()
            .all(|id| forms.iter().any(|(_, tls_form)| id == tls_form))
    );
}

/// A DTLS 1.3 server answers every first ClientHello with a cookie
/// HelloRetryRequest, whose suite suits the first PSK it knows; so it
/// checks that PSK's binder first, and refuses an unknown identity then
/// too (with the same alert, `decrypt_error`: `external_psk.rs`): both end
/// before the cookie exchange, while a client with the key gets it.
#[test]
fn unknown_identities_look_like_wrong_keys() {
    let chain = server_chain(KeyType::EcdsaP256);
    let sc = psk_only_server(keys(vec![psk(b"epsk", HashAlgorithm::SHA256)]));
    let outcome = |offered: ExternalPsk| {
        let mut pair = Pair::new(&client(&chain, vec![offered]), &sc);
        let result = pair.handshake(&mut Sim::perfect());
        (
            result.map_err(|e| format!("{e:?}")),
            pair.client.handshake_kind(),
        )
    };
    let wrong_key = ExternalPsk::new(b"epsk".to_vec(), vec![7; 32], HashAlgorithm::SHA256).unwrap();
    assert_eq!(
        outcome(psk(b"stranger", HashAlgorithm::SHA256)),
        (
            Err("Server(PeerIncompatible(NoUsablePskForServerWithoutCertificate))".into()),
            None
        )
    );
    assert_eq!(
        outcome(wrong_key),
        (Err("Server(PeerMisbehaved(IncorrectBinder))".into()), None)
    );
    let (result, kind) = outcome(psk(b"epsk", HashAlgorithm::SHA256));
    assert!(result.is_ok());
    assert_eq!(kind, Some(HandshakeKind::FullWithHelloRetryRequest));
}
