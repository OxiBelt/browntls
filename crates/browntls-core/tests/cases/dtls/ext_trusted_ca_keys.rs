// RFC 6066 §6 `trusted_ca_keys` over DTLS. The client lists the roots it
// trusts in any ClientHello that offers (D)TLS 1.2; a DTLS 1.2 server whose
// resolver follows the list serves the matching chain and acknowledges with
// the empty extension. DTLS 1.3, like TLS 1.3, never acknowledges.

use browntls_core::server::{
    ClientHello, ResolvesServerCert, ResolvesServerCertUsingTrustedCaKeys,
};
use browntls_core::sign::{CertifiedKey, SingleCertAndKey};
use browntls_core::{RootCertStore, TrustedAuthority};

use super::*;

/// The `trusted_ca_keys` extension code point (RFC 6066 §6).
const EXT: u16 = 3;

fn certified_key(chain: &Chain) -> Arc<CertifiedKey> {
    Arc::new(CertifiedKey::from_der(chain.cert_chain(), chain.private_key(), &provider()).unwrap())
}

/// Chains A and B registered with the resolver by their root, F its
/// fallback.
struct Setup {
    a: Chain,
    b: Chain,
    f: Chain,
}

impl Setup {
    fn new() -> Self {
        Self {
            a: server_chain(KeyType::EcdsaP256),
            b: server_chain(KeyType::EcdsaP256),
            f: server_chain(KeyType::EcdsaP256),
        }
    }

    /// A client verifying against the three roots, listing `list`.
    fn client(&self, list: Option<Vec<TrustedAuthority>>) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        for chain in [&self.a, &self.b, &self.f] {
            roots.add(chain.ca.clone()).unwrap();
        }
        let verifier = browntls_core::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        )
        .build()
        .unwrap();
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.trusted_ca_keys = list;
        Arc::new(config)
    }

    /// A DTLS server whose resolver follows the client's list.
    fn server(&self) -> Arc<ServerConfig> {
        let fallback = Arc::new(SingleCertAndKey::from(certified_key(&self.f)));
        let mut resolver = ResolvesServerCertUsingTrustedCaKeys::new(fallback);
        resolver
            .add_for_root(&self.a.ca, prov::sha1, certified_key(&self.a))
            .unwrap();
        resolver
            .add_for_root(&self.b.ca, prov::sha1, certified_key(&self.b))
            .unwrap();
        server_with(Arc::new(resolver))
    }
}

fn server_with(resolver: Arc<dyn ResolvesServerCert>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    Arc::new(config)
}

/// The `trusted_ca_keys` body listing `ids` (RFC 6066 §6).
fn encoded(ids: &[TrustedAuthority]) -> Vec<u8> {
    let mut body = Vec::new();
    for id in ids {
        match id {
            TrustedAuthority::CertSha1Hash(hash) => {
                body.push(3);
                body.extend(hash);
            }
            other => panic!("{other:?}"),
        }
    }
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// Runs a handshake under `versions`; returns the pair and the wire.
fn handshake(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
    versions: dtls::Versions,
) -> (Pair, Wire, Sim) {
    let wire = Wire::default();
    let mut sim = wire.sim();
    let mut pair = pair_with(client, server, versions);
    pair.handshake(&mut sim).unwrap();
    (pair, wire, sim)
}

fn served(pair: &Pair) -> browntls_core::pki_types::CertificateDer<'static> {
    pair.client.peer_certificates().unwrap()[0].clone()
}

#[test]
fn dtls12_server_serves_the_listed_chain_and_acknowledges() {
    let s = Setup::new();
    let sc = s.server();
    for (chain, other) in [(&s.a, &s.b), (&s.b, &s.a)] {
        let list = vec![TrustedAuthority::cert_sha1_hash(&chain.ca, prov::sha1)];
        let (mut pair, wire, mut sim) =
            handshake(&s.client(Some(list.clone())), &sc, dtls::Versions::V1_2);
        assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_2);
        assert_eq!(find(&wire.client_hello(), EXT), Some(&encoded(&list)[..]));
        assert_eq!(find(&wire.server_hello(), EXT), Some(&[][..]));
        assert!(pair.client.trusted_ca_keys_acknowledged());
        assert_eq!(served(&pair), chain.end_entity);
        assert_ne!(served(&pair), other.end_entity);
        pair.exchange(&mut sim, "trusted_ca_keys");
    }
}

#[test]
fn dtls12_unknown_or_missing_list_gets_the_fallback_unacknowledged() {
    let s = Setup::new();
    let sc = s.server();
    for list in [
        None,
        Some(vec![TrustedAuthority::CertSha1Hash([0; 20])]),
        Some(vec![TrustedAuthority::cert_sha1_hash(&s.f.ca, prov::sha1)]),
    ] {
        let (mut pair, wire, mut sim) =
            handshake(&s.client(list.clone()), &sc, dtls::Versions::V1_2);
        assert_eq!(
            find(&wire.client_hello(), EXT).is_some(),
            list.is_some(),
            "{list:?}"
        );
        assert!(find(&wire.server_hello(), EXT).is_none(), "{list:?}");
        assert!(!pair.client.trusted_ca_keys_acknowledged());
        assert_eq!(served(&pair), s.f.end_entity, "{list:?}");
        pair.exchange(&mut sim, "fallback");
    }
}

/// A resolver that records the lists it saw and acknowledges each.
#[derive(Debug)]
struct Recording {
    key: Arc<CertifiedKey>,
    seen: std::sync::Mutex<Vec<Option<Vec<TrustedAuthority>>>>,
}

impl ResolvesServerCert for Recording {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.seen
            .lock()
            .unwrap()
            .push(hello.trusted_ca_keys().map(<[_]>::to_vec));
        hello.acknowledge_trusted_ca_keys();
        Some(self.key.clone())
    }
}

/// A resolver acknowledging every list, serving F.
fn acknowledging(s: &Setup) -> Arc<Recording> {
    Arc::new(Recording {
        key: certified_key(&s.f),
        seen: Default::default(),
    })
}

#[test]
fn dtls13_only_client_lists_nothing() {
    let s = Setup::new();
    let list = vec![TrustedAuthority::cert_sha1_hash(&s.f.ca, prov::sha1)];
    let resolver = acknowledging(&s);
    // A DTLS 1.3-only ClientHello offers no DTLS 1.2, so no list.
    let (mut pair, wire, mut sim) = handshake(
        &s.client(Some(list)),
        &server_with(resolver.clone()),
        dtls::Versions::V1_3,
    );
    assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_3);
    assert!(find(&wire.first_client_hello(), EXT).is_none());
    assert!(!pair.client.trusted_ca_keys_acknowledged());
    assert!(resolver.seen.lock().unwrap().iter().all(Option::is_none));
    pair.exchange(&mut sim, "dtls13 only");
}

#[test]
fn dtls13_never_acknowledges() {
    let s = Setup::new();
    let list = vec![TrustedAuthority::cert_sha1_hash(&s.f.ca, prov::sha1)];
    let resolver = acknowledging(&s);
    // A ClientHello offering both versions lists the roots, and so does
    // the one after the HelloRetryRequest (RFC 9846 §4.2.2: it repeats the
    // first). A server choosing DTLS 1.3 has nowhere to acknowledge, even
    // when its resolver tries.
    let (mut pair, wire, mut sim) = handshake(
        &s.client(Some(list.clone())),
        &server_with(resolver.clone()),
        dtls::Versions::V1_2And1_3,
    );
    assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_3);
    assert_eq!(
        find(&wire.first_client_hello(), EXT),
        Some(&encoded(&list)[..])
    );
    assert_eq!(find(&wire.client_hello(), EXT), Some(&encoded(&list)[..]));
    assert!(find(&wire.server_hello(), EXT).is_none());
    assert!(!pair.client.trusted_ca_keys_acknowledged());
    assert_eq!(served(&pair), s.f.end_entity);
    let seen = resolver.seen.lock().unwrap();
    assert!(seen.iter().all(|seen| seen.as_ref() == Some(&list)));
    pair.exchange(&mut sim, "both versions");
}
