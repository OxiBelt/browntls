//! TLS 1.2 pre-shared keys (RFC 4279, RFC 5487, RFC 5489, RFC 6655, RFC
//! 7905, RFC 8442):
//! [`Tls12Psk`] construction and accessors, and handshakes over the PSK
//! cipher suites between a client and a server in the same process.
//!
//! Checked properties: `new` accepts exactly the documented identity and
//! key lengths; the accessors return what was set; a handshake succeeds
//! exactly when both sides hold the same key, the key may be used for the
//! server name and is long enough for the suite (RFC 8442 §5 for AES-256,
//! no bound for ChaCha20-Poly1305), and it then
//! reports the identity on both sides and no certificate; otherwise both
//! sides fail with an error, not a panic, and the client is told
//! `unknown_psk_identity` only when the server reveals unknown identities
//! (otherwise every refused key fails as a wrong one, `bad_record_mac`).

use std::sync::Arc;

use browntls_core::crypto::native;
use browntls_core::pki_types::{DnsName, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use browntls_core::psk::{ResolvesServerTls12Psk, Tls12Psk};
use browntls_core::{
    AlertDescription, ClientConfig, ClientConnection, Error, ProtocolVersion, ServerConfig,
    ServerConnection, SupportedCipherSuite, version,
};

use super::{dns_name, pki, pump, stretch};
use crate::input::{Input, put_short_field};

/// A resolver that also sends an identity hint, which clients ignore.
#[derive(Debug)]
struct Hinting(Vec<Arc<Tls12Psk>>, Vec<u8>);

impl ResolvesServerTls12Psk for Hinting {
    fn resolve(&self, identity: &[u8]) -> Option<Arc<Tls12Psk>> {
        self.0.resolve(identity)
    }

    fn identity_hint(&self) -> Option<&[u8]> {
        Some(&self.1)
    }
}

/// `Tls12Psk::new` with fuzzed lengths: the identity 0 to 65536 bytes, the
/// key around both bounds.
pub(super) fn construct(input: &mut Input) {
    let identity = match input.choose(3) {
        0 => Vec::new(),
        1 => stretch(input.short_field(), 65_534 + usize::from(input.byte() % 4)),
        _ => input.short_field().to_vec(),
    };
    let key_len = match input.choose(3) {
        0 => 14 + usize::from(input.byte() % 12),
        1 => 1022 + usize::from(input.byte() % 4),
        _ => usize::from(input.u16()) % 1100,
    };
    let key = stretch(input.short_field(), key_len);
    let valid = (1..=65_535).contains(&identity.len())
        && (Tls12Psk::MIN_KEY_LEN..=Tls12Psk::MAX_KEY_LEN).contains(&key_len);
    match Tls12Psk::new(identity.clone(), key) {
        Ok(psk) => {
            assert!(valid, "accepted {} / {key_len}", identity.len());
            assert_eq!(psk.identity(), &identity[..]);
            assert!(psk.server_name().is_none());
            let name = dns_name(input);
            let psk = psk.with_server_name(name.clone());
            assert_eq!(psk.server_name(), Some(&name));
            assert!(!format!("{psk:?}").contains("key:"));
        }
        Err(_) => assert!(!valid, "refused {} / {key_len}", identity.len()),
    }
}

/// How the client's key differs from the server's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Deviation {
    Same,
    Key,
    Identity,
    /// The server's key is restricted to another server name.
    ServerName,
}

/// One handshake over the PSK suites: the key, the suite (one or all), the
/// client's deviation, and the server's configuration.
pub(super) fn handshake(input: &mut Input) {
    let mut identity = input.short_field().to_vec();
    if identity.is_empty() {
        identity = b"psk".to_vec();
    }
    let key_len = Tls12Psk::MIN_KEY_LEN + usize::from(input.byte() % 40);
    let key = stretch(input.short_field(), key_len);
    let suites: Vec<SupportedCipherSuite> = match input.choose(2) {
        0 => native::TLS12_PSK_CIPHER_SUITES.to_vec(),
        _ => vec![*input.pick(native::TLS12_PSK_CIPHER_SUITES)],
    };
    let deviation = match input.choose(4) {
        0 => Deviation::Same,
        1 => Deviation::Key,
        2 => Deviation::Identity,
        _ => Deviation::ServerName,
    };
    let with_cert = input.bool();
    let hint = input.bool().then(|| input.short_field().to_vec());
    let reveal = input.bool();

    let server_key = Tls12Psk::new(identity.clone(), key.clone()).expect("a valid key");
    let server_key = match deviation {
        Deviation::ServerName => server_key.with_server_name(
            DnsName::try_from("elsewhere.example")
                .expect("a DNS name")
                .to_owned(),
        ),
        _ => server_key,
    };
    let mut client_identity = identity.clone();
    let mut client_key = key.clone();
    match deviation {
        Deviation::Key => client_key[0] ^= 1,
        Deviation::Identity => client_identity.push(b'x'),
        _ => {}
    }
    let client_key = Tls12Psk::new(client_identity, client_key).expect("a valid key");
    let strong = suites
        .iter()
        .any(|s| !format!("{:?}", s.suite()).contains("AES_256") || key_len >= 24);
    // (ChaCha20-Poly1305 suites have no "AES_256" in their names, and take
    // any accepted key: RFC 7905 sets no bound.)

    let mut provider = crate::native_provider();
    provider.cipher_suites = suites.clone();
    let provider = Arc::new(provider);
    let mut client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS12])
        .expect("TLS 1.2")
        .with_root_certificates(pki().roots.clone())
        .with_no_client_auth();
    client_config.tls12_psks = vec![Arc::new(client_key)];
    let keys = vec![Arc::new(server_key)];
    let resolver: Arc<dyn ResolvesServerTls12Psk> = match hint {
        Some(hint) => Arc::new(Hinting(keys, hint)),
        None => Arc::new(keys),
    };
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS12])
        .expect("TLS 1.2")
        .with_no_client_auth();
    let server_config = if with_cert {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki().key.clone()));
        let mut config = builder
            .with_single_cert(pki().chain.clone(), key)
            .expect("certificate");
        config.tls12_psks = Some(resolver);
        config
    } else {
        builder.with_tls12_psks_only(resolver)
    };
    let mut server_config = server_config;
    server_config.reveal_unknown_psk_identities = reveal;

    let name = ServerName::try_from("localhost").expect("a name");
    let Ok(mut client) = ClientConnection::new(Arc::new(client_config), name) else {
        return;
    };
    let mut server = ServerConnection::new(Arc::new(server_config)).expect("server");
    let (client_res, server_res) = pump(&mut client, &mut server);
    if deviation == Deviation::Same && strong {
        client_res.expect("client handshake");
        server_res.expect("server handshake");
        assert!(!client.is_handshaking() && !server.is_handshaking());
        for side in [&*client as &browntls_core::CommonState, &*server] {
            assert_eq!(side.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(side.external_psk_identity(), Some(&identity[..]));
            assert!(side.peer_certificates().is_none());
            let suite = side.negotiated_cipher_suite().expect("a suite").suite();
            let plain = format!("{suite:?}").starts_with("TLS_PSK_");
            assert_eq!(suite.lacks_forward_secrecy(), plain);
        }
    } else {
        assert!(client_res.is_err() || server_res.is_err(), "{deviation:?}");
        assert!(client.external_psk_identity().is_none());
        assert!(server.external_psk_identity().is_none());
        // RFC 4279 §2: hidden, every refused key fails as a wrong one does;
        // revealed, an unknown identity is named as such.
        let client_alert = match &client_res {
            Err(Error::AlertReceived(alert)) => Some(*alert),
            _ => None,
        };
        if strong && deviation != Deviation::Same {
            let expected = match (reveal, deviation) {
                (true, Deviation::Identity | Deviation::ServerName) => {
                    AlertDescription::UnknownPSKIdentity
                }
                _ => AlertDescription::BadRecordMac,
            };
            assert_eq!(client_alert, Some(expected), "{deviation:?} {reveal}");
        }
        if !reveal {
            assert!(
                !matches!(
                    client_alert,
                    Some(
                        AlertDescription::UnknownPSKIdentity
                            | AlertDescription::InsufficientSecurity
                    )
                ),
                "{client_alert:?}"
            );
        }
    }
}

/// Seeds: valid and invalid keys, then a handshake per deviation with and
/// without a certificate and a hint, and each suite pinned with a 128-bit
/// and a 192-bit key.
pub(super) fn seeds(op: u8) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // construct: a valid key, a short key, an empty identity
    let mut seed = vec![op, 0, 2];
    put_short_field(&mut seed, b"tls12-id");
    seed.extend_from_slice(&[2, 0, 32]);
    put_short_field(&mut seed, b"a key");
    seed.push(0);
    seed.extend_from_slice(&[op, 0, 2]);
    put_short_field(&mut seed, b"id");
    seed.extend_from_slice(&[0, 0]);
    put_short_field(&mut seed, b"short");
    seed.extend_from_slice(&[op, 0, 0, 2, 0, 16]);
    put_short_field(&mut seed, b"k");
    seeds.push(seed);
    // handshakes
    for deviation in 0..4u8 {
        for with_cert in 0..2u8 {
            for reveal in 0..2u8 {
                let mut seed = vec![op, 1];
                put_short_field(&mut seed, b"client-1");
                seed.push(16);
                put_short_field(&mut seed, b"tls 1.2 psk bytes");
                seed.extend_from_slice(&[0, deviation, with_cert, deviation & 1]);
                if deviation & 1 == 1 {
                    put_short_field(&mut seed, b"hint");
                }
                seed.push(reveal);
                seeds.push(seed);
            }
        }
    }
    let suites = u8::try_from(native::TLS12_PSK_CIPHER_SUITES.len()).expect("few suites");
    for suite in 0..2 * suites {
        let mut seed = vec![op, 1];
        put_short_field(&mut seed, b"pinned");
        seed.push(suite % 2 * 8);
        put_short_field(&mut seed, b"k");
        seed.extend_from_slice(&[1, suite / 2, 0, 0, 0]);
        seeds.push(seed);
    }
    seeds
}
