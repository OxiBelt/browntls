// RFC 7250 raw public keys over DTLS 1.3 and DTLS 1.2: the
// `server_certificate_type` and `client_certificate_type` extensions, a
// bare SubjectPublicKeyInfo in the Certificate message, and the refusals
// when one side insists on a type the other cannot use. In DTLS 1.3 the
// server answers in EncryptedExtensions, in DTLS 1.2 in the ServerHello.

use browntls_core::pki_types::CertificateDer;
use browntls_core::{AlertDescription, CertificateError, PeerIncompatible};

use super::*;

const EXT_CLIENT_CERTIFICATE_TYPE: u16 = 19;
const EXT_SERVER_CERTIFICATE_TYPE: u16 = 20;
/// `RawPublicKey` in the TLS Certificate Types registry.
const RAW_PUBLIC_KEY: u8 = 2;

/// A DTLS server presenting a raw public key, optionally demanding one.
fn rpk_server(chain: &Chain, client: Option<&Chain>) -> Arc<ServerConfig> {
    let builder = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap();
    let builder = match client {
        Some(client) => {
            builder.with_client_cert_verifier(PinnedClientVerifier::raw_public_key(client))
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(RawKeyResolver::new(chain));
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    Arc::new(config)
}

/// A client expecting `chain`'s raw public key, optionally presenting one.
fn rpk_client(chain: &Chain, client: Option<&Chain>) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::raw_public_key(chain));
    Arc::new(match client {
        Some(client) => builder.with_client_cert_resolver(RawKeyResolver::new(client)),
        None => builder.with_no_client_auth(),
    })
}

/// The versions under test, with the version each negotiates.
fn versions() -> Vec<(dtls::Versions, ProtocolVersion)> {
    let mut out = vec![(dtls::Versions::V1_3, ProtocolVersion::DTLSv1_3)];
    if cfg!(feature = "tls12") {
        out.push((dtls::Versions::V1_2, ProtocolVersion::DTLSv1_2));
    }
    out
}

fn spki(chain: &Chain) -> [CertificateDer<'static>; 1] {
    [CertificateDer::from(chain.end_entity_spki.clone())]
}

#[test]
fn server_raw_public_key_every_key_type() {
    for (versions, version) in versions() {
        for &key_type in KeyType::SIGNING {
            let chain = server_chain(key_type);
            let wire = Wire::default();
            let mut sim = wire.sim();
            let mut pair = pair_with(
                &rpk_client(&chain, None),
                &rpk_server(&chain, None),
                versions,
            );
            pair.handshake(&mut sim)
                .unwrap_or_else(|e| panic!("{version:?} {key_type:?}: {e:?}"));
            assert_eq!(negotiated(&pair), version);
            // The client offers raw public keys only.
            assert_eq!(
                find(&wire.client_hello(), EXT_SERVER_CERTIFICATE_TYPE),
                Some(&[1, RAW_PUBLIC_KEY][..])
            );
            let answer =
                find(&wire.server_hello(), EXT_SERVER_CERTIFICATE_TYPE).map(<[u8]>::to_vec);
            if version == ProtocolVersion::DTLSv1_2 {
                assert_eq!(answer, Some(vec![RAW_PUBLIC_KEY]));
                // The Certificate travels in the clear: the bare
                // SubjectPublicKeyInfo behind its 24-bit length, with no
                // list around it (RFC 7250 §3).
                let messages = wire.server_messages();
                let certificate = bodies_of(&messages, 11)[0];
                let key = &chain.end_entity_spki;
                assert_eq!(certificate.len(), 3 + key.len());
                let len = u32::try_from(key.len()).unwrap().to_be_bytes();
                assert_eq!(&certificate[..3], &len[1..]);
                assert_eq!(&certificate[3..], &key[..]);
            } else {
                // DTLS 1.3: in EncryptedExtensions.
                assert_eq!(answer, None);
            }
            // The "certificate" the client saw is the bare key.
            assert_eq!(pair.client.peer_certificates().unwrap(), spki(&chain));
            pair.exchange(&mut sim, &format!("{version:?} {key_type:?}"));
        }
    }
}

#[test]
fn mutual_raw_public_keys() {
    let chain = server_chain(KeyType::EcdsaP256);
    let client = client_chain(KeyType::Ed25519);
    for (versions, version) in versions() {
        let wire = Wire::default();
        let mut sim = wire.sim();
        let mut pair = pair_with(
            &rpk_client(&chain, Some(&client)),
            &rpk_server(&chain, Some(&client)),
            versions,
        );
        pair.handshake(&mut sim)
            .unwrap_or_else(|e| panic!("{version:?}: {e:?}"));
        assert_eq!(
            find(&wire.client_hello(), EXT_CLIENT_CERTIFICATE_TYPE),
            Some(&[1, RAW_PUBLIC_KEY][..])
        );
        if version == ProtocolVersion::DTLSv1_2 {
            assert_eq!(
                find(&wire.server_hello(), EXT_CLIENT_CERTIFICATE_TYPE),
                Some(&[RAW_PUBLIC_KEY][..])
            );
        }
        assert_eq!(pair.server.peer_certificates().unwrap(), spki(&client));
        assert_eq!(pair.client.peer_certificates().unwrap(), spki(&chain));
        pair.exchange(&mut sim, &format!("{version:?}"));
    }
}

#[test]
fn a_server_requiring_raw_keys_refuses_an_x509_only_client() {
    let chain = server_chain(KeyType::EcdsaP256);
    let x509_client = Arc::new(client_config(&chain));
    for (versions, version) in versions() {
        let mut pair = pair_with(&x509_client, &rpk_server(&chain, None), versions);
        let (detected, alerted) = failed_handshake(&mut pair, true);
        assert_eq!(
            detected,
            PeerIncompatible::IncorrectCertificateTypeExtension.into(),
            "{version:?}"
        );
        assert_eq!(
            alerted,
            Err(Error::AlertReceived(AlertDescription::HandshakeFailure)),
            "{version:?}"
        );
    }
}

#[test]
fn a_client_requiring_raw_keys_refuses_an_x509_server() {
    let chain = server_chain(KeyType::EcdsaP256);
    let x509_server = Arc::new(dtls_server_config(&chain));
    for (versions, version) in versions() {
        let mut pair = pair_with(&rpk_client(&chain, None), &x509_server, versions);
        let (detected, alerted) = failed_handshake(&mut pair, true);
        assert_eq!(
            detected,
            PeerIncompatible::IncorrectCertificateTypeExtension.into(),
            "{version:?}"
        );
        assert_eq!(
            alerted,
            Err(Error::AlertReceived(AlertDescription::HandshakeFailure)),
            "{version:?}"
        );
    }
}

#[test]
fn a_wrong_raw_public_key_is_rejected() {
    let chain = server_chain(KeyType::EcdsaP256);
    let other = server_chain(KeyType::EcdsaP256);
    for (versions, version) in versions() {
        let mut pair = pair_with(
            &rpk_client(&other, None),
            &rpk_server(&chain, None),
            versions,
        );
        let (detected, _) = failed_handshake(&mut pair, false);
        assert_eq!(
            detected,
            CertificateError::UnknownIssuer.into(),
            "{version:?}"
        );
    }
}
