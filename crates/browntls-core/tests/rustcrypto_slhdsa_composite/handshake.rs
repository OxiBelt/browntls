//! TLS 1.3 handshakes whose certificate chains have SLH-DSA or composite
//! ML-DSA CAs and intermediates, with the RustCrypto provider's defaults
//! on one side or both (the native provider on the other): server
//! authentication with an ECDSA or ML-DSA end entity, client
//! authentication, the off switch, and end entities with SLH-DSA or
//! composite keys, which cannot authenticate a handshake.

use std::sync::Arc;

use browntls_core::crypto::{CryptoProvider, verify_tls13_signature};
use browntls_core::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::sign::CertifiedKey;
use browntls_core::version::TLS13;
use browntls_core::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct,
    Error, ServerConfig, ServerConnection,
};
use browntls_crypto::composite_mldsa::Algorithm as Composite;
use browntls_crypto::slhdsa::ParameterSet;

use crate::ml_dsa::{Key, Set};
use crate::x509::SignKey;
use crate::{
    Chain, CompositeKey, MlKey, Purpose, SlhKey, chain, classical_provider, default_provider,
    native_provider,
};

fn served(chain: &Chain) -> Vec<CertificateDer<'static>> {
    std::iter::once(&chain.ee)
        .chain(&chain.intermediates)
        .map(|der| der.clone().into())
        .collect()
}

fn p256_pkcs8(key: &Key) -> PrivateKeyDer<'static> {
    let Key::P256(pair) = key else { unreachable!() };
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.serialize_der()))
}

fn server(
    provider: Arc<CryptoProvider>,
    chain: &Chain,
    key: PrivateKeyDer<'static>,
) -> ServerConfig {
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(served(chain), key)
        .unwrap()
}

fn client(provider: Arc<CryptoProvider>, chain: &Chain) -> ClientConfig {
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(chain.roots())
        .with_no_client_auth()
}

/// Moves everything `from` has to write into `to`, processing as the
/// receive buffer fills (SLH-DSA signatures make flights of tens of
/// kilobytes).
fn pump<A, B>(
    from: &mut browntls_core::ConnectionCommon<A>,
    to: &mut browntls_core::ConnectionCommon<B>,
) -> Result<(), Error>
where
    A: browntls_core::SideData,
    B: browntls_core::SideData,
{
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    let mut rest = &buf[..];
    while !rest.is_empty() {
        if to.read_tls(&mut rest).is_err() {
            to.process_new_packets()?;
        }
    }
    to.process_new_packets().map(|_| ())
}

/// Drives the handshake until both sides finish or one fails; returns
/// `(client, server)`.
fn handshake(
    client: ClientConfig,
    server: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from("example.com").unwrap(),
    )
    .unwrap();
    let mut s = ServerConnection::new(Arc::new(server)).unwrap();
    for _ in 0..16 {
        if let Err(err) = pump(&mut c, &mut s) {
            let client = pump(&mut s, &mut c);
            return (c, s, client, Err(err));
        }
        if let Err(err) = pump(&mut s, &mut c) {
            let server = pump(&mut c, &mut s);
            return (c, s, Err(err), server);
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            return (c, s, Ok(()), Ok(()));
        }
    }
    panic!("handshake did not complete");
}

/// Server authentication through a composite root and an SLH-DSA
/// intermediate, between every pair of the two providers' defaults; the
/// RustCrypto classical table refuses the chain with a `bad_certificate`
/// alert.
#[test]
fn server_chain_with_composite_and_slh_dsa_issuers() {
    let ee = Key::p256();
    let root = CompositeKey::new(Composite::MlDsa65EcdsaBrainpoolP256r1Sha512);
    let int = SlhKey::hash(ParameterSet::Shake128f, "rc tls intermediate");
    let chain = chain(&root, &[&int], &ee, Purpose::Server);
    let pairs = [
        (default_provider(), default_provider()),
        (default_provider(), native_provider()),
        (native_provider(), default_provider()),
    ];
    for (client_provider, server_provider) in pairs {
        let (c, _, client_res, server_res) = handshake(
            client(client_provider, &chain),
            server(server_provider, &chain, p256_pkcs8(&ee)),
        );
        assert_eq!((client_res, server_res), (Ok(()), Ok(())));
        assert_eq!(c.peer_certificates().unwrap().len(), 2);
    }
    let (_, _, client_res, server_res) = handshake(
        client(classical_provider(), &chain),
        server(default_provider(), &chain, p256_pkcs8(&ee)),
    );
    assert_eq!(
        client_res,
        Err(Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithm
        ))
    );
    assert_eq!(
        server_res,
        Err(Error::AlertReceived(AlertDescription::BadCertificate))
    );
}

/// A composite chain over an ML-DSA-65 end entity, which signs
/// `CertificateVerify` with `mldsa65` (the default key loaders of both
/// providers), RustCrypto client against native server and the reverse.
#[test]
fn composite_chain_with_an_ml_dsa_end_entity() {
    let ee = MlKey::new(Set::MlDsa65, "rc tls end entity");
    let root = CompositeKey::new(Composite::MlDsa87EcdsaP521Sha512);
    let int = CompositeKey::new(Composite::MlDsa44Rsa2048Pkcs15Sha256);
    let chain = chain(&root, &[&int], &ee.oracle, Purpose::Server);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ee.pkcs8_der()));
    for (client_provider, server_provider) in [
        (default_provider(), native_provider()),
        (native_provider(), default_provider()),
    ] {
        let (_, _, client_res, server_res) = handshake(
            client(client_provider, &chain),
            server(server_provider, &chain, key.clone_key()),
        );
        assert_eq!((client_res, server_res), (Ok(()), Ok(())));
    }
}

/// Mutual TLS: a RustCrypto server's default client verifier accepts a
/// client chain with a composite root and an SLH-DSA intermediate; its
/// classical one refuses it.
#[test]
fn client_chain_with_composite_and_slh_dsa_issuers() {
    let server_key = Key::p256();
    let server_chain = chain(&Key::p256(), &[], &server_key, Purpose::Server);
    let client_key = Key::p256();
    let root = CompositeKey::new(Composite::MlDsa44Ed25519Sha512);
    let int = SlhKey::pure(ParameterSet::Sha2_192f, "rc client intermediate");
    let client_chain = chain(&root, &[&int], &client_key, Purpose::Client);

    let server_with = |provider: Arc<CryptoProvider>| {
        let verifier = WebPkiClientVerifier::builder_with_provider(client_chain.roots(), provider)
            .build()
            .unwrap();
        ServerConfig::builder_with_provider(default_provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(served(&server_chain), p256_pkcs8(&server_key))
            .unwrap()
    };
    let client = || {
        ClientConfig::builder_with_provider(native_provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(server_chain.roots())
            .with_client_auth_cert(served(&client_chain), p256_pkcs8(&client_key))
            .unwrap()
    };

    let (_, s, client_res, server_res) = handshake(client(), server_with(default_provider()));
    assert_eq!((client_res, server_res), (Ok(()), Ok(())));
    assert_eq!(s.peer_certificates().unwrap().len(), 2);

    let (_, _, client_res, server_res) = handshake(client(), server_with(classical_provider()));
    assert_eq!(
        server_res,
        Err(Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithm
        ))
    );
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::BadCertificate))
    );
}

/// An SLH-DSA or composite end entity cannot authenticate a handshake:
/// the default key loader refuses its private key with an error that says
/// why, and no TLS 1.3 scheme of the default table verifies a signature
/// with its certificate, even one made by its key.
#[test]
fn slh_dsa_and_composite_end_entities_cannot_authenticate() {
    let root = Key::p256();
    let slh = SlhKey::pure(ParameterSet::Shake128f, "rc tls end entity");
    let composite = CompositeKey::new(Composite::MlDsa44EcdsaP256Sha256);
    let ed448 = CompositeKey::new(Composite::MlDsa87Ed448Shake256);
    let cases: [(&dyn SignKey, Vec<u8>, &str); 3] = [
        (&slh, slh.pkcs8_der(), "SLH-DSA"),
        (&composite, composite.pkcs8_der(), "composite ML-DSA"),
        (&ed448, ed448.pkcs8_der(), "composite ML-DSA"),
    ];
    let provider = default_provider();
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    for (ee, pkcs8, name) in cases {
        let chain = chain(&root, &[], ee, Purpose::Server);
        let key = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.clone()));
        let expected = Error::General(format!(
            "{name} private keys cannot authenticate TLS handshakes: \
             no TLS signature scheme is defined for them"
        ));
        let config = ServerConfig::builder_with_provider(default_provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(served(&chain), key());
        assert_eq!(config.err(), Some(expected.clone()));
        assert_eq!(
            CertifiedKey::from_der(served(&chain), key(), &provider).err(),
            Some(expected)
        );

        let message = b"TLS 1.3, server CertificateVerify";
        let signature = ee.sign(message);
        let cert = CertificateDer::from(chain.ee.clone());
        for scheme in &schemes {
            let dss = DigitallySignedStruct::new(*scheme, signature.clone());
            assert!(
                verify_tls13_signature(
                    message,
                    &cert,
                    &dss,
                    &provider.signature_verification_algorithms
                )
                .is_err(),
                "{name} {scheme:?}"
            );
        }
    }
}
