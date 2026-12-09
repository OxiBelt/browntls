//! TLS 1.3 handshakes through the default provider whose certificate
//! chains have SLH-DSA or composite ML-DSA CAs and intermediates: server
//! authentication with an ECDSA or ML-DSA end entity, client
//! authentication, the off switch, and the handshake message size limit
//! that chains of large SLH-DSA signatures exceed. An end entity with an
//! SLH-DSA or composite key cannot authenticate a handshake: its private
//! key does not load, and no TLS signature scheme verifies with its
//! certificate.

use std::sync::Arc;

use browntls_core::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, native, verify_tls13_signature,
};
use browntls_core::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::sign::CertifiedKey;
use browntls_core::version::TLS13;
use browntls_core::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct,
    Error, InvalidMessage, ServerConfig, ServerConnection,
};
use browntls_crypto::composite_mldsa::Algorithm as Composite;
use browntls_crypto::slhdsa::ParameterSet;

use crate::ml_dsa::{Key, Set};
use crate::x509::SignKey;
use crate::{
    Chain, CompositeKey, MlKey, Purpose, SlhKey, chain, classical_provider, default_provider,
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
/// kilobytes, more than `common::transfer` moves in one call).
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

/// Drives the handshake to completion; fails on either side's error.
fn do_handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        pump(client, server)?;
        pump(server, client)?;
    }
    panic!("handshake did not complete");
}

/// Drives the handshake until one side fails; returns `(client, server)`.
fn do_handshake_until_error(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> (Result<(), Error>, Result<(), Error>) {
    for _ in 0..16 {
        if let Err(err) = pump(client, server) {
            return (pump(server, client), Err(err));
        }
        if let Err(err) = pump(server, client) {
            return (Err(err), pump(client, server));
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return (Ok(()), Ok(()));
        }
    }
    panic!("handshake did not complete");
}

fn connect(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(
            Arc::new(client),
            ServerName::try_from("example.com").unwrap(),
        )
        .unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

/// The default client accepts the chain; a client with `refusing` refuses
/// it with `UnsupportedSignatureAlgorithm` and a `bad_certificate` alert.
fn server_auth(chain: &Chain, key: &PrivateKeyDer<'static>, refusing: Arc<CryptoProvider>) {
    let (mut c, mut s) = connect(
        client(default_provider(), chain),
        server(default_provider(), chain, key.clone_key()),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.peer_certificates().unwrap().len(),
        1 + chain.intermediates.len()
    );

    let (mut c, mut s) = connect(
        client(refusing, chain),
        server(default_provider(), chain, key.clone_key()),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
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

#[test]
fn slh_dsa_ca_and_intermediate() {
    let ee = Key::p256();
    let root = SlhKey::pure(ParameterSet::Sha2_128f, "tls root");
    let int = SlhKey::hash(ParameterSet::Shake128f, "tls intermediate");
    let chain = chain(&root, &[&int], &ee, Purpose::Server);
    server_auth(&chain, &p256_pkcs8(&ee), classical_provider());
}

/// A received handshake message is limited to 65535 octets, so a chain
/// whose SLH-DSA signatures add up to more than that cannot be sent: a
/// "128f" root over a "256f" intermediate puts a 49856-octet signature on
/// the end entity and a 17088-octet one on the intermediate. The chain
/// itself validates; the client refuses the `Certificate` message before
/// it gets that far.
#[test]
fn slh_dsa_chain_over_the_handshake_message_limit() {
    let ee = Key::p256();
    let root = SlhKey::pure(ParameterSet::Sha2_128f, "large root");
    let int = SlhKey::pure(ParameterSet::Sha2_256f, "large intermediate");
    let chain = chain(&root, &[&int], &ee, Purpose::Server);
    assert_eq!(chain.verify_server(default_provider(), &[]), Ok(()));
    let served_len: usize = served(&chain).iter().map(|c| c.len()).sum();
    assert!(served_len > 65535, "{served_len}");

    let (mut c, mut s) = connect(
        client(default_provider(), &chain),
        server(default_provider(), &chain, p256_pkcs8(&ee)),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        client_res,
        Err(Error::InvalidMessage(
            InvalidMessage::HandshakePayloadTooLarge
        ))
    );
    assert_eq!(
        server_res,
        Err(Error::AlertReceived(AlertDescription::DecodeError))
    );
}

/// A composite chain over an ML-DSA-65 end entity, which signs
/// `CertificateVerify` with `mldsa65` (the default key loader). A client
/// that has the TLS 1.3 ML-DSA schemes but no composite ML-DSA (the
/// default table before composite ML-DSA and SLH-DSA joined it) refuses
/// the chain. (A classical client does not offer `mldsa65`, so the server
/// finds no scheme to sign with.)
#[test]
fn composite_ca_and_intermediate_with_an_ml_dsa_end_entity() {
    let ee = MlKey::new(Set::MlDsa65, "tls end entity");
    let root = CompositeKey::new(Composite::MlDsa87Ed448Shake256);
    let int = CompositeKey::new(Composite::MlDsa44EcdsaP256Sha256);
    let chain = chain(&root, &[&int], &ee.oracle, Purpose::Server);
    let mut ml_dsa_only = native::default_provider();
    ml_dsa_only.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: native::ALL_VERIFICATION_ALGS_WITH_ML_DSA,
        mapping: native::VERIFICATION_ALG_MAPPING_WITH_ML_DSA,
    };
    server_auth(
        &chain,
        &PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ee.pkcs8_der())),
        Arc::new(ml_dsa_only),
    );
}

/// Mutual TLS: the server's default client verifier accepts a client chain
/// with a composite root and an SLH-DSA intermediate; a classical one
/// refuses it.
#[test]
fn client_chain_with_composite_and_slh_dsa_issuers() {
    let server_key = Key::p256();
    let server_chain = chain(&Key::p256(), &[], &server_key, Purpose::Server);
    let client_key = Key::p256();
    let root = CompositeKey::new(Composite::MlDsa65Ed25519Sha512);
    let int = SlhKey::hash(ParameterSet::Sha2_128f, "client intermediate");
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
        ClientConfig::builder_with_provider(default_provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(server_chain.roots())
            .with_client_auth_cert(served(&client_chain), p256_pkcs8(&client_key))
            .unwrap()
    };

    let (mut c, mut s) = connect(client(), server_with(default_provider()));
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.peer_certificates().unwrap().len(), 2);

    let (mut c, mut s) = connect(client(), server_with(classical_provider()));
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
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

/// An SLH-DSA or composite end entity cannot authenticate a handshake: the
/// default key loader refuses its private key with an error that says
/// why, and no TLS 1.3 scheme of the default table verifies a signature
/// with its certificate, even one made by its key.
#[test]
fn slh_dsa_and_composite_end_entities_cannot_authenticate() {
    let root = Key::p256();
    let slh = SlhKey::pure(ParameterSet::Shake128f, "tls end entity");
    let composite = CompositeKey::new(Composite::MlDsa44EcdsaP256Sha256);
    let cases: [(&dyn SignKey, Vec<u8>, &str); 2] = [
        (&slh, slh.pkcs8_der(), "SLH-DSA"),
        (&composite, composite.pkcs8_der(), "composite ML-DSA"),
    ];
    let provider = default_provider();
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    for (ee, pkcs8, name) in cases {
        let chain = chain(&root, &[], ee, Purpose::Server);
        assert_eq!(chain.verify_server(default_provider(), &[]), Ok(()));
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
