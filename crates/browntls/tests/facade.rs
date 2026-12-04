//! The crate root is `browntls-core`: a handshake and application data
//! between a client and a server that name every item through `browntls`,
//! and the items each feature of this crate must make nameable.
//!
//! A feature of this crate that failed to turn on the feature of the same
//! name in `browntls-core` would leave the items below undefined, so this
//! file would not compile. `tests/scripts/check_facade_features.py` checks
//! the manifests themselves.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use browntls::{ClientConnection, HandshakeKind, ServerConnection, StreamOwned};
use common::*;

#[test]
fn rfc9525_identity_types_are_reexported_at_the_root() {
    fn takes_client_identity(_: browntls::ClientServerIdentity) {}
    fn takes_service_identity(_: browntls::ServiceIdentity) {}
    fn takes_reference(_: Option<&browntls::ReferenceIdentifier>) {}
    fn takes_uri_id(_: Option<browntls::UriId>) {}
    fn takes_srv_id(_: Option<browntls::SrvId>) {}

    let _ = takes_client_identity;
    let _ = takes_service_identity;
    let _ = takes_reference;
    let _ = takes_uri_id;
    let _ = takes_srv_id;
}

#[test]
fn handshake_and_data_through_the_root() {
    let pki = Pki::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // Built before either side blocks on the socket.
    let server_config = Arc::new(pki.server_config());
    let conn = ClientConnection::new(Arc::new(pki.client_config()), localhost()).unwrap();
    // The listener's backlog takes the connection before `accept` runs.
    let tcp = TcpStream::connect(addr).unwrap();

    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(server_config).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut request = [0u8; 5];
            tls.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"hello");
            tls.write_all(b"world").unwrap();
            tls.conn.send_close_notify();
            tls.flush().unwrap();
            tls.conn.protocol_version()
        });

        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"hello").unwrap();
        let mut reply = Vec::new();
        tls.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"world");
        assert_eq!(tls.conn.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(
            tls.conn.protocol_version(),
            Some(browntls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(server.join().unwrap(), tls.conn.protocol_version());
    });
}

/// RFC 6520 heartbeats: the mode, the error and the request API are named
/// through `browntls::heartbeat` and the connections.
#[test]
fn rfc6520_heartbeats_through_the_facade() {
    use browntls::heartbeat::{HeartbeatError, HeartbeatMode, MIN_PADDING};

    let pki = Pki::new();
    let mut client = pki.client_config();
    client.heartbeat = Some(HeartbeatMode::PeerAllowedToSend);
    let mut server = pki.server_config();
    server.heartbeat = Some(HeartbeatMode::PeerAllowedToSend);
    let mut client = ClientConnection::new(Arc::new(client), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    let mut flight = Vec::new();
    let mut exchange = |client: &mut ClientConnection, server: &mut ServerConnection| {
        for _ in 0..8 {
            client.write_tls(&mut flight).unwrap();
            server.read_tls(&mut flight.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            flight.clear();
            server.write_tls(&mut flight).unwrap();
            client.read_tls(&mut flight.as_slice()).unwrap();
            client.process_new_packets().unwrap();
            flight.clear();
        }
    };
    exchange(&mut client, &mut server);
    assert_eq!(
        client.peer_heartbeat_mode(),
        Some(HeartbeatMode::PeerAllowedToSend)
    );
    client
        .send_heartbeat_request(b"facade", MIN_PADDING)
        .unwrap();
    assert!(client.heartbeat_request_in_flight());
    assert_eq!(
        client.send_heartbeat_request(b"again", MIN_PADDING),
        Err(browntls::Error::Heartbeat(HeartbeatError::RequestInFlight))
    );
    exchange(&mut client, &mut server);
    assert_eq!(
        client.take_heartbeat_response().as_deref(),
        Some(&b"facade"[..])
    );
}

#[test]
fn rfc9973_through_the_facade() {
    let pki = Pki::new();
    let key = Arc::new(
        browntls::psk::ExternalPsk::new(
            b"facade-rfc9973".to_vec(),
            vec![42; 32],
            browntls::crypto::hash::HashAlgorithm::SHA256,
        )
        .unwrap(),
    );
    let mut client = pki.client_config();
    client.cert_with_extern_psk = true;
    client.external_psks = vec![key.clone()];
    let mut server = pki.server_config();
    server.require_cert_with_extern_psk = true;
    server.external_psks = Some(Arc::new(vec![key]));
    let mut client = ClientConnection::new(Arc::new(client), localhost()).unwrap();
    let mut acceptor = browntls::server::Acceptor::default();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    acceptor.read_tls(&mut hello.as_slice()).unwrap();
    let accepted = acceptor.accept().unwrap().unwrap();
    assert!(accepted.client_hello().offers_cert_with_extern_psk());
    let mut server = accepted.into_connection(Arc::new(server)).unwrap();

    let mut flight = Vec::new();
    for _ in 0..8 {
        server.write_tls(&mut flight).unwrap();
        client.read_tls(&mut flight.as_slice()).unwrap();
        client.process_new_packets().unwrap();
        flight.clear();
        client.write_tls(&mut flight).unwrap();
        server.read_tls(&mut flight.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        flight.clear();
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(client.negotiated_cert_with_extern_psk());
    assert!(server.negotiated_cert_with_extern_psk());
}

#[test]
fn hybrid_key_exchange_groups_negotiate_through_the_facade_root() {
    for (expected, provider) in hybrid_providers() {
        let pki = Pki::new();
        let provider = Arc::new(provider);
        let client_config = Arc::new(pki.client_config_with_provider(provider.clone()));
        let server_config = Arc::new(pki.server_config_with_provider(provider));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let tcp = TcpStream::connect(address).unwrap();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let (socket, _) = listener.accept().unwrap();
                let connection = ServerConnection::new(server_config).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let mut request = [0; 6];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"hybrid");
                assert_eq!(
                    stream.conn.negotiated_key_exchange_group().unwrap().name(),
                    expected,
                    "{expected:?} server"
                );
                stream.write_all(b"passed").unwrap();
                stream.conn.send_close_notify();
                stream.flush().unwrap();
            });
            let connection = ClientConnection::new(client_config, localhost()).unwrap();
            let mut stream = StreamOwned::new(connection, tcp);
            stream.write_all(b"hybrid").unwrap();
            let mut reply = [0; 6];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"passed");
            assert_eq!(
                stream.conn.negotiated_key_exchange_group().unwrap().name(),
                expected,
                "{expected:?} client"
            );
            server.join().unwrap();
        });
    }
}

/// `ServerConfig::enable_grease` (RFC 8701 §4.1) is reachable through the
/// root: with it on, the server's CertificateRequest and NewSessionTicket
/// messages carry GREASE values, and a client still authenticates with a
/// certificate and resumes from the tickets.
#[test]
fn server_grease_with_client_authentication_through_the_root() {
    let pki = Pki::new();
    let mut server_config = pki.server_config_with_client_auth();
    server_config.enable_grease = true;
    let server_config = Arc::new(server_config);
    let client_config = Arc::new(pki.client_config_with_cert());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let (tcp, _) = listener.accept().unwrap();
                let conn = ServerConnection::new(server_config.clone()).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                let mut request = [0u8; 5];
                tls.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"hello");
                let certs = tls.conn.peer_certificates().unwrap().to_vec();
                tls.write_all(b"world").unwrap();
                tls.conn.send_close_notify();
                tls.flush().unwrap();
                certs
            });

            let mut tls = StreamOwned::new(conn, tcp);
            tls.write_all(b"hello").unwrap();
            // Reading to the end takes in the tickets.
            let mut reply = Vec::new();
            tls.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"world");
            assert_eq!(tls.conn.handshake_kind(), Some(expected));
            assert_eq!(
                tls.conn.protocol_version(),
                Some(browntls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(server.join().unwrap()[0], pki.client_chain[0]);
        });
    }
}

/// `native`: the built-in provider, which the configurations above were
/// built with.
#[test]
fn native_provider_is_nameable() {
    let provider = browntls::crypto::native::default_provider();
    // The defaults: the three TLS 1.3 AEAD suites and X25519MLKEM768 alone,
    // whatever `prefer-post-quantum` says.
    let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(
        suites,
        [
            browntls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            browntls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            browntls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        ]
    );
    let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(groups, [browntls::NamedGroup::X25519MLKEM768]);
    assert_eq!(browntls::DEFAULT_VERSIONS, &[&browntls::version::TLS13]);
    assert_eq!(
        browntls::crypto::native::COMPAT_KX_GROUPS[0].name(),
        browntls::NamedGroup::X25519MLKEM768
    );
}

#[cfg(feature = "rustcrypto")]
#[test]
fn rustcrypto_provider_is_nameable() {
    let provider = browntls::crypto::rustcrypto::default_provider();
    assert!(!provider.cipher_suites.is_empty());
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_is_nameable() {
    assert_eq!(
        browntls::version::TLS12.version,
        browntls::ProtocolVersion::TLSv1_2
    );
    assert!(browntls::ALL_VERSIONS.contains(&&browntls::version::TLS12));
}

/// Client certificate URLs (RFC 6066 §5) are configured through the root:
/// the PkiPath helpers, the client's URLs and the server's policy.
#[test]
fn certificate_url_is_nameable() {
    use browntls::certificate_url::{
        CertificateUrl, ClientCertificateUrlPolicy, UrlAndHash, decode_pki_path, encode_pki_path,
    };

    let chain = [browntls::pki_types::CertificateDer::from(vec![0x30, 0x00])];
    let path = encode_pki_path(&chain).unwrap();
    assert_eq!(path, [0x30, 0x02, 0x30, 0x00]);
    assert_eq!(decode_pki_path(&path).unwrap(), chain);
    let entry = UrlAndHash::for_object(
        "http://certs.example/p",
        &path,
        browntls::crypto::native::sha1,
    )
    .unwrap();
    let urls = CertificateUrl::pkipath(entry).unwrap();

    let mut client = Pki::new().client_config();
    client.enable_client_certificate_url = true;
    let mut server = Pki::new().server_config();
    server.client_certificate_url = Some(ClientCertificateUrlPolicy::new(
        browntls::crypto::native::sha1,
    ));
    assert_eq!(urls.entries().len(), 1);
}

#[cfg(not(feature = "tls12"))]
#[test]
fn tls12_is_absent() {
    assert_eq!(browntls::ALL_VERSIONS, &[&browntls::version::TLS13]);
    // TLS 1.3 alone is the default in every build.
    assert_eq!(browntls::DEFAULT_VERSIONS, &[&browntls::version::TLS13]);
}

/// The two ends of an in-memory connection, until neither is handshaking
/// or one of them refuses the other.
fn handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> (Result<(), browntls::Error>, Result<(), browntls::Error>) {
    let mut buf = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        client.write_tls(&mut buf).unwrap();
        server.read_tls(&mut &buf[..]).unwrap();
        let served = server.process_new_packets().map(drop);
        // What the server answers, which is an alert when it refused.
        buf.clear();
        server.write_tls(&mut buf).unwrap();
        client.read_tls(&mut &buf[..]).unwrap();
        let answered = client.process_new_packets().map(drop);
        if served.is_err() || answered.is_err() {
            return (answered, served);
        }
    }
    (Ok(()), Ok(()))
}

/// A TLS 1.3-only policy (RFC 9852 §4), named through `browntls` only: the
/// application lists the one version when it builds the configuration and
/// reads the negotiated version from the connection. It does not rely on
/// the default list, which holds TLS 1.2 whenever any crate of the build
/// turned the `tls12` feature on.
#[test]
fn a_tls13_only_policy_through_the_root() {
    use browntls::{ProtocolVersion, version};

    let pki = Pki::new();
    let policy = &[&version::TLS13];
    // Against a peer of the same policy, and against one with the defaults.
    let pairs = [
        (
            pki.client_config_with_versions(policy),
            pki.server_config_with_versions(policy),
        ),
        (pki.client_config_with_versions(policy), pki.server_config()),
        (pki.client_config(), pki.server_config_with_versions(policy)),
    ];
    for (client_config, server_config) in pairs {
        let mut client = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        assert_eq!(handshake(&mut client, &mut server), (Ok(()), Ok(())));
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    }
}

/// The presets (`builder_tls13_only`, `with_tls13_only`) through the root.
/// The first uses the process-default provider, which only exists when one
/// provider feature is built.
#[test]
fn the_tls13_only_presets_through_the_root() {
    use browntls::{ClientConfig, ProtocolVersion, ServerConfig};

    let pki = Pki::new();
    let listed = pki.client_config_with_versions(&[&browntls::version::TLS13]);
    let preset = ClientConfig::builder_with_provider(provider())
        .with_tls13_only()
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    for config in [&listed, &preset] {
        assert!(config.supports_version(ProtocolVersion::TLSv1_3));
        assert!(!config.supports_version(ProtocolVersion::TLSv1_2));
    }
    assert_eq!(
        pki.client_config()
            .supports_version(ProtocolVersion::TLSv1_2),
        cfg!(feature = "tls12")
    );

    #[cfg(not(feature = "rustcrypto"))]
    {
        let client = ClientConfig::builder_tls13_only()
            .with_root_certificates(pki.roots())
            .with_no_client_auth();
        let server = pki.server_config_from(ServerConfig::builder_tls13_only());
        assert!(!client.supports_version(ProtocolVersion::TLSv1_2));
        assert!(!server.supports_version(ProtocolVersion::TLSv1_2));
        let mut client = ClientConnection::new(Arc::new(client), localhost()).unwrap();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        assert_eq!(handshake(&mut client, &mut server), (Ok(()), Ok(())));
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    }
    #[cfg(feature = "rustcrypto")]
    let _ = ServerConfig::builder_tls13_only;
}

/// A peer that has TLS 1.2 alone is refused by either end of the policy
/// with a `protocol_version` alert (RFC 9846 §4.2.1 and Appendix D), and
/// neither end falls back.
#[cfg(feature = "tls12")]
#[test]
fn a_tls13_only_policy_refuses_a_tls12_peer_through_the_root() {
    use browntls::{AlertDescription, Error, PeerIncompatible, version};

    let pki = Pki::new();
    let (policy, legacy) = (&[&version::TLS13], &[&version::TLS12]);
    let pairs = [
        (
            pki.client_config_with_versions(legacy),
            pki.server_config_with_versions(policy),
        ),
        (
            pki.client_config_with_versions(policy),
            pki.server_config_with_versions(legacy),
        ),
    ];
    for (client_config, server_config) in pairs {
        let mut client = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        let (answered, served) = handshake(&mut client, &mut server);
        assert_eq!(
            served,
            Err(Error::PeerIncompatible(
                PeerIncompatible::Tls12NotOfferedOrEnabled
            ))
        );
        assert_eq!(
            answered,
            Err(Error::AlertReceived(AlertDescription::ProtocolVersion))
        );
        assert_eq!(client.protocol_version(), None);
    }
}

/// `zlib`, `brotli`, `zstd`: each enabled algorithm joins the default
/// certificate compressors.
#[test]
fn certificate_compressors_follow_the_features() {
    use browntls::CertificateCompressionAlgorithm as Alg;

    let enabled: Vec<Alg> = browntls::compress::default_cert_compressors()
        .iter()
        .map(|c| c.algorithm())
        .collect();
    assert_eq!(enabled.contains(&Alg::Zlib), cfg!(feature = "zlib"));
    assert_eq!(enabled.contains(&Alg::Brotli), cfg!(feature = "brotli"));
    assert_eq!(enabled.contains(&Alg::Zstd), cfg!(feature = "zstd"));
}

/// Certificate Transparency 2.0 (RFC 9162): the TLS side at the root, the
/// PKI side under `pki_types`.
#[test]
fn transparency_is_nameable() {
    let requirements = browntls::transparency::CtV2Requirements::new(
        browntls::revocation::RevocationDigests::native(),
        Vec::new(),
    );
    assert_eq!(requirements.min_verified_scts, 1);
    // §6.3: a `TransItemList` is not empty.
    assert!(browntls::pki_types::transparency::TransItemList::parse(&[0, 0]).is_err());
    let mut config = Pki::new().client_config();
    config.request_transparency_info = true;
}

/// `trusted_ca_keys` (RFC 6066 §6), named through `browntls` only: a TLS 1.2
/// server whose resolver follows the client's list acknowledges it.
#[cfg(feature = "tls12")]
#[test]
fn trusted_ca_keys_through_the_root() {
    use browntls::server::{ResolvesServerCert, ResolvesServerCertUsingTrustedCaKeys};
    use browntls::{ServerConfig, TrustedAuthority};

    let pki = Pki::new();
    let sha1 = browntls::crypto::native::sha1;
    let mut resolver = ResolvesServerCertUsingTrustedCaKeys::new(Arc::new(
        browntls::sign::SingleCertAndKey::from(pki.certified_key()),
    ));
    resolver
        .add_for_root(pki.ca(), sha1, pki.certified_key())
        .unwrap();
    let resolver: Arc<dyn ResolvesServerCert> = Arc::new(resolver);
    let server_config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&browntls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let mut client_config = pki.client_config();
    client_config.trusted_ca_keys = Some(vec![TrustedAuthority::x509_name(pki.ca()).unwrap()]);

    let mut client = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        server.read_tls(&mut &buf[..]).unwrap();
        server.process_new_packets().unwrap();
        buf.clear();
        server.write_tls(&mut buf).unwrap();
        client.read_tls(&mut &buf[..]).unwrap();
        client.process_new_packets().unwrap();
    }
    assert!(client.trusted_ca_keys_acknowledged());
    assert_eq!(
        client.protocol_version(),
        Some(browntls::ProtocolVersion::TLSv1_2)
    );
}

/// `status_request_v2` (RFC 6961), named through `browntls` only: a TLS 1.2
/// client and server with it on staple a response for every certificate
/// of the chain, which reach the client's verifier.
#[cfg(all(feature = "tls12", feature = "native"))]
#[test]
fn status_request_v2_through_the_root() {
    use browntls::client::danger::ServerCertVerifier;
    use browntls::revocation::{RevocationDigests, RevocationPolicy};
    use browntls::sign::{CertifiedKey, SingleCertAndKey};
    use browntls::{ServerConfig, version};

    let pki = Pki::new();
    let mut key = CertifiedKey::clone(&pki.certified_key());
    key.set_ocsp_for(0, Some(b"end entity".to_vec())).unwrap();
    key.set_ocsp_for(1, Some(b"CA".to_vec())).unwrap();
    assert_eq!(key.ocsp_for(1), Some(&b"CA"[..]));
    let mut server_config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::new(key))));
    assert!(!server_config.enable_status_request_v2);
    server_config.enable_status_request_v2 = true;

    // A verifier whose policy covers the chain refuses the opaque
    // responses: they did reach it.
    let verifier: Arc<dyn ServerCertVerifier> =
        browntls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(pki.roots()),
            provider(),
        )
        .with_revocation_policy(
            RevocationPolicy::new(RevocationDigests::native()).check_full_chain(),
        )
        .build()
        .unwrap();
    let mut client_config = browntls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    assert!(!client_config.enable_status_request_v2);
    client_config.enable_status_request_v2 = true;

    let mut client = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    let (client_result, _) = handshake(&mut client, &mut server);
    assert_eq!(
        client_result,
        Err(browntls::Error::InvalidCertificate(
            browntls::CertificateError::InvalidOcspResponse
        ))
    );
}

/// SRP (RFC 5054), named through `browntls` only: a plain SRP server
/// authenticates the client's user name and password.
#[cfg(all(feature = "tls12", feature = "native"))]
#[test]
fn srp_through_the_root() {
    use browntls::srp::{Group, SrpCredentials, SrpServerConfig, SrpVerifier, SrpVerifierStore};
    use browntls::{ClientConfig, RootCertStore, ServerConfig};

    #[derive(Debug)]
    struct Store(SrpVerifier);
    impl SrpVerifierStore for Store {
        fn lookup(&self, username: &str) -> Option<SrpVerifier> {
            (username == "alice").then(|| self.0.clone())
        }
    }

    let provider = Arc::new(browntls::crypto::CryptoProvider {
        cipher_suites: browntls::crypto::native::cipher_suite::ALL_SRP_CIPHER_SUITES.to_vec(),
        kx_groups: browntls::crypto::native::COMPAT_KX_GROUPS.to_vec(),
        ..browntls::crypto::native::default_provider()
    });
    let verifier = SrpVerifier::generate(Group::Srp3072, "alice", "secret").unwrap();
    let srp = SrpServerConfig::new(Arc::new(Store(verifier))).unwrap();
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&browntls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_srp_only(srp);
    let mut client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&browntls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    client_config.srp = Some(SrpCredentials::new("alice", "secret").unwrap());

    let mut client = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        server.read_tls(&mut &buf[..]).unwrap();
        server.process_new_packets().unwrap();
        buf.clear();
        server.write_tls(&mut buf).unwrap();
        client.read_tls(&mut &buf[..]).unwrap();
        client.process_new_packets().unwrap();
    }
    assert_eq!(server.srp_username(), Some("alice"));
    assert_eq!(
        client.negotiated_cipher_suite().unwrap().suite(),
        browntls::CipherSuite::TLS_SRP_SHA_WITH_AES_256_CBC_SHA
    );
}

/// TLS-PWD (RFC 8492), named through `browntls` only: a TLS-PWD server
/// authenticates the client's user name and password.
#[cfg(all(feature = "tls12", feature = "native"))]
#[test]
fn pwd_through_the_root() {
    use browntls::pwd::{PwdCredentials, PwdRecord, PwdServerConfig, PwdStore};
    use browntls::{ClientConfig, RootCertStore, ServerConfig};

    #[derive(Debug)]
    struct Store(PwdRecord);
    impl PwdStore for Store {
        fn lookup(&self, username: &str) -> Option<PwdRecord> {
            (username == "fred").then(|| self.0.clone())
        }
    }

    let provider = Arc::new(browntls::crypto::CryptoProvider {
        cipher_suites: browntls::crypto::native::cipher_suite::ALL_PWD_CIPHER_SUITES.to_vec(),
        kx_groups: browntls::crypto::native::COMPAT_KX_GROUPS.to_vec(),
        ..browntls::crypto::native::default_provider()
    });
    let record = PwdRecord::generate("fred", "barney").unwrap();
    let pwd = PwdServerConfig::new(Arc::new(Store(record))).unwrap();
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&browntls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_pwd_only(pwd);
    let mut client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&browntls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    client_config.pwd = Some(PwdCredentials::new("fred", "barney").unwrap());

    let mut client = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        server.read_tls(&mut &buf[..]).unwrap();
        server.process_new_packets().unwrap();
        buf.clear();
        server.write_tls(&mut buf).unwrap();
        client.read_tls(&mut &buf[..]).unwrap();
        client.process_new_packets().unwrap();
    }
    assert_eq!(server.pwd_username(), Some("fred"));
    assert_eq!(
        client.negotiated_cipher_suite().unwrap().suite(),
        browntls::CipherSuite::TLS_ECCPWD_WITH_AES_256_GCM_SHA384
    );
}
