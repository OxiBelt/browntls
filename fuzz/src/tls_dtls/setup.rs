//! Certificates, providers, configurations and the deferring revocation
//! verifier of the `tls_dtls` target.

use std::sync::{Arc, OnceLock};

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::crypto::{CryptoProvider, SupportedKxGroup};
use browntls_core::ech::{EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey};
use browntls_core::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use browntls_core::revocation::{
    PeerEvidence, RevocationCheck, RevocationResponse, RevocationStatus,
};
use browntls_core::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls_core::server::{ProducesTickets, WebPkiClientVerifier};
use browntls_core::{
    CertificateError, CipherSuite, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    RootCertStore, ServerConfig, SignatureScheme, SupportedCipherSuite, SupportedProtocolVersion,
    version,
};

use crate::input::Input;

/// The server certificate's key types (rcgen with ring generates no RSA
/// keys).
pub(crate) const KEY_TYPES: usize = 3;

/// A CA and a `localhost` certificate of one key type.
struct Pki {
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
}

fn generate(alg: &'static rcgen::SignatureAlgorithm) -> Pki {
    let ca_key = rcgen::KeyPair::generate_for(alg).expect("CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let key = rcgen::KeyPair::generate_for(alg).expect("key");
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&key, &issuer).expect("certificate");
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert.der().to_vec()))
        .expect("root");
    Pki {
        roots: Arc::new(roots),
        chain: vec![CertificateDer::from(cert.der().to_vec())],
        key: key.serialize_der(),
    }
}

/// The certificates of every key type, made once per process.
fn pki(key_type: usize) -> &'static Pki {
    static PKI: OnceLock<[Pki; KEY_TYPES]> = OnceLock::new();
    &PKI.get_or_init(|| {
        [
            generate(&rcgen::PKCS_ECDSA_P256_SHA256),
            generate(&rcgen::PKCS_ECDSA_P384_SHA384),
            generate(&rcgen::PKCS_ED25519),
        ]
    })[key_type % KEY_TYPES]
}

/// One of the two providers, built once per process.
pub(crate) fn provider(rustcrypto: bool) -> &'static CryptoProvider {
    static PROVIDERS: OnceLock<[CryptoProvider; 2]> = OnceLock::new();
    &PROVIDERS.get_or_init(|| [crate::native_provider(), crate::rustcrypto_provider()])
        [usize::from(rustcrypto)]
}

/// The HelloRetryRequest cookie sealer and the ticketer: two keys, made
/// once per process.
pub(super) fn sealers() -> &'static (Arc<dyn ProducesTickets>, Arc<dyn ProducesTickets>) {
    static SEALERS: OnceLock<(Arc<dyn ProducesTickets>, Arc<dyn ProducesTickets>)> =
        OnceLock::new();
    SEALERS.get_or_init(|| {
        (
            browntls_core::crypto::rustcrypto::Ticketer::new().expect("cookie sealer"),
            browntls_core::crypto::rustcrypto::Ticketer::new().expect("ticketer"),
        )
    })
}

/// A client offering 0-RTT with an X25519 key share, which fits its first
/// ClientHello, and a cookie-sealing server allowing up to `early_limit`
/// bytes of early data on single-use tickets, or issuing stateless ones
/// (which allow none).
pub(crate) fn early_configs(
    rustcrypto: bool,
    stateless: bool,
    early_limit: u32,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = crate::tls_conn::setup::Pki::get();
    let mut provider = provider(rustcrypto).clone();
    provider
        .kx_groups
        .retain(|group| group.name() == browntls_core::NamedGroup::X25519);
    let provider = Arc::new(provider);
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_root_certificates(pki.roots.clone())
        .with_no_client_auth();
    client.enable_early_data = true;
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .expect("server credentials");
    let (cookies, ticketer) = sealers();
    server.hello_retry_cookies = Some(cookies.clone());
    server.max_early_data_size = early_limit;
    if stateless {
        server.ticketer = ticketer.clone();
    }
    (Arc::new(client), Arc::new(server))
}

/// Whether DTLS 1.3 can use `suite`: every TLS 1.3 suite but CCM_8
/// (RFC 9147 §4.5.3).
fn dtls_suite(suite: &SupportedCipherSuite) -> bool {
    *suite.version() == version::TLS13 && suite.suite() != CipherSuite::TLS13_AES_128_CCM_8_SHA256
}

/// The protocol versions a configuration allows.
const VERSIONS: [&[&SupportedProtocolVersion]; 3] = [
    &[&version::TLS13],
    &[&version::TLS13, &version::TLS12],
    &[&version::TLS12],
];

/// One side's configuration choices.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Side {
    pub(crate) rustcrypto: bool,
    /// Which TLS 1.3 suites to keep, one bit each (TLS 1.2 suites stay).
    pub(crate) suites: u8,
    /// An index into [`VERSIONS`].
    pub(crate) versions: usize,
}

impl Side {
    pub(crate) fn read(input: &mut Input) -> Self {
        let byte = input.byte();
        Self {
            rustcrypto: byte & 1 != 0,
            versions: match byte >> 1 & 0x0f {
                0 => 2,
                1..=3 => 1,
                _ => 0,
            },
            suites: input.byte(),
        }
    }

    /// The provider with the chosen suites; whether DTLS 1.3 can use it.
    fn provider(&self) -> (CryptoProvider, bool) {
        let mut provider = provider(self.rustcrypto).clone();
        let mut tls13 = 0;
        provider.cipher_suites.retain(|suite| {
            if *suite.version() != version::TLS13 {
                return true;
            }
            tls13 += 1;
            self.suites & (1 << ((tls13 - 1) % 8)) != 0
        });
        let usable = VERSIONS[self.versions].contains(&&version::TLS13)
            && provider.cipher_suites.iter().any(dtls_suite);
        (provider, usable)
    }
}

/// The configurations of one session and what the harness expects of them.
pub(crate) struct Configs {
    pub(crate) client: Option<Arc<ClientConfig>>,
    pub(crate) server: Option<Arc<ServerConfig>>,
    /// Whether `dtls::ClientConnection::new` must succeed.
    pub(crate) client_usable: bool,
    /// Whether the server configuration suits DTLS 1.3 (cookies aside).
    pub(crate) server_usable: bool,
    /// Whether the server configuration has a cookie sealer.
    pub(crate) cookies: bool,
    /// Whether a handshake between the two can succeed.
    pub(crate) compatible: bool,
}

/// The one ALPN protocol of the server configurations of [`configs`].
pub(crate) const ALPN: &[u8] = b"dtls-fuzz";

/// The configuration choices of a session.
pub(crate) struct Choice {
    pub(crate) client: Side,
    pub(crate) server: Side,
    pub(crate) key_type: usize,
    /// The one group the server keeps, if any.
    pub(crate) server_group: Option<usize>,
    pub(crate) cookies: bool,
    pub(crate) defer: bool,
}

pub(crate) fn configs(choice: &Choice) -> Configs {
    configs_with(choice, false)
}

/// [`configs`] whose TLS 1.2 suites are the ECDHE AES-CBC ones alone, for
/// DTLS 1.2 with Encrypt-then-MAC (native provider; the RustCrypto one has
/// none, so its configurations keep no TLS 1.2 suite).
pub(crate) fn configs_tls12_cbc(choice: &Choice) -> Configs {
    configs_with(choice, true)
}

fn configs_with(choice: &Choice, tls12_cbc: bool) -> Configs {
    let pki = pki(choice.key_type);
    let (mut client_provider, client_usable) = choice.client.provider();
    let (mut server_provider, server_usable) = choice.server.provider();
    if tls12_cbc {
        for provider in [&mut client_provider, &mut server_provider] {
            provider
                .cipher_suites
                .retain(|s| *s.version() != version::TLS12 || s.is_tls12_block_cipher());
        }
    }
    if let Some(group) = choice.server_group {
        let groups: Vec<&'static dyn SupportedKxGroup> = server_provider.kx_groups.clone();
        server_provider.kx_groups = vec![groups[group % groups.len()]];
    }
    let shared_suite = client_provider.cipher_suites.iter().any(|c| {
        dtls_suite(c)
            && server_provider
                .cipher_suites
                .iter()
                .any(|s| s.suite() == c.suite())
    });
    let shared_group = server_provider.kx_groups.iter().any(|s| {
        client_provider
            .kx_groups
            .iter()
            .any(|c| c.name() == s.name())
    });
    let compatible = client_usable && server_usable && shared_suite && shared_group;

    let client_provider = Arc::new(client_provider);
    let client = ClientConfig::builder_with_provider(client_provider.clone())
        .with_protocol_versions(VERSIONS[choice.client.versions])
        .ok()
        .map(|builder| {
            let config = if choice.defer {
                let verifier =
                    WebPkiServerVerifier::builder_with_provider(pki.roots.clone(), client_provider)
                        .build()
                        .expect("verifier");
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(Defer(verifier)))
                    .with_no_client_auth()
            } else {
                builder
                    .with_root_certificates(pki.roots.clone())
                    .with_no_client_auth()
            };
            Arc::new(config)
        });
    let server = ServerConfig::builder_with_provider(Arc::new(server_provider))
        .with_protocol_versions(VERSIONS[choice.server.versions])
        .ok()
        .and_then(|builder| {
            builder
                .with_no_client_auth()
                .with_single_cert(
                    pki.chain.clone(),
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key.clone())),
                )
                .ok()
        })
        .map(|mut config| {
            let (cookies, ticketer) = sealers();
            if choice.cookies {
                config.hello_retry_cookies = Some(cookies.clone());
                config
                    .enable_dtls12_resumption()
                    .expect("DTLS 1.2 resumption context");
            }
            config.ticketer = ticketer.clone();
            // Negotiated only with a client that offers ALPN.
            config.alpn_protocols = vec![ALPN.to_vec()];
            Arc::new(config)
        });
    Configs {
        compatible: compatible && client.is_some() && server.is_some(),
        client,
        server,
        client_usable,
        server_usable,
        cookies: choice.cookies,
    }
}

/// Configurations for post-handshake client authentication on one
/// provider: a client with the `tls_conn` client certificate that offers it
/// when `offer` is set, and a cookie-sealing server that verifies it after
/// the handshake, with a lookup when `defer` is set.
pub(crate) fn pha_configs(
    rustcrypto: bool,
    offer: bool,
    defer: bool,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = crate::tls_conn::setup::Pki::get();
    let provider = Arc::new(provider(rustcrypto).clone());
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_root_certificates(pki.roots.clone())
        .with_client_auth_cert(pki.client_chain.clone(), pki.client_key())
        .expect("client credentials");
    client.enable_post_handshake_auth = offer;
    let verifier = WebPkiClientVerifier::builder_with_provider(pki.roots.clone(), provider.clone())
        .build()
        .expect("client verifier");
    let verifier: Arc<dyn ClientCertVerifier> = match defer {
        true => Arc::new(DeferClient(verifier)),
        false => verifier,
    };
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .expect("server credentials");
    server.request_client_auth_after_handshake = true;
    server.hello_retry_cookies = Some(sealers().0.clone());
    (Arc::new(client), Arc::new(server))
}

/// What an Encrypted Client Hello client offers in [`ech_configs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EchOffer {
    /// No ECH extension.
    None,
    /// The server's current keys: accepted.
    Current,
    /// Keys the server does not have: rejected.
    Stale,
    /// A GREASE extension.
    Grease,
}

impl EchOffer {
    pub(crate) const ALL: [Self; 4] = [Self::None, Self::Current, Self::Stale, Self::Grease];
}

/// The server's ECH keys and keys it does not have, made once per process.
/// The public name is `localhost`, so that a client whose offer is
/// rejected verifies the server's certificate and reports `RejectedEch`.
fn ech_keys() -> &'static [Arc<EchServerConfig>; 2] {
    static KEYS: OnceLock<[Arc<EchServerConfig>; 2]> = OnceLock::new();
    KEYS.get_or_init(|| {
        [1, 2].map(|config_id| {
            let key = EchServerKey::generate(config_id, "localhost", 32, ALL_SUPPORTED_SUITES)
                .expect("ECH key");
            Arc::new(EchServerConfig::new(vec![key]).expect("ECH keys"))
        })
    })
}

/// Configurations for Encrypted Client Hello over DTLS 1.3 on one provider
/// (HPKE is the native one's): a client making `offer` and a
/// cookie-sealing server with the ECH keys, which presents the `tls_conn`
/// `localhost` certificate.
pub(crate) fn ech_configs(
    rustcrypto: bool,
    offer: EchOffer,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = crate::tls_conn::setup::Pki::get();
    let provider = Arc::new(provider(rustcrypto).clone());
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_root_certificates(pki.roots.clone())
        .with_no_client_auth();
    let [current, stale] = ech_keys();
    let enable = |keys: &EchServerConfig| {
        EchMode::Enable(EchConfig::new(keys.ech_config_list(), ALL_SUPPORTED_SUITES).expect("ECH"))
    };
    client.ech_mode = match offer {
        EchOffer::None => None,
        EchOffer::Current => Some(enable(current)),
        EchOffer::Stale => Some(enable(stale)),
        EchOffer::Grease => Some(EchMode::Grease(
            EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).expect("GREASE"),
        )),
    };
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .expect("server credentials");
    server.ech = Some(current.clone());
    server.hello_retry_cookies = Some(sealers().0.clone());
    server.send_tls13_tickets = 0;
    (Arc::new(client), Arc::new(server))
}

/// The ECH keys of [`ech_configs`]' server, and the stale ones.
pub(crate) fn ech_server_keys() -> (Arc<EchServerConfig>, Arc<EchServerConfig>) {
    let [current, stale] = ech_keys();
    (current.clone(), stale.clone())
}

/// A back-end server of ECH split mode (`ech_backend`) with cookies, for
/// the inner name `localhost`, on one provider.
pub(crate) fn ech_backend_config(rustcrypto: bool) -> Arc<ServerConfig> {
    let pki = crate::tls_conn::setup::Pki::get();
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider(rustcrypto).clone()))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .expect("server credentials");
    server.ech_backend = true;
    server.hello_retry_cookies = Some(sealers().0.clone());
    server.send_tls13_tickets = 0;
    Arc::new(server)
}

pub(crate) fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").expect("name")
}

/// A query for an OCSP response the harness supplies: `[1]` is good, `[2]`
/// asks once more (and anything then passes as indeterminate), everything
/// else fails.
fn deferred() -> RevocationCheck {
    let again = |_| {
        Ok(RevocationCheck::Complete(Some(
            RevocationStatus::Indeterminate,
        )))
    };
    RevocationCheck::pending(
        [0; 32],
        vec![],
        vec![0x30, 0],
        move |response| match response {
            RevocationResponse::Der(bytes) if bytes == [1] => {
                Ok(RevocationCheck::Complete(Some(RevocationStatus::Good)))
            }
            RevocationResponse::Der(bytes) if bytes == [2] => Ok(RevocationCheck::pending(
                [1; 32],
                vec![],
                vec![0x30, 0],
                again,
            )),
            _ => Err(CertificateError::UnknownRevocationStatus.into()),
        },
    )
}

/// A client certificate verifier that verifies, then asks as [`deferred`]
/// tells.
#[derive(Debug)]
struct DeferClient(Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for DeferClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.0.verify_client_cert(end, chain, now)
    }

    fn verify_client_cert_with_evidence(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_client_cert(end, chain, now)?;
        Ok(deferred())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(msg, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(msg, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// A verifier that verifies, then asks as [`deferred`] tells.
#[derive(Debug)]
struct Defer(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for Defer {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        staple: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.0.verify_server_cert(end, chain, name, staple, now)
    }

    fn verify_server_cert_with_evidence(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_server_cert(end, chain, name, &[], now)?;
        Ok(deferred())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(msg, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(msg, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// The connection ID routing key that the split-mode harnesses share
/// between the client-facing server and the back-end server, on one
/// provider.
pub(crate) fn routing_key(rustcrypto: bool) -> browntls_core::dtls::ConnectionIdRoutingKey {
    browntls_core::dtls::ConnectionIdRoutingKey::new(&[0x5a; 32], provider(rustcrypto))
        .expect("routing key")
}

/// The path bounds of ECH split mode with connection ID routing, from one
/// input byte: `max_paths` 1 + byte modulo 4, `path_interval` (none,
/// 100 ms, a second, a day) from bits 2 and 3, and
/// `max_new_paths_per_second` (64, 1, 2, 4096) from bits 4 and 5.
pub(crate) fn path_limits(byte: u8) -> (usize, std::time::Duration, usize) {
    let interval = [0, 100, 1_000, 86_400_000][usize::from(byte >> 2 & 3)];
    (
        1 + usize::from(byte % 4),
        std::time::Duration::from_millis(interval),
        [64, 1, 2, 4096][usize::from(byte >> 4 & 3)],
    )
}

/// The routing key a back-end server changes to while serving: another
/// secret under key ID 5.
pub(crate) fn second_routing_key(rustcrypto: bool) -> browntls_core::dtls::ConnectionIdRoutingKey {
    browntls_core::dtls::ConnectionIdRoutingKey::new(&[0xa5; 32], provider(rustcrypto))
        .and_then(|key| key.with_key_id(5))
        .expect("routing key")
}

/// A back-end server's settings with routed connection IDs under `key` and
/// return routability checks (RFC 9853), so that its clients can move
/// through the client-facing server.
pub(crate) fn routed_backend_settings(
    key: browntls_core::dtls::ConnectionIdRoutingKey,
) -> browntls_core::dtls::Settings {
    let len = browntls_core::dtls::ConnectionIdRoutingKey::CID_LEN;
    browntls_core::dtls::Settings::default()
        .with_return_routability_checks(
            browntls_core::dtls::ConnectionIdPolicy::new(len, true).expect("policy"),
        )
        .with_connection_id_routing(key)
}

/// A split-mode client's settings for a routed back-end server: its own
/// connection IDs and return routability checks.
pub(crate) fn routed_client_settings() -> browntls_core::dtls::Settings {
    browntls_core::dtls::Settings::default().with_return_routability_checks(
        browntls_core::dtls::ConnectionIdPolicy::new(8, true).expect("policy"),
    )
}

/// A datagram that names connection ID `id` in a DTLS 1.3 unified header,
/// with a record no one can authenticate: what anyone who saw the ID can
/// send from any address.
pub(crate) fn forged_with_id(id: &[u8]) -> Vec<u8> {
    let mut datagram = vec![0x3c];
    datagram.extend_from_slice(id);
    datagram.extend_from_slice(&[0, 7, 0, 24]);
    datagram.extend_from_slice(&[0xa5; 24]);
    datagram
}
