//! Encrypted Client Hello (RFC 9849) with a server that authenticates with
//! ML-DSA (`draft-ietf-tls-mldsa-06`), under the library's post-quantum
//! defaults: TLS 1.3 alone, X25519MLKEM768 alone and the ML-DSA signature
//! schemes (`native::default_provider`).
//!
//! An accepted offer is answered by the backend name's ML-DSA certificate
//! and `CertificateVerify`, all protected by keys the outer ClientHello
//! never saw. A rejected offer is answered by the public name's
//! certificate, which the client must authenticate before it trusts the
//! retry configurations (§6.1.6); here that certificate is the ML-DSA one.
//! The DTLS 1.3 cases are in `dtls_ech.rs`.

use std::sync::Arc;

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::ServerCertVerifier as _;
use browntls_core::crypto::CryptoProvider;
use browntls_core::crypto::native::hpke::ALL_SUPPORTED_SUITES;
use browntls_core::ech::{EchConfig, EchMode, EchServerConfig, EchServerKey, EchStatus};
use browntls_core::pki_types::{CertificateDer, ServerName};
use browntls_core::server::ResolvesServerCertUsingSni;
use browntls_core::sign::CertifiedKey;
use browntls_core::{
    ClientConfig, ClientConnection, ConnectionCommon, Error, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SideData, SignatureScheme,
};

use crate::common::hello_wire::take_flight;
use crate::common::{
    KeyType, SchemeRecordingClientVerifier, SchemeRecordingServerVerifier, gen_chain,
    send_and_receive,
};
use crate::identity::{Identity, scheme};
use crate::ml_dsa::{SETS, Set};
use crate::support::Purpose;

/// The name of every ML-DSA server certificate (`support::Purpose::Server`).
pub(crate) const ML_DSA_NAME: &str = "example.com";
/// The name of the classical (Ed25519) certificate.
pub(crate) const CLASSICAL_NAME: &str = "classical.example";

/// The library's defaults, untouched: ML-DSA is among their signature
/// schemes and key loaders.
pub(crate) fn pq_defaults() -> Arc<CryptoProvider> {
    Arc::new(crate::prov::library_default_provider())
}

/// A server with an ML-DSA certificate for [`ML_DSA_NAME`] and an Ed25519
/// one for [`CLASSICAL_NAME`]; either can be the backend or the public
/// name of its ECH configuration.
pub(crate) struct EchSetup {
    pub(crate) ml_dsa: Identity,
    classical: crate::common::Chain,
    /// The client's verifier: the server's `CertificateVerify` schemes.
    pub(crate) server_auth: Arc<SchemeRecordingServerVerifier>,
}

impl EchSetup {
    pub(crate) fn new(set: Set) -> Self {
        let ml_dsa = Identity::new(set, Purpose::Server);
        let classical = gen_chain(
            KeyType::Ed25519,
            &[CLASSICAL_NAME],
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        );
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ml_dsa.chain.root.clone()))
            .unwrap();
        roots.add(classical.ca.clone()).unwrap();
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), pq_defaults())
            .build()
            .unwrap();
        let offer = inner.supported_verify_schemes();
        assert!(offer.contains(&scheme(set)));
        let server_auth = SchemeRecordingServerVerifier::new(inner, &offer);
        Self {
            ml_dsa,
            classical,
            server_auth,
        }
    }

    fn resolver(&self) -> Arc<ResolvesServerCertUsingSni> {
        let provider = pq_defaults();
        let mut resolver = ResolvesServerCertUsingSni::new();
        let ml_dsa =
            CertifiedKey::from_der(self.ml_dsa.served(), self.ml_dsa.private_key(), &provider)
                .unwrap();
        resolver.add(ML_DSA_NAME, ml_dsa).unwrap();
        let classical = CertifiedKey::from_der(
            self.classical.cert_chain(),
            self.classical.private_key(),
            &provider,
        )
        .unwrap();
        resolver.add(CLASSICAL_NAME, classical).unwrap();
        Arc::new(resolver)
    }

    /// A server with `ech`, requiring a client certificate checked by
    /// `client_auth` when given.
    pub(crate) fn server(
        &self,
        ech: &Arc<EchServerConfig>,
        client_auth: Option<Arc<SchemeRecordingClientVerifier>>,
    ) -> ServerConfig {
        let builder = ServerConfig::builder_with_provider(pq_defaults())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = match client_auth {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_cert_resolver(self.resolver());
        config.ech = Some(ech.clone());
        config
    }

    /// A client offering ECH with `list`, authenticating with `client`
    /// when given.
    pub(crate) fn client(&self, list: &[u8], client: Option<&Identity>) -> ClientConfig {
        let builder = ClientConfig::builder_with_provider(pq_defaults())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(self.server_auth.clone());
        let mut config = match client {
            Some(id) => builder
                .with_client_auth_cert(id.served(), id.private_key())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.ech_mode = Some(EchMode::Enable(
            EchConfig::new(list, ALL_SUPPORTED_SUITES).unwrap(),
        ));
        config
    }
}

/// ECH keys whose configuration names `public_name`.
pub(crate) fn ech_keys(config_id: u8, public_name: &str) -> Arc<EchServerConfig> {
    let key = EchServerKey::generate(config_id, public_name, 32, ALL_SUPPORTED_SUITES).unwrap();
    Arc::new(EchServerConfig::new(vec![key]).unwrap())
}

fn connect(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(Arc::new(client), ServerName::try_from(ML_DSA_NAME).unwrap())
            .unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

/// Gives `bytes` to `to`, processing them as often as its receive buffer
/// fills: an ML-DSA-87 flight is larger than one read buffer, and
/// `common::transfer` would drop what the receiver does not take.
fn feed<B: SideData>(to: &mut ConnectionCommon<B>, mut bytes: &[u8]) -> Result<(), Error> {
    for _ in 0..1000 {
        if bytes.is_empty() {
            break;
        }
        match to.read_tls(&mut bytes) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Other => {
                to.process_new_packets()?;
            }
            Err(e) => panic!("read_tls failed: {e}"),
        }
    }
    assert!(bytes.is_empty(), "the receiver took no more data");
    to.process_new_packets()?;
    Ok(())
}

/// Moves whole flights until both handshakes are complete, returning the
/// first error of either side.
fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        feed(server, &take_flight(client))?;
        feed(client, &take_flight(server))?;
    }
    panic!("the handshake did not complete")
}

/// What an accepted offer to the ML-DSA backend name shows on both sides.
fn assert_accepted(client: &mut ClientConnection, server: &mut ServerConnection) {
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert_eq!(server.ech_status(), EchStatus::Accepted);
    assert_eq!(server.server_name(), Some(ML_DSA_NAME));
    for side in [client.protocol_version(), server.protocol_version()] {
        assert_eq!(side, Some(ProtocolVersion::TLSv1_3));
    }
    for side in [
        client.negotiated_key_exchange_group(),
        server.negotiated_key_exchange_group(),
    ] {
        assert_eq!(side.map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
    }
    assert_eq!(send_and_receive(client, server, b"hidden"), b"hidden");
    assert_eq!(send_and_receive(server, client, b"reply"), b"reply");
}

#[test]
fn ech_is_accepted_by_an_ml_dsa_server_of_every_parameter_set() {
    for set in SETS {
        let setup = EchSetup::new(set);
        let keys = ech_keys(1, CLASSICAL_NAME);
        let (mut client, mut server) = connect(
            setup.client(keys.ech_config_list(), None),
            setup.server(&keys, None),
        );
        handshake(&mut client, &mut server).unwrap();
        assert_accepted(&mut client, &mut server);
        assert_eq!(setup.server_auth.seen(), [scheme(set)], "{set:?}");
        assert_eq!(
            client.peer_certificates().unwrap(),
            setup.ml_dsa.served(),
            "{set:?}"
        );
    }
}

/// Both sides authenticate with ML-DSA-87: the client's Certificate and
/// CertificateVerify are in the inner handshake too.
#[test]
fn ech_with_mutual_ml_dsa_87_authentication() {
    let setup = EchSetup::new(Set::MlDsa87);
    let client_id = Identity::new(Set::MlDsa87, Purpose::Client);
    let client_auth = client_id.client_verifier();
    let keys = ech_keys(2, CLASSICAL_NAME);
    let (mut client, mut server) = connect(
        setup.client(keys.ech_config_list(), Some(&client_id)),
        setup.server(&keys, Some(client_auth.clone())),
    );
    handshake(&mut client, &mut server).unwrap();
    assert_accepted(&mut client, &mut server);
    assert_eq!(setup.server_auth.seen(), [SignatureScheme::ML_DSA_87]);
    assert_eq!(client_auth.seen(), [SignatureScheme::ML_DSA_87]);
    assert_eq!(server.peer_certificates().unwrap(), client_id.served());
}

/// A stale configuration is rejected. The server answers as its public
/// name, the ML-DSA one here, and the client checks that ML-DSA-87
/// signature before it reports the retry configurations, with which the
/// next connection is accepted (now to the Ed25519 backend name).
#[test]
fn ech_rejection_is_authenticated_with_the_public_names_ml_dsa_key() {
    let setup = EchSetup::new(Set::MlDsa87);
    let keys = ech_keys(3, ML_DSA_NAME);
    let stale = ech_keys(4, ML_DSA_NAME);
    let mut client = ClientConnection::new(
        Arc::new(setup.client(stale.ech_config_list(), None)),
        ServerName::try_from(CLASSICAL_NAME).unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::new(setup.server(&keys, None))).unwrap();
    let result = handshake(&mut client, &mut server);
    let Err(Error::RejectedEch(rejected)) = result else {
        panic!("expected an authenticated rejection, got {result:?}");
    };
    assert_eq!(server.ech_status(), EchStatus::Rejected);
    assert_eq!(server.server_name(), Some(ML_DSA_NAME));
    assert_eq!(setup.server_auth.seen(), [SignatureScheme::ML_DSA_87]);
    assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));

    let mut client = ClientConnection::new(
        Arc::new(setup.client(rejected.retry_configs().unwrap(), None)),
        ServerName::try_from(CLASSICAL_NAME).unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::new(setup.server(&keys, None))).unwrap();
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert_eq!(server.server_name(), Some(CLASSICAL_NAME));
    assert_eq!(
        setup.server_auth.seen(),
        [SignatureScheme::ML_DSA_87, SignatureScheme::ED25519]
    );
}
