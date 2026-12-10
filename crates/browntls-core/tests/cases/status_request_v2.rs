// Shared cases, included by `tests/status_request_v2.rs` (RustCrypto
// provider) and `tests/status_request_v2_native.rs` (native provider): the
// `status_request_v2` extension and `ocsp_multi` CertificateStatus of
// RFC 6961, negotiated in TLS 1.2 and DTLS 1.2 only. Provider items are
// reached through the including target's `prov` module.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::{
    CertificateIdentity, HandshakeSignatureValid, ServerCertVerificationContext,
    ServerCertVerified, ServerCertVerifier, ServerCertificateVerification,
};
use browntls_core::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use browntls_core::revocation::{PeerEvidence, RevocationPolicy};
use browntls_core::sign::{CertifiedKey, SingleCertAndKey};
use browntls_core::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct,
    DistinguishedName, Error, HandshakeKind, InvalidMessage, PeerMisbehaved, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, SupportedProtocolVersion,
    version,
};
use browntls_pki::Cert;
use browntls_pki::ocsp::{CertId, CertIdHash, CertIdHashers};
use common::hello_wire::*;
use common::*;
use ocsp_wire as wire;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};

const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_STATUS_REQUEST_V2: u16 = 0x0011;

const TLS12: &[&SupportedProtocolVersion] = &[&version::TLS12];
const BOTH: &[&SupportedProtocolVersion] = &[&version::TLS13, &version::TLS12];

/// The `status_request_v2` body a browntls client sends: `ocsp_multi`,
/// then `ocsp`, each with an empty `OCSPStatusRequest`.
const OFFER: &[u8] = &[0, 14, 2, 0, 4, 0, 0, 0, 0, 1, 0, 4, 0, 0, 0, 0];

// ------------------------------------------------------------------ fixture

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name.push(DnType::CommonName, name);
    params
}

fn p256() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

/// The end entity's serial number.
const LEAF_SERIAL: &[u8] = &[0x7a, 0x01, 0x02, 0x03];

/// A root CA, an intermediate CA it issued, and a server certificate for
/// `localhost` that the intermediate issued; ECDSA P-256 throughout. The
/// server sends the end entity and the intermediate.
struct Pki {
    root: CertifiedIssuer<'static, KeyPair>,
    intermediate: CertifiedIssuer<'static, KeyPair>,
    leaf: CertificateDer<'static>,
    leaf_key: Vec<u8>,
}

impl Pki {
    fn new() -> Self {
        let root = CertifiedIssuer::self_signed(ca_params("RFC 6961 test root"), p256()).unwrap();
        let intermediate =
            CertifiedIssuer::signed_by(ca_params("RFC 6961 test intermediate"), p256(), &root)
                .unwrap();
        let names = ["localhost", "testserver.example"];
        let mut params =
            CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                .unwrap();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        params.serial_number = Some(rcgen::SerialNumber::from(LEAF_SERIAL.to_vec()));
        let key = p256();
        let leaf = params.signed_by(&key, &*intermediate).unwrap();
        Self {
            root,
            intermediate,
            leaf: CertificateDer::from(leaf.der().to_vec()),
            leaf_key: key.serialize_der(),
        }
    }

    fn intermediate_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.intermediate.der().to_vec())
    }

    fn chain(&self) -> Vec<CertificateDer<'static>> {
        vec![self.leaf.clone(), self.intermediate_der()]
    }

    fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.root.der().to_vec()))
            .unwrap();
        Arc::new(roots)
    }

    /// The server's credential, with `responses[i]` stapled for the
    /// chain's certificate `i`.
    fn key(&self, responses: &[Option<Vec<u8>>]) -> Arc<CertifiedKey> {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.clone()));
        let mut key = CertifiedKey::from_der(self.chain(), key, &provider()).unwrap();
        for (index, response) in responses.iter().enumerate() {
            key.set_ocsp_for(index, response.clone()).unwrap();
        }
        Arc::new(key)
    }

    /// A signed OCSP response about the chain's certificate `index` (0 the
    /// end entity, 1 the intermediate) from its issuer: "good", or
    /// "revoked" an hour ago.
    fn ocsp(&self, index: usize, revoked: bool) -> Vec<u8> {
        self.ocsp_with(index, revoked, true)
    }

    /// As [`Self::ocsp`], with `nextUpdate` only when `next_update` is set.
    fn ocsp_with(&self, index: usize, revoked: bool, next_update: bool) -> Vec<u8> {
        let (subject, issuer) = match index {
            0 => (self.leaf.clone(), &self.intermediate),
            _ => (self.intermediate_der(), &self.root),
        };
        let issuer_der = CertificateDer::from(issuer.der().to_vec());
        let issuer_cert = Cert::try_from(&issuer_der).unwrap();
        let hashers = CertIdHashers {
            sha1: None,
            sha256: Some(digests().sha256),
        };
        let cert_id = CertId::new(
            CertIdHash::Sha256,
            &hashers,
            &Cert::try_from(&subject).unwrap(),
            issuer_cert.subject_public_key_info().as_ref(),
        )
        .unwrap();
        let now = now_secs();
        let mut single = wire::Single::for_cert(&cert_id, now - 3600, now + 86_400);
        if revoked {
            single.status = wire::revoked(now - 3600, None);
        }
        if !next_update {
            single.next_update = None;
        }
        wire::Response {
            version: None,
            responder_id: wire::tlv(0xa1, &wire::tlv(0x30, issuer_cert.subject())),
            produced_at: now - 3600,
            singles: vec![single],
            extensions: Vec::new(),
            certs: Vec::new(),
        }
        .signed_by(issuer.key())
    }

    /// A WebPKI verifier for the root, with `policy` if any.
    fn webpki(&self, policy: Option<RevocationPolicy>) -> Arc<dyn ServerCertVerifier> {
        let builder = WebPkiServerVerifier::builder_with_provider(self.roots(), provider());
        match policy {
            Some(policy) => builder.with_revocation_policy(policy).build().unwrap(),
            None => builder.build().unwrap(),
        }
    }
}

/// Wraps a verifier and records, per verification, the stapled OCSP
/// response of each certificate.
#[derive(Debug)]
struct Recording {
    inner: Arc<dyn ServerCertVerifier>,
    seen: Mutex<Vec<Vec<Option<Vec<u8>>>>>,
}

impl Recording {
    fn new(inner: Arc<dyn ServerCertVerifier>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn seen(&self) -> Vec<Vec<Option<Vec<u8>>>> {
        self.seen.lock().unwrap().clone()
    }

    /// The evidence of the only verification so far.
    fn only(&self) -> Vec<Option<Vec<u8>>> {
        let seen = self.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        seen.into_iter().next().unwrap()
    }
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        panic!("the client must use verify_server_cert_with_context");
    }

    fn verify_server_cert_with_context(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        context: ServerCertVerificationContext,
    ) -> Result<ServerCertificateVerification, Error> {
        self.seen.lock().unwrap().push(
            evidence
                .iter()
                .map(|entry| entry.ocsp.map(<[u8]>::to_vec))
                .collect(),
        );
        self.inner.verify_server_cert_with_context(
            end_entity,
            intermediates,
            identity,
            evidence,
            now,
            context,
        )
    }

    fn revocation_enabled(&self) -> bool {
        self.inner.revocation_enabled()
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        None
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

fn client(
    verifier: Arc<Recording>,
    versions: &[&'static SupportedProtocolVersion],
    enable: bool,
) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.enable_status_request_v2 = enable;
    config
}

fn server(
    key: Arc<CertifiedKey>,
    versions: &[&'static SupportedProtocolVersion],
    enable: bool,
) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
    config.enable_status_request_v2 = enable;
    config
}

fn connect(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

// ------------------------------------------------------------ wire editing

/// The handshake messages of a flight of unprotected handshake records,
/// each with its four-byte header.
fn handshake_messages(flight: &[u8]) -> Vec<Vec<u8>> {
    let mut body = Vec::new();
    let mut rest = flight;
    while let Some((typ, payload)) = first_record(rest) {
        assert_eq!(typ, 22, "not an unprotected handshake flight");
        body.extend_from_slice(payload);
        rest = &rest[5 + payload.len()..];
    }
    assert!(rest.is_empty());
    let mut out = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let len = (usize::from(body[at + 1]) << 16)
            | (usize::from(body[at + 2]) << 8)
            | usize::from(body[at + 3]);
        out.push(body[at..at + 4 + len].to_vec());
        at += 4 + len;
    }
    out
}

/// `messages` as a flight, one TLS 1.2 record each.
fn flight_of(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for message in messages {
        out.extend_from_slice(&[22, 3, 3]);
        out.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
        out.extend_from_slice(message);
    }
    out
}

/// A handshake message of type `typ` with `body`.
fn message(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![typ];
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// An `ocsp_multi` CertificateStatus message with `responses`.
fn ocsp_multi(responses: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for response in responses {
        list.extend_from_slice(&u32::try_from(response.len()).unwrap().to_be_bytes()[1..]);
        list.extend_from_slice(response);
    }
    let mut body = vec![2];
    body.extend_from_slice(&u32::try_from(list.len()).unwrap().to_be_bytes()[1..]);
    body.extend_from_slice(&list);
    message(22, &body)
}

/// Applies `edit` to a hello message as hello_wire sees it (in a record of
/// its own) and returns the message.
fn edit_hello(hello: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut record = flight_of(&[hello.to_vec()]);
    edit(&mut record);
    record[5..].to_vec()
}

/// Runs the first flights: the ClientHello (edited by `edit_client`) to
/// the server, and returns the server's first flight, its messages for
/// `edit_server` to change before the client reads them. Then finishes
/// the handshake as far as it goes and returns both results.
fn run_edited(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    edit_client: impl FnOnce(&mut Vec<u8>),
    edit_server: impl FnOnce(&mut Vec<Vec<u8>>),
) -> (Result<(), Error>, Result<(), Error>) {
    let mut hello = take_flight(client);
    edit_client(&mut hello);
    give(server, &hello);
    if let Err(err) = server.process_new_packets() {
        return (Ok(()), Err(err));
    }
    let mut messages = handshake_messages(&take_flight(server));
    edit_server(&mut messages);
    give(client, &flight_of(&messages));
    if let Err(err) = client.process_new_packets() {
        return (Err(err), Ok(()));
    }
    do_handshake_until_error(client, server)
}

/// The fatal alert `conn` sends after failing.
fn alert_sent<D: browntls_core::SideData>(
    conn: &mut browntls_core::ConnectionCommon<D>,
) -> Option<u8> {
    fatal_alert(&take_flight(conn))
}

include!("status_request_v2/negotiation.rs");
include!("status_request_v2/failures.rs");
include!("status_request_v2/revocation.rs");
include!("status_request_v2/transports.rs");
