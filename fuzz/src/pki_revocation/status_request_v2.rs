//! RFC 6961 `status_request_v2` over TLS 1.2 handshakes on a three-level
//! chain: the fuzzer chooses whether each side enables the extension, what
//! the server staples for each certificate, and the client's revocation
//! policy, and may replace the client's extension body or the server's
//! CertificateStatus with its own bytes. Independent models of the
//! extension and of the server's choice say what the client's verifier
//! must see.

use std::sync::{Arc, Mutex, OnceLock};

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::{
    CertificateIdentity, HandshakeSignatureValid, ServerCertVerificationContext,
    ServerCertVerified, ServerCertVerifier, ServerCertificateVerification,
};
use browntls_core::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use browntls_core::revocation::{PeerEvidence, RevocationDigests, RevocationPolicy};
use browntls_core::sign::{CertifiedKey, SingleCertAndKey};
use browntls_core::{
    CertificateError, ClientConfig, ClientConnection, ConnectionCommon, DigitallySignedStruct,
    Error, PeerMisbehaved, RootCertStore, ServerConfig, ServerConnection, SideData,
    SignatureScheme, version,
};
use browntls_pki::Cert;
use browntls_pki::ocsp::{CertId, CertIdHash, CertIdHashers};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

use super::fixtures::{Clock, NEXT_UPDATE, THIS_UPDATE, wire};
use crate::connection::provider;
use crate::input::Input;

#[path = "../../../crates/browntls-core/tests/common/hello_wire.rs"]
#[allow(dead_code)]
mod hello_wire;

const EXT_STATUS_REQUEST_V2: u16 = 0x0011;
const CERTIFICATE_STATUS: u8 = 22;
/// Keeps an edited ClientHello inside one record.
const MAX_BODY: usize = 1024;

/// Root, intermediate and `localhost` end entity, with a good and a
/// revoked response for each certificate the server sends.
struct Chain {
    root: CertificateDer<'static>,
    sent: [CertificateDer<'static>; 2],
    key: Vec<u8>,
    /// `responses[index][revoked]`.
    responses: [[Vec<u8>; 2]; 2],
}

fn ca(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.distinguished_name.push(DnType::CommonName, name);
    params
}

impl Chain {
    fn get() -> &'static Self {
        static CHAIN: OnceLock<Chain> = OnceLock::new();
        CHAIN.get_or_init(Self::new)
    }

    fn new() -> Self {
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root_params = ca("RFC 6961 fuzz root");
        let root = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::new(root_params, root_key);

        let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let inter_params = ca("RFC 6961 fuzz intermediate");
        let inter = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
        let inter_issuer = Issuer::new(inter_params, inter_key);

        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&key, &inter_issuer).unwrap();

        let root: CertificateDer<'static> = root.der().to_vec().into();
        let inter: CertificateDer<'static> = inter.der().to_vec().into();
        let leaf: CertificateDer<'static> = leaf.der().to_vec().into();
        let signed = |subject: &CertificateDer<'_>,
                      issuer_der: &CertificateDer<'_>,
                      issuer: &Issuer<'_, KeyPair>,
                      revoked: bool| {
            let issuer_cert = Cert::try_from(issuer_der).unwrap();
            let hashers = CertIdHashers {
                sha1: None,
                sha256: Some(RevocationDigests::native().sha256),
            };
            let cert_id = CertId::new(
                CertIdHash::Sha256,
                &hashers,
                &Cert::try_from(subject).unwrap(),
                issuer_cert.subject_public_key_info().as_ref(),
            )
            .unwrap();
            let mut single = wire::Single::for_cert(&cert_id, THIS_UPDATE, NEXT_UPDATE);
            if revoked {
                single.status = wire::revoked(THIS_UPDATE, None);
            }
            wire::Response {
                version: None,
                responder_id: wire::tlv(0xa1, &wire::tlv(0x30, issuer_cert.subject())),
                produced_at: THIS_UPDATE,
                singles: vec![single],
                extensions: Vec::new(),
                certs: Vec::new(),
            }
            .signed_by(issuer.key())
        };
        let responses = [
            [false, true].map(|revoked| signed(&leaf, &inter, &inter_issuer, revoked)),
            [false, true].map(|revoked| signed(&inter, &root, &root_issuer, revoked)),
        ];
        Self {
            root,
            sent: [leaf, inter],
            key: key.serialize_der(),
            responses,
        }
    }
}

/// What the server staples for one certificate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Staple {
    None,
    Good,
    Revoked,
    /// Not an OCSP response.
    Garbage,
}

impl Staple {
    fn bytes(self, chain: &Chain, index: usize) -> Option<Vec<u8>> {
        match self {
            Self::None => None,
            Self::Good => Some(chain.responses[index][0].clone()),
            Self::Revoked => Some(chain.responses[index][1].clone()),
            Self::Garbage => Some(b"not an OCSP response".to_vec()),
        }
    }
}

/// Records the stapled response of each certificate, per verification.
#[derive(Debug)]
struct Recording {
    inner: Arc<dyn ServerCertVerifier>,
    seen: Mutex<Vec<Vec<Option<Vec<u8>>>>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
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
        self.seen
            .lock()
            .unwrap()
            .push(normalise(evidence.iter().map(|entry| entry.ocsp)));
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
}

/// Per-certificate responses without the trailing certificates that have
/// none; an empty response counts as none.
fn normalise<'a>(responses: impl Iterator<Item = Option<&'a [u8]>>) -> Vec<Option<Vec<u8>>> {
    let mut out: Vec<Option<Vec<u8>>> = responses
        .map(|response| response.filter(|r| !r.is_empty()).map(<[u8]>::to_vec))
        .collect();
    while out.last() == Some(&None) {
        out.pop();
    }
    out
}

// ------------------------------------------------------------------- model

/// Splits a 16-bit length-prefixed field off `bytes`.
fn take16(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes(*len));
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// Splits a 24-bit length-prefixed field off `bytes`.
fn take24(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<3>()?;
    let len = usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]);
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// RFC 6961 §2.2 `OCSPStatusRequest`: non-empty `ResponderID`s, then
/// extensions, then nothing.
fn ocsp_status_request(body: &[u8]) -> bool {
    let Some((mut ids, rest)) = take16(body) else {
        return false;
    };
    while !ids.is_empty() {
        match take16(ids) {
            Some((id, more)) if !id.is_empty() => ids = more,
            _ => return false,
        }
    }
    matches!(take16(rest), Some((_, [])))
}

/// The status types of a well-formed `CertificateStatusRequestListV2`
/// that is the whole extension body.
fn offered(body: &[u8]) -> Option<Vec<u8>> {
    let (mut list, []) = take16(body)? else {
        return None;
    };
    let mut types = Vec::new();
    while let Some((&status_type, rest)) = list.split_first() {
        let (request, rest) = take16(rest)?;
        if matches!(status_type, 1 | 2) && !ocsp_status_request(request) {
            return None;
        }
        types.push(status_type);
        list = rest;
    }
    (!types.is_empty()).then_some(types)
}

/// The responses of a well-formed `ocsp_multi` CertificateStatus body.
fn ocsp_multi(body: &[u8]) -> Option<Vec<&[u8]>> {
    let (2, rest) = body.split_first()? else {
        return None;
    };
    let (mut list, []) = take24(rest)? else {
        return None;
    };
    let mut out = Vec::new();
    while !list.is_empty() {
        let (entry, rest) = take24(list)?;
        out.push(entry);
        list = rest;
    }
    (!out.is_empty()).then_some(out)
}

/// What the server answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Answer {
    None,
    /// `status_request`, with the end entity's response.
    V1,
    /// `status_request_v2` with an `ocsp` CertificateStatus.
    V2Ocsp,
    /// `status_request_v2` with an `ocsp_multi` CertificateStatus.
    V2Multi,
}

/// The server's choice: the first of the client's v2 types it has
/// responses for, else `status_request` if it has the end entity's.
fn answer(offer: Option<&[u8]>, staples: &[Option<Vec<u8>>; 2]) -> Answer {
    for status_type in offer.unwrap_or_default() {
        match status_type {
            2 if staples.iter().any(Option::is_some) => return Answer::V2Multi,
            1 if staples[0].is_some() => return Answer::V2Ocsp,
            _ => {}
        }
    }
    if staples[0].is_some() {
        Answer::V1
    } else {
        Answer::None
    }
}

/// What the verifier sees after `answer`.
fn evidence(answer: Answer, staples: &[Option<Vec<u8>>; 2]) -> Vec<Option<Vec<u8>>> {
    match answer {
        Answer::None => Vec::new(),
        Answer::V1 | Answer::V2Ocsp => vec![staples[0].clone()],
        Answer::V2Multi => normalise(staples.iter().map(Option::as_deref)),
    }
}

// ----------------------------------------------------------------- driving

fn take<D: SideData>(from: &mut ConnectionCommon<D>) -> Vec<u8> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    bytes
}

fn give<D: SideData>(to: &mut ConnectionCommon<D>, mut bytes: &[u8]) -> Result<(), Error> {
    while !bytes.is_empty() {
        if to.read_tls(&mut bytes).unwrap_or(0) == 0 {
            break;
        }
        to.process_new_packets()?;
    }
    Ok(())
}

/// Splits a flight of unprotected handshake records into its messages.
fn messages(flight: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut body = Vec::new();
    let mut rest = flight;
    while let Some((&[22, 3, 3, hi, lo], tail)) = rest.split_first_chunk::<5>() {
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        body.extend_from_slice(tail.get(..len)?);
        rest = &tail[len..];
    }
    let mut out = Vec::new();
    let mut at = &body[..];
    while let Some((&typ, tail)) = at.split_first() {
        let (message, more) = take24(tail)?;
        let mut whole = vec![typ];
        whole.extend_from_slice(&tail[..3]);
        whole.extend_from_slice(message);
        out.push(whole);
        at = more;
    }
    (rest.is_empty()).then_some(out)
}

/// `messages` as a flight, one record each.
fn flight(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for message in messages {
        out.extend_from_slice(&[22, 3, 3]);
        out.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
        out.extend_from_slice(message);
    }
    out
}

fn configs(
    chain: &Chain,
    client_on: bool,
    server_on: bool,
    policy: u8,
    staples: &[Option<Vec<u8>>; 2],
) -> (ClientConfig, Arc<Recording>, ServerConfig) {
    let provider = provider(false);
    let mut roots = RootCertStore::empty();
    roots.add(chain.root.clone()).unwrap();
    let builder = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    let leaf_only = RevocationPolicy::new(RevocationDigests::native());
    let inner = match policy {
        0 => builder.build(),
        1 => builder.with_revocation_policy(leaf_only).build(),
        2 => builder
            .with_revocation_policy(leaf_only.check_full_chain())
            .build(),
        _ => builder
            .with_revocation_policy(leaf_only.check_full_chain().best_effort())
            .build(),
    }
    .unwrap();
    let verifier = Arc::new(Recording {
        inner,
        seen: Mutex::new(Vec::new()),
    });
    let mut client = ClientConfig::builder_with_details(provider.clone(), Arc::new(Clock))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    client.enable_status_request_v2 = client_on;

    let key = PrivatePkcs8KeyDer::from(chain.key.clone());
    let mut key = CertifiedKey::from_der(chain.sent.to_vec(), key.into(), &provider).unwrap();
    for (index, staple) in staples.iter().enumerate() {
        key.set_ocsp_for(index, staple.clone()).unwrap();
    }
    let mut server = ServerConfig::builder_with_details(provider, Arc::new(Clock))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::new(key))));
    server.enable_status_request_v2 = server_on;
    (client, verifier, server)
}

/// The bytes after the kind byte: flags (bit 0 client on, bit 1 server
/// on, bits 2-3 the policy: none, end entity, full chain, full chain best
/// effort), the end entity's and the intermediate's staple (none, good,
/// revoked, garbage), the mode (0 untouched; 1 the client's extension body
/// replaced by a 16-bit length-prefixed field; 2 the server's
/// CertificateStatus body replaced by the rest).
pub(super) fn run(bytes: &[u8]) {
    let chain = Chain::get();
    let mut input = Input::new(bytes);
    let flags = input.byte();
    let kinds = [Staple::None, Staple::Good, Staple::Revoked, Staple::Garbage];
    let picked = [*input.pick(&kinds), *input.pick(&kinds)];
    let staples = [picked[0].bytes(chain, 0), picked[1].bytes(chain, 1)];
    let mode = input.choose(3);
    let client_on = flags & 1 != 0 || mode == 1;
    let server_on = flags & 2 != 0;
    let policy = (flags >> 2) & 3;

    let (client, verifier, server) = configs(chain, client_on, server_on, policy, &staples);
    let mut client =
        ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();

    // The ClientHello, possibly with another status_request_v2 body.
    let mut hello = take(&mut client);
    let offer = match mode {
        1 => {
            let body = input.field();
            let body = &body[..body.len().min(MAX_BODY)];
            assert!(hello_wire::remove_hello_extension(
                &mut hello,
                true,
                EXT_STATUS_REQUEST_V2
            ));
            hello_wire::add_hello_extension(&mut hello, true, EXT_STATUS_REQUEST_V2, body);
            match offered(body) {
                Some(types) => Some(types),
                None if server_on => {
                    let result = give(&mut server, &hello);
                    assert!(
                        matches!(result, Err(Error::InvalidMessage(_))),
                        "malformed {body:?} gave {result:?}"
                    );
                    return;
                }
                None => None,
            }
        }
        _ => client_on.then(|| vec![2, 1]),
    };
    give(&mut server, &hello).expect("server reads the ClientHello");
    let answer = answer(offer.as_deref().filter(|_| server_on), &staples);

    // The server's first flight, possibly with another CertificateStatus.
    let mut messages = messages(&take(&mut server)).unwrap();
    let status_at = messages.iter().position(|m| m[0] == CERTIFICATE_STATUS);
    assert_eq!(status_at.is_some(), answer != Answer::None, "{answer:?}");
    if let (2, Some(at)) = (mode, status_at) {
        let body = input.rest();
        let body = &body[..body.len().min(MAX_BODY)];
        let mut message = vec![CERTIFICATE_STATUS];
        message.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        message.extend_from_slice(body);
        messages[at] = message;
        let result = give(&mut client, &flight(&messages));
        check_status(answer, body, result, &verifier.seen.lock().unwrap());
        return;
    }
    let first = give(&mut client, &flight(&messages));
    if policy == 0 {
        first.clone().unwrap();
    }
    let seen = verifier.seen.lock().unwrap().clone();
    assert_eq!(seen, [evidence(answer, &staples)], "{answer:?}");

    // The rest of the handshake.
    let rest = first.and_then(|()| {
        for _ in 0..4 {
            give(&mut server, &take(&mut client))?;
            give(&mut client, &take(&mut server))?;
        }
        Ok(())
    });
    let completed = rest.is_ok() && !client.is_handshaking();
    // A policy completes the handshake only without a revoked or invalid
    // response for a certificate it covers, or a revoked one for any.
    let covered = match policy {
        0 => 0,
        1 => 1,
        _ => 2,
    };
    let delivered = |index: usize| seen[0].get(index).is_some_and(Option::is_some);
    // After status_request_v2 a revoked staple fails any policy (RFC 6961
    // §2.2), whatever it covers; only `ocsp_multi` delivers the
    // intermediate's.
    let bad = (0..covered).any(|index| {
        matches!(picked[index], Staple::Revoked | Staple::Garbage) && delivered(index)
    }) || (policy != 0 && picked[1] == Staple::Revoked && delivered(1));
    assert!(!(completed && bad), "{answer:?} {picked:?}");
    // Only staples revoke here (no CRLs): after status_request_v2 that is
    // reported for bad_certificate_status_response (RFC 6961 §2.2), after
    // status_request as a plain revocation.
    if let Err(Error::InvalidCertificate(
        error @ (CertificateError::Revoked | CertificateError::RevokedByStapledResponse),
    )) = &rest
    {
        let v2 = matches!(answer, Answer::V2Ocsp | Answer::V2Multi);
        assert_eq!(
            *error == CertificateError::RevokedByStapledResponse,
            v2,
            "{answer:?} {picked:?}"
        );
    }
    // An edited ClientHello leaves the two transcripts apart, so the
    // Finished messages cannot agree.
    if policy == 0 {
        assert_eq!(completed, mode != 1, "{answer:?} {picked:?} {rest:?}");
    }
}

/// The client read `body` as the server's CertificateStatus after
/// `answer`.
fn check_status(
    answer: Answer,
    body: &[u8],
    result: Result<(), Error>,
    seen: &[Vec<Option<Vec<u8>>>],
) {
    let v2 = matches!(answer, Answer::V2Ocsp | Answer::V2Multi);
    if body.first() != Some(&2) {
        return;
    }
    // After `status_request` alone, an `ocsp_multi` list is a
    // decode_error, malformed or not.
    if !v2 {
        assert!(
            matches!(result, Err(Error::InvalidMessage(_))),
            "{body:?}: {result:?}"
        );
        return;
    }
    match ocsp_multi(body) {
        None => assert!(
            matches!(result, Err(Error::InvalidMessage(_))),
            "{body:?}: {result:?}"
        ),
        Some(entries) if entries.len() > 2 => assert_eq!(
            result,
            Err(Error::PeerMisbehaved(PeerMisbehaved::TooManyOcspResponses))
        ),
        Some(entries) => assert_eq!(seen, [normalise(entries.into_iter().map(Some))], "{body:?}"),
    }
}

pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // Each policy, both sides on, every pair of staples.
    for policy in 0..4u8 {
        for leaf in 0..4 {
            for intermediate in 0..4 {
                seeds.push(vec![3 | policy << 2, leaf, intermediate, 0]);
            }
        }
    }
    // One side off.
    seeds.push(vec![1, 1, 1, 0]);
    seeds.push(vec![2, 1, 1, 0]);
    seeds.push(vec![0, 0, 1, 0]);
    // Fuzzed client offers: ocsp first, an unknown type, malformed.
    for body in [
        &[0, 7, 1, 0, 4, 0, 0, 0, 0, 9, 0, 0][..],
        &[0, 12, 1, 0, 4, 0, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0],
        &[0, 7, 9, 0, 0, 2, 0, 4, 0, 0, 0, 0][..7],
        &[0, 9, 2, 0, 6, 0, 2, 0, 0, 0, 0],
        &[],
    ] {
        for flags in [2, 0] {
            let mut seed = vec![flags, 1, 1, 1];
            crate::input::put_field(&mut seed, body);
            seeds.push(seed);
        }
    }
    // Replaced CertificateStatus bodies.
    for body in [
        &[2, 0, 0, 6, 0, 0, 1, 7, 0, 0, 0][..],
        &[2, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[2, 0, 0, 0],
        &[2, 0, 0, 4, 0, 0, 2, 7],
        &[1, 0, 0, 1, 7],
    ] {
        for flags in [3, 1] {
            seeds.push([&[flags, 1, 1, 2][..], body].concat());
        }
    }
    seeds
}
