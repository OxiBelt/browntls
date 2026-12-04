//! OpenPGP certificates (RFC 9580) and their use in TLS 1.2 (RFC 6091)
//! (`fuzz_targets/tls_openpgp.rs`).
//!
//! Reaches every public function of `browntls_core::openpgp` and
//! `CommonState::peer_openpgp`:
//!
//! * [`OpenPgpCertificate::parse`] of fuzzed bytes, and
//!   [`OpenPgpCertificate::validate`] of what parses for each of its key IDs
//!   and a fuzzed one, with or without a fuzz-chosen clock;
//! * [`OpenPgpCertificateBuilder`] with fuzz-chosen keys, key flags, expiry,
//!   user IDs, subkeys and revocations, then validation of every key and
//!   an [`OpenPgpCredential`] for it, and the same after a fuzz-chosen
//!   byte of the certificate is changed;
//! * TLS handshakes between a client and a server whose OpenPGP settings
//!   (`cert_type` offer, X.509 fallback, credentials, client verifier,
//!   mandatory client authentication, certificates sent as fingerprints,
//!   fingerprint resolvers, trust) and versions are fuzz-chosen, optionally
//!   with a byte of the server's first flight changed;
//! * [`Fingerprint`] construction and [`PinnedOpenPgpVerifier`].
//!
//! Checked properties: whatever parses keeps its bytes and lists its
//! primary key first; a validated key is one of the certificate's, with
//! the certificate's fingerprint and a key ID that its own fingerprint
//! determines (RFC 9580 §5.5.4); a built certificate parses, and each of
//! its keys validates exactly when the model allows it (the authentication
//! flag, no revocation, not expired); a credential is accepted exactly for
//! a key that validates and its own signing key; an untampered handshake
//! succeeds exactly when the model of RFC 6091 negotiation says it should,
//! and reports the expected OpenPGP peers.
//!
//! Input: up to 16 operations, each an operation byte followed by its
//! arguments (see [`run`]).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use browntls_core::crypto::CryptoProvider;
use browntls_core::crypto::native::OPENPGP_HASHES as HASHES;
use browntls_core::openpgp::{
    Fingerprint, KeyId, OpenPgpCertificate, OpenPgpCertificateBuilder, OpenPgpClientConfig,
    OpenPgpCredential, OpenPgpServerConfig, PinnedOpenPgpVerifier, PublicKeyAlgorithm,
    ResolvesOpenPgpFingerprint,
};
use browntls_core::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use browntls_core::sign::SigningKey;
use browntls_core::{
    ClientConfig, ClientConnection, Error, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion, version,
};

use crate::connection::Identity;
use crate::input::{Input, put_field, put_short_field};

/// Operations per input.
const MAX_OPS: usize = 16;

/// Handshakes per input.
const MAX_HANDSHAKES: usize = 2;

/// When built certificates are created.
const CREATED: u64 = 1_700_000_000;

/// The authentication key flag (RFC 9580 §5.2.3.29).
const AUTHENTICATE: u8 = 0x20;

fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(browntls_core::crypto::native::default_provider()))
        .clone()
}

/// Fills buffers from a fixed seed, so that the RSA key is the same in
/// every run.
struct SeededRng(std::cell::Cell<u64>);

impl browntls_crypto::rand::SecureRandom for SeededRng {
    fn fill(&self, dest: &mut [u8]) -> Result<(), browntls_crypto::Error> {
        for b in dest {
            let mut x = self.0.get();
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0.set(x);
            *b = (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
        }
        Ok(())
    }
}

fn load(pkcs8: Vec<u8>) -> Arc<dyn SigningKey> {
    provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
        .expect("key")
}

/// Distinct signing keys: P-256 (twice), P-384, Ed25519 and RSA-2048.
fn keys() -> &'static [Arc<dyn SigningKey>] {
    static KEYS: OnceLock<Vec<Arc<dyn SigningKey>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        use browntls_crypto::rsa::{MAX_PKCS8_PRIVATE_KEY_DER_LEN, RsaPrivateKey};
        let generate = |alg| {
            load(
                rcgen::KeyPair::generate_for(alg)
                    .expect("key")
                    .serialize_der(),
            )
        };
        let rsa = RsaPrivateKey::generate(2048, &SeededRng(std::cell::Cell::new(0x0bad_5eed)))
            .expect("RSA key");
        let mut pkcs8 = vec![0u8; MAX_PKCS8_PRIVATE_KEY_DER_LEN];
        let len = rsa.to_pkcs8_der(&mut pkcs8).expect("RSA PKCS#8");
        pkcs8.truncate(len);
        vec![
            generate(&rcgen::PKCS_ECDSA_P256_SHA256),
            generate(&rcgen::PKCS_ECDSA_P256_SHA256),
            generate(&rcgen::PKCS_ECDSA_P384_SHA384),
            generate(&rcgen::PKCS_ED25519),
            load(pkcs8),
        ]
    })
}

fn unix(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

/// Runs the operations of `data`:
///
/// * 0: [`parse`] a fuzzed certificate;
/// * 1: [`build`] a certificate;
/// * 2: a [`handshake`] (at most [`MAX_HANDSHAKES`]);
/// * 3: [`fingerprints`].
pub fn run(data: &[u8]) {
    crate::init();
    let mut input = Input::new(data);
    let mut handshakes = 0;
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(4) {
            0 => parse(input.field(), &mut input),
            1 => build(&mut input),
            2 if handshakes < MAX_HANDSHAKES => {
                handshakes += 1;
                handshake(&mut input);
            }
            3 => fingerprints(&mut input),
            _ => {}
        }
    }
}

/// The key ID a fingerprint determines (RFC 9580 §5.5.4.2, §5.5.4.3).
fn key_id_of(fingerprint: &Fingerprint) -> KeyId {
    let bytes = fingerprint.as_ref();
    let mut id = [0u8; 8];
    match bytes.len() {
        20 => id.copy_from_slice(&bytes[12..]),
        _ => id.copy_from_slice(&bytes[..8]),
    }
    KeyId(id)
}

/// Parses `bytes` and validates every key ID it lists and a fuzzed one;
/// input: the clock selector and value, the fuzzed key ID.
fn parse(bytes: &[u8], input: &mut Input) {
    let now = match input.bool() {
        true => Some(unix(u64::from(input.u32()))),
        false => None,
    };
    let fuzzed = KeyId(input.array());
    let Ok(cert) = OpenPgpCertificate::parse(bytes, &HASHES) else {
        return;
    };
    assert_eq!(cert.as_bytes(), bytes);
    let ids = cert.key_ids();
    assert_eq!(ids.first(), Some(&key_id_of(&cert.fingerprint())));
    for id in ids.iter().copied().chain([fuzzed]) {
        let Ok(peer) = cert.validate(
            id,
            &provider().signature_verification_algorithms,
            &HASHES,
            now,
        ) else {
            continue;
        };
        assert!(ids.contains(&id));
        assert_eq!(peer.key_id(), id);
        assert_eq!(peer.certificate(), bytes);
        assert_eq!(peer.fingerprint(), cert.fingerprint());
        assert_eq!(key_id_of(&peer.key_fingerprint()), id);
        assert!(!matches!(peer.algorithm(), PublicKeyAlgorithm::Other(_)));
        assert!(!peer.subject_public_key_info().as_ref().is_empty());
        let _ = peer.user_ids().len();
    }
}

/// Builds a certificate; input: the primary key, its flags, the expiry
/// selector and value, up to two user IDs, up to three subkeys (key and
/// flags), the revocation selector, the clock selector and offset, and the
/// tampering selector, position and mask.
fn build(input: &mut Input) {
    let keys = keys();
    let primary = input.choose(keys.len());
    let primary_flags = input.byte();
    let expiration = match input.bool() {
        true => Some(u32::from(input.u16())),
        false => None,
    };
    let mut builder = OpenPgpCertificateBuilder::new(keys[primary].clone(), unix(CREATED))
        .primary_key_flags(primary_flags);
    if let Some(seconds) = expiration {
        builder = builder.key_expiration(seconds);
    }
    for _ in 0..input.choose(3) {
        builder = builder.user_id(input.short_field());
    }
    let mut chosen = vec![(primary, primary_flags)];
    for _ in 0..input.choose(4) {
        let (key, flags) = (input.choose(keys.len()), input.byte());
        builder = builder.subkey(keys[key].clone(), flags);
        chosen.push((key, flags));
    }
    // 0: none; 1: the primary key; 2..: a subkey.
    let revoked = match input.choose(5) {
        0 => None,
        1 => Some(0),
        n => Some(n - 1).filter(|i| *i < chosen.len()),
    };
    if let Some(i) = revoked {
        builder = builder.revoke(i.checked_sub(1));
    }
    let elapsed = u64::from(input.u16());
    let now = input.bool().then(|| unix(CREATED + elapsed));
    let Ok(bytes) = builder.build(&HASHES) else {
        panic!("building from usable keys failed");
    };
    let cert = OpenPgpCertificate::parse(&bytes, &HASHES).expect("a built certificate parses");
    let ids = cert.key_ids();
    assert_eq!(ids.len(), chosen.len());
    let distinct = (0..chosen.len()).all(|i| (0..i).all(|j| chosen[i].0 != chosen[j].0));
    let primary_revoked = revoked == Some(0);
    let expired = |now: Option<UnixTime>| {
        now.is_some() && expiration.is_some_and(|e| e != 0 && u64::from(e) <= elapsed)
    };
    for (i, (&(key, flags), id)) in chosen.iter().zip(&ids).enumerate() {
        let model = flags & AUTHENTICATE != 0 && !primary_revoked && revoked != Some(i) && distinct;
        let result = cert.validate(
            *id,
            &provider().signature_verification_algorithms,
            &HASHES,
            now,
        );
        if distinct {
            assert_eq!(
                result.is_ok(),
                model && !expired(now),
                "key {i}: {result:?}"
            );
        }
        // A credential ignores expiry, and needs the key's own signer.
        let credential =
            OpenPgpCredential::new(bytes.clone(), *id, keys[key].clone(), &provider(), &HASHES);
        if distinct {
            assert_eq!(credential.is_ok(), model, "credential {i}");
        }
        if let Ok(credential) = credential {
            assert_eq!(credential.certificate(), &bytes[..]);
            assert_eq!(credential.key_id(), *id);
            let other = (key + 1) % keys.len();
            assert!(
                OpenPgpCredential::new(
                    bytes.clone(),
                    *id,
                    keys[other].clone(),
                    &provider(),
                    &HASHES
                )
                .is_err()
            );
        }
    }
    if input.bool() {
        let mut tampered = bytes;
        let at = usize::from(input.u16()) % tampered.len();
        tampered[at] ^= input.byte() | 1;
        parse(&tampered, input);
    }
}

/// The fixture of the handshakes: an X.509 identity, and OpenPGP
/// credentials for both ends.
struct Fixture {
    x509: Identity,
    server: (Arc<OpenPgpCredential>, Fingerprint, Vec<u8>),
    client: (Arc<OpenPgpCredential>, Fingerprint, Vec<u8>),
}

fn credential(primary: usize, subkey: usize) -> (Arc<OpenPgpCredential>, Fingerprint, Vec<u8>) {
    let keys = keys();
    let created = unix(UnixTime::now().as_secs() - 600);
    let cert = OpenPgpCertificateBuilder::new(keys[primary].clone(), created)
        .user_id("fuzz")
        .subkey(keys[subkey].clone(), AUTHENTICATE)
        .build(&HASHES)
        .expect("certificate");
    let parsed = OpenPgpCertificate::parse(&cert, &HASHES).expect("parse");
    let credential = OpenPgpCredential::new(
        cert.clone(),
        parsed.key_ids()[1],
        keys[subkey].clone(),
        &provider(),
        &HASHES,
    )
    .expect("credential");
    (Arc::new(credential), parsed.fingerprint(), cert)
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| Fixture {
        x509: Identity::generate("localhost", rcgen::ExtendedKeyUsagePurpose::ServerAuth),
        server: credential(0, 3),
        client: credential(1, 2),
    })
}

/// Knows the fixture's certificates.
#[derive(Debug)]
struct Directory;

impl ResolvesOpenPgpFingerprint for Directory {
    fn resolve(&self, fingerprint: &Fingerprint) -> Option<Vec<u8>> {
        let fixture = fixture();
        [&fixture.server, &fixture.client]
            .into_iter()
            .find(|(_, f, _)| f == fingerprint)
            .map(|(_, _, cert)| cert.clone())
    }
}

fn pinned(fingerprint: Fingerprint) -> Arc<PinnedOpenPgpVerifier> {
    Arc::new(PinnedOpenPgpVerifier {
        fingerprints: vec![fingerprint],
    })
}

static TLS12: [&SupportedProtocolVersion; 1] = [&version::TLS12];
static BOTH: [&SupportedProtocolVersion; 2] = [&version::TLS13, &version::TLS12];

/// Moves everything `from` has to send into `to`; with `tamper`, changes
/// the byte at its position first.
fn send<A: browntls_core::SideData, B: browntls_core::SideData>(
    from: &mut browntls_core::ConnectionCommon<A>,
    to: &mut browntls_core::ConnectionCommon<B>,
    tamper: Option<(usize, u8)>,
) {
    let mut buf = Vec::new();
    while from.wants_write() {
        if from.write_tls(&mut buf).is_err() {
            break;
        }
    }
    if let Some((at, mask)) = tamper
        && !buf.is_empty()
    {
        let at = at % buf.len();
        buf[at] ^= mask;
    }
    let mut rest = &buf[..];
    while !rest.is_empty() {
        match to.read_tls(&mut rest) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

/// Runs the handshake; returns each side's first error.
fn pump(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    mut tamper: Option<(usize, u8)>,
) -> (Result<(), Error>, Result<(), Error>) {
    for round in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        send(client, server, None);
        if let Err(e) = server.process_new_packets() {
            send(server, client, None);
            let client_res = client.process_new_packets().map(|_| ());
            return (client_res, Err(e));
        }
        send(
            server,
            client,
            if round == 0 { tamper.take() } else { None },
        );
        if let Err(e) = client.process_new_packets() {
            send(client, server, None);
            let server_res = server.process_new_packets().map(|_| ());
            return (Err(e), server_res);
        }
    }
    (Ok(()), Ok(()))
}

/// A handshake; input: twelve setting bits (two bytes), the versions of
/// each side, and the tampering selector, position and mask.
fn handshake(input: &mut Input) {
    let fixture = fixture();
    let bits = input.u16();
    let bit = |n: u32| bits & (1 << n) != 0;
    let client_openpgp = bit(0);
    let offer_x509 = bit(1);
    let client_credential = bit(2);
    let client_sends_fingerprint = bit(3);
    let client_resolver = bit(4);
    let client_trusts = bit(5);
    let server_openpgp = bit(6);
    let client_verifier = bit(7);
    let mandatory = bit(8);
    let server_sends_fingerprint = bit(9);
    let server_resolver = bit(10);
    let server_trusts = bit(11);
    let client_tls13 = input.bool();
    let server_tls13 = input.bool();
    let tamper = input
        .bool()
        .then(|| (usize::from(input.u16()), input.byte() | 1));

    let mut roots = RootCertStore::empty();
    roots.add(fixture.x509.ca.clone()).expect("root");
    let versions = |tls13: bool| if tls13 { &BOTH[..] } else { &TLS12[..] };
    let mut client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions(client_tls13))
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    if client_openpgp {
        let trusted = match client_trusts {
            true => fixture.server.1,
            false => fixture.client.1,
        };
        let mut ours = OpenPgpClientConfig::new(pinned(trusted), HASHES);
        ours.offer_x509 = offer_x509;
        ours.credential = client_credential.then(|| fixture.client.0.clone());
        ours.send_fingerprint = client_sends_fingerprint;
        ours.fingerprint_resolver = client_resolver.then(|| Arc::new(Directory) as _);
        client.openpgp = Some(Arc::new(ours));
    }
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions(server_tls13))
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(fixture.x509.chain.clone(), fixture.x509.key())
        .expect("server certificate");
    if server_openpgp {
        let mut theirs = OpenPgpServerConfig::new(fixture.server.0.clone(), HASHES);
        let trusted = match server_trusts {
            true => fixture.client.1,
            false => fixture.server.1,
        };
        theirs.client_verifier = client_verifier.then(|| pinned(trusted) as _);
        theirs.client_auth_mandatory = mandatory;
        theirs.send_fingerprint = server_sends_fingerprint;
        theirs.fingerprint_resolver = server_resolver.then(|| Arc::new(Directory) as _);
        server.openpgp = Some(Arc::new(theirs));
    }

    let name = ServerName::try_from("localhost").expect("name");
    let mut client = ClientConnection::new(Arc::new(client), name).expect("client");
    let mut server = ServerConnection::new(Arc::new(server)).expect("server");
    let (client_res, server_res) = pump(&mut client, &mut server, tamper);
    if tamper.is_some() {
        return;
    }

    // The model (RFC 6091 §3).
    let tls12 = !(client_tls13 && server_tls13);
    let openpgp = tls12 && client_openpgp && server_openpgp;
    let client_sends = openpgp && client_verifier && client_credential;
    let ok = if openpgp {
        (!server_sends_fingerprint || client_resolver)
            && client_trusts
            && (!client_verifier || client_credential || !mandatory)
            && (!client_sends || ((!client_sends_fingerprint || server_resolver) && server_trusts))
    } else {
        !(tls12 && client_openpgp && !offer_x509)
    };
    assert_eq!(
        client_res.is_ok() && server_res.is_ok(),
        ok,
        "client {client_res:?}, server {server_res:?}"
    );
    if ok {
        assert_eq!(
            client.peer_openpgp().map(|p| p.fingerprint()),
            openpgp.then_some(fixture.server.1)
        );
        assert_eq!(
            server.peer_openpgp().map(|p| p.fingerprint()),
            client_sends.then_some(fixture.client.1)
        );
        assert_eq!(client.peer_certificates().is_some(), !openpgp);
    }
}

/// Fingerprints of both lengths and a pinning verifier; input: 32 bytes.
fn fingerprints(input: &mut Input) {
    let bytes: [u8; 32] = input.array();
    let mut short = [0u8; 20];
    short.copy_from_slice(&bytes[..20]);
    let v4 = Fingerprint::v4(short);
    let v6 = Fingerprint::v6(bytes);
    assert_eq!(v4.as_ref(), &short[..]);
    assert_eq!(v6.as_ref(), &bytes[..]);
    assert_ne!(v4, v6);
    let verifier = PinnedOpenPgpVerifier {
        fingerprints: vec![v4, v6],
    };
    assert_eq!(verifier.fingerprints.len(), 2);
}

/// The seeds: a fixture certificate to parse, built certificates, every
/// handshake setting that succeeds, and tampered handshakes.
pub fn seeds() -> Vec<Vec<u8>> {
    let fixture = fixture();
    let mut seeds = Vec::new();
    for cert in [&fixture.server.2, &fixture.client.2] {
        let mut seed = vec![0];
        put_field(&mut seed, cert);
        seed.extend_from_slice(&[1, 0, 0, 0, 0]);
        seed.extend_from_slice(&[0; 8]);
        seeds.push(seed);
    }
    // RSA keys with a zero modulus, then a zero exponent.
    for body in [
        [0xc6, 9, 4, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1],
        [0xc6, 9, 4, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0],
    ] {
        let mut seed = vec![0];
        put_field(&mut seed, &body);
        seed.extend_from_slice(&[0; 9]);
        seeds.push(seed);
    }
    for primary in 0..5u8 {
        // Two user IDs, two subkeys (one authenticating), clock and
        // tampering selectors.
        let mut seed = vec![1, primary, 0x23, 1, 0, 0x10, 2];
        put_short_field(&mut seed, b"alice");
        put_short_field(&mut seed, b"bob");
        seed.extend_from_slice(&[2, (primary + 1) % 5, 0x20, (primary + 2) % 5, 0x02]);
        seed.extend_from_slice(&[primary % 5, 0x01, 0x00, 1, 1, 0, 7, 0x40]);
        seeds.push(seed);
    }
    for bits in [0x0fffu16, 0x0ff1, 0x0e67, 0x0041, 0x0003, 0x0001] {
        let mut seed = vec![2];
        seed.extend_from_slice(&bits.to_be_bytes());
        seed.extend_from_slice(&[0, 0, 0]);
        seeds.push(seed);
    }
    let mut seed = vec![2, 0x0f, 0xff, 0, 0, 1, 0x01, 0x20, 0x80];
    seed.extend_from_slice(&[3; 33]);
    seeds.push(seed);
    seeds
}

#[cfg(test)]
mod tests {
    #[test]
    fn seeds_and_their_truncations_run() {
        for seed in super::seeds() {
            for len in [seed.len(), seed.len() / 2, 1] {
                super::run(&seed[..len.min(seed.len())]);
            }
        }
    }
}
