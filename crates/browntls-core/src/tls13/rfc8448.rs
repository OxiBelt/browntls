//! The handshake traces of RFC 8448, sections 3 to 7, replayed through the
//! TLS 1.3 code of this crate from each side in turn: the client's, then
//! the server's.
//!
//! Each section is a complete handshake with every record on the wire, the
//! messages, the secrets and the keys. The replay parses and re-encodes
//! every handshake message with this crate's codec, frames every plaintext
//! record, keeps the transcript hash (HelloRetryRequest included), runs the
//! key schedule stages the replayed side runs, in its order and with its
//! key installation (the server's 0-RTT read key, its application write key
//! before the client's Finished), from the key exchange's shared secret
//! (checked against the side's own ephemeral key and the peer's public key
//! in the trace) or the resumption PSK, encrypts each record the side sends
//! and compares it with the trace, decrypts each record the peer sends, and
//! checks the PSK binder, both Finished MACs, the resumption PSK, the early
//! exporter and every secret the key log reports. Each CertificateVerify
//! signature is checked over the content this crate builds: ECDSA with the
//! provider's TLS 1.3 verification, RSASSA-PSS with the `rsa` crate, since
//! the traces' RSA keys have 1024 bits, below the providers' floor (which
//! is checked too).
//!
//! The vectors are in `tests/fixtures/rfc8448/traces.txt`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::string::String;
use alloc::vec::Vec;

use super::Tls13CipherSuite;
use super::key_schedule::{
    BinderLabel, KeyScheduleEarly, KeyScheduleHandshake, KeySchedulePreHandshake,
    KeyScheduleTraffic, KeyScheduleTrafficWithClientFinishedPending, Protocol,
};
use crate::common_state::{CommonState, Side};
use crate::crypto::SharedSecret;
use crate::enums::{ContentType, HandshakeType, ProtocolVersion, SignatureScheme};
use crate::hash_hs::{HandshakeHash, HandshakeHashBuffer};
use crate::key_log::KeyLog;
use crate::msgs::codec::Reader;
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
use crate::msgs::message::{InboundOpaqueMessage, OutboundChunks, OutboundPlainMessage};
use crate::verify::DigitallySignedStruct;
use crate::webpki::{WebPkiSupportedAlgorithms, verify_tls13_signature};

const TRACES: &str = include_str!("../../tests/fixtures/rfc8448/traces.txt");

// ------------------------------------------------------------- the vectors

/// One step of a trace: who does it, what, and the values it prints.
struct Step {
    actor: Side,
    title: String,
    fields: Vec<(String, Vec<u8>)>,
}

impl Step {
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    fn field(&self, name: &str) -> &[u8] {
        self.get(name)
            .unwrap_or_else(|| panic!("no {name:?} in {:?}", self.title))
    }
}

/// The steps of one section of RFC 8448.
struct Trace {
    section: u8,
    steps: Vec<Step>,
}

impl Trace {
    fn load(section: u8) -> Self {
        let mut steps = Vec::new();
        let mut current = None;
        for line in TRACES.lines() {
            if line.starts_with("//") || line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("## ") {
                if current == Some(section) {
                    let (actor, title) = rest.split_once(' ').unwrap();
                    let actor = match actor {
                        "{client}" => Side::Client,
                        "{server}" => Side::Server,
                        _ => panic!("unknown actor {actor}"),
                    };
                    steps.push(Step {
                        actor,
                        title: title.into(),
                        fields: Vec::new(),
                    });
                }
            } else if let Some(rest) = line.strip_prefix("# ") {
                current = rest.split(' ').next().and_then(|n| n.parse().ok());
            } else if current == Some(section) {
                let (name, value) = line.split_once(" = ").unwrap();
                let step = steps.last_mut().unwrap();
                step.fields.push((name.into(), unhex(value)));
            }
        }
        assert!(!steps.is_empty(), "no section {section}");
        Self { section, steps }
    }

    /// The `n`th step (from 0) of `actor` whose title starts with `title`.
    fn nth(&self, actor: Side, title: &str, n: usize) -> &Step {
        self.steps
            .iter()
            .filter(|s| s.actor == actor && s.title.starts_with(title))
            .nth(n)
            .unwrap_or_else(|| panic!("§{}: no step {n} {title:?}", self.section))
    }

    fn step(&self, actor: Side, title: &str) -> &Step {
        self.nth(actor, title, 0)
    }

    fn has(&self, actor: Side, title: &str) -> bool {
        self.steps
            .iter()
            .any(|s| s.actor == actor && s.title.starts_with(title))
    }

    /// The value of the secret derived with `label` (the `"tls13 ..."`
    /// label, as the RFC writes it).
    #[cfg(feature = "key-log")]
    fn secret(&self, label: &str) -> &[u8] {
        self.step(Side::Server, &alloc::format!("derive secret \"{label}\""))
            .field("expanded")
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ------------------------------------------------------- the key log

/// A logged secret: label, client random, secret.
type Logged = (String, Vec<u8>, Vec<u8>);

/// Every secret the key schedule logs, in order.
#[derive(Debug, Default)]
struct Recorder(std::sync::Mutex<Vec<Logged>>);

impl KeyLog for Recorder {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push((label.into(), client_random.to_vec(), secret.to_vec()));
    }
}

// ------------------------------------------------------- the replay

/// The key schedule as the replayed side advances it.
enum Stage {
    Start,
    Early(KeyScheduleEarly),
    Handshake(KeyScheduleHandshake),
    Pending(KeyScheduleTrafficWithClientFinishedPending),
    Traffic(KeyScheduleTraffic),
    Moved,
}

/// The state of one side while it replays a trace.
struct Replay<'t> {
    trace: &'t Trace,
    /// The side replayed: it sends the records it encrypts.
    side: Side,
    suite: &'static Tls13CipherSuite,
    algs: &'static WebPkiSupportedAlgorithms,
    common: CommonState,
    transcript: HandshakeHash,
    stage: Stage,
    key_log: Recorder,
    client_random: [u8; 32],
    /// Whether the client offers 0-RTT data and the server accepts it (an
    /// EndOfEarlyData follows).
    early_data: bool,
    /// The transcript hash through the server's Finished.
    server_finished_hash: Option<Vec<u8>>,
    /// The transcript hash through the client's Finished.
    client_finished_hash: Option<Vec<u8>>,
    /// The end-entity certificates, server's then client's.
    certificates: Vec<Vec<u8>>,
    /// The resumption PSK derived from a NewSessionTicket.
    ticket_psk: Option<Vec<u8>>,
    /// How many handshake messages of each kind were seen.
    seen: Vec<HandshakeType>,
}

impl<'t> Replay<'t> {
    fn new(trace: &'t Trace, (suite, algs): Provider, side: Side) -> Self {
        let hello = trace.step(Side::Client, "construct a ClientHello");
        let mut client_random = [0; 32];
        client_random.copy_from_slice(&hello.field("ClientHello")[6..38]);
        Self {
            trace,
            side,
            suite,
            algs,
            common: CommonState::new(side),
            transcript: HandshakeHashBuffer::new().start_hash(suite.common.hash_provider),
            stage: Stage::Start,
            key_log: Recorder::default(),
            client_random,
            early_data: trace.has(Side::Client, "send application_data record")
                && trace.has(Side::Client, "construct an EndOfEarlyData"),
            server_finished_hash: None,
            client_finished_hash: None,
            certificates: Vec::new(),
            ticket_psk: None,
            seen: Vec::new(),
        }
    }

    fn hash(&self) -> Vec<u8> {
        self.transcript.current_hash().as_ref().to_vec()
    }

    /// Replays every record of the trace, in order.
    fn run(&mut self) {
        let trace = self.trace;
        let records: Vec<&Step> = trace
            .steps
            .iter()
            .filter(|s| s.title.starts_with("send ") && s.title.ends_with(" record:"))
            .collect();
        for step in records {
            self.record(step);
        }
    }

    fn record(&mut self, step: &Step) {
        let record = step.field("complete record");
        let payload = step.field("payload");
        let what = alloc::format!(
            "§{} as {:?}: {:?} {}",
            self.trace.section,
            self.side,
            step.actor,
            step.title
        );
        let inner = match step.title.as_str() {
            "send handshake record:" => ContentType::Handshake,
            "send application_data record:" => ContentType::ApplicationData,
            "send alert record:" => ContentType::Alert,
            "send change_cipher_spec record:" => ContentType::ChangeCipherSpec,
            other => panic!("{what}: unknown record {other}"),
        };
        let outer = ContentType::from(record[0]);
        let version = ProtocolVersion::from(u16::from_be_bytes([record[1], record[2]]));

        if outer != ContentType::ApplicationData {
            // A plaintext record: framed as this crate frames it.
            assert_eq!(outer, inner, "{what}");
            let plain = OutboundPlainMessage {
                typ: inner,
                version,
                payload: OutboundChunks::Single(payload),
            };
            assert_eq!(plain.to_unencrypted_opaque().encode(), record, "{what}");
            if inner == ContentType::Handshake {
                self.messages(step.actor, payload);
            }
            return;
        }

        if step.actor == self.side {
            let plain = OutboundPlainMessage {
                typ: inner,
                version: ProtocolVersion::TLSv1_2,
                payload: OutboundChunks::Single(payload),
            };
            let sealed = self.common.record_layer.encrypt_outgoing(plain).unwrap();
            assert_eq!(sealed.encode(), record, "{what}");
        } else {
            let mut body = record[5..].to_vec();
            let opaque =
                InboundOpaqueMessage::new(ContentType::ApplicationData, version, &mut body);
            let decrypted = self
                .common
                .record_layer
                .decrypt_incoming(opaque)
                .unwrap()
                .unwrap();
            assert_eq!(decrypted.plaintext.typ, inner, "{what}");
            assert_eq!(decrypted.plaintext.payload, payload, "{what}");
        }
        if inner == ContentType::Handshake {
            self.messages(step.actor, payload);
        }
    }

    /// Processes the handshake messages of one record.
    fn messages(&mut self, from: Side, payload: &[u8]) {
        let mut r = Reader::init(payload);
        while r.any_left() {
            let start = r.used();
            let parsed = HandshakeMessagePayload::read_version(&mut r, ProtocolVersion::TLSv1_3)
                .unwrap_or_else(|e| panic!("§{}: {e:?}", self.trace.section));
            let bytes = &payload[start..r.used()];
            // The codec keeps every field: the encoding it gives back has
            // the same length (extensions may come in another order) and
            // reads back to itself.
            let mut encoded = Vec::new();
            parsed.encode(&mut encoded);
            let what = alloc::format!("§{}: {:?}", self.trace.section, parsed.typ());
            assert_eq!(encoded.len(), bytes.len(), "{what}");
            let again = HandshakeMessagePayload::read_version(
                &mut Reader::init(&encoded),
                ProtocolVersion::TLSv1_3,
            )
            .unwrap();
            let mut reencoded = Vec::new();
            again.encode(&mut reencoded);
            assert_eq!(reencoded, encoded, "{what}");
            self.message(from, &parsed, bytes);
            self.seen.push(parsed.typ());
        }
    }

    fn message(&mut self, from: Side, parsed: &HandshakeMessagePayload<'_>, bytes: &[u8]) {
        let body = &bytes[4..];
        match &parsed.0 {
            HandshakePayload::ClientHello(_) => self.client_hello(parsed, bytes),
            HandshakePayload::HelloRetryRequest(_) => {
                // RFC 8446 §4.4.1: the first ClientHello is replaced by its
                // hash in a message_hash message.
                self.transcript.rollup_for_hrr();
                self.transcript.add(bytes);
            }
            HandshakePayload::ServerHello(_) => {
                self.transcript.add(bytes);
                self.server_hello();
            }
            HandshakePayload::CertificateTls13(chain) => {
                self.certificates
                    .push(chain.entries[0].cert.as_ref().to_vec());
                self.transcript.add(bytes);
            }
            HandshakePayload::CertificateVerify(dss) => {
                self.certificate_verify(from, dss);
                self.transcript.add(bytes);
            }
            HandshakePayload::Finished(_) => match from {
                Side::Server => self.server_finished(body, bytes),
                Side::Client => self.client_finished(body, bytes),
            },
            HandshakePayload::EndOfEarlyData => {
                // RFC 8446 §4.5: sent under the early traffic key; the
                // client's next records use its handshake key.
                self.transcript.add(bytes);
                match self.side {
                    Side::Client => {
                        let Stage::Handshake(ks) =
                            core::mem::replace(&mut self.stage, Stage::Moved)
                        else {
                            panic!("EndOfEarlyData out of order");
                        };
                        ks.set_handshake_encrypter(&mut self.common);
                        self.stage = Stage::Handshake(ks);
                        self.enter_traffic();
                    }
                    // The server has sent its Finished and writes under its
                    // application key; it now reads the client's handshake
                    // key, as `server::tls13::early_data` does.
                    Side::Server => {
                        let Stage::Pending(pending) = &self.stage else {
                            panic!("EndOfEarlyData out of order");
                        };
                        pending.update_decrypter(&mut self.common);
                    }
                }
            }
            HandshakePayload::NewSessionTicketTls13(ticket) => {
                let Stage::Traffic(ks) = &self.stage else {
                    panic!("NewSessionTicket before the client's Finished");
                };
                let hash = self.client_finished_hash.clone().unwrap();
                let psk = ks.resumption_master_secret_and_derive_ticket_psk(&hash, &ticket.nonce.0);
                let step = self.trace.step(Side::Server, "generate resumption secret");
                assert_eq!(step.field("hash"), ticket.nonce.0.as_slice());
                assert_eq!(psk, step.field("expanded"));
                self.ticket_psk = Some(psk);
            }
            HandshakePayload::EncryptedExtensions(_)
            | HandshakePayload::CertificateRequestTls13(_) => {
                self.transcript.add(bytes);
            }
            other => panic!("§{}: unexpected {other:?}", self.trace.section),
        }
    }

    fn client_hello(&mut self, parsed: &HandshakeMessagePayload<'_>, bytes: &[u8]) {
        if !self.trace.has(Side::Client, "calculate PSK binder") {
            self.transcript.add(bytes);
            return;
        }
        // RFC 8446 §4.2.11.2: the binder covers the ClientHello up to the
        // binders (cut where the server cuts it), under the binder key of
        // the resumption PSK.
        let early_step = self.trace.step(Side::Client, "extract secret \"early\"");
        let psk = early_step.field("IKM");
        let binder = self.trace.step(Side::Client, "calculate PSK binder");
        let prefix = &bytes[..bytes.len() - parsed.total_binder_length()];
        assert_eq!(prefix, binder.field("ClientHello prefix"));
        // The codec's own encoding has the same prefix length.
        assert_eq!(parsed.encoding_for_binder_signing().len(), prefix.len());
        let binder_hash = self.transcript.hash_with(prefix);
        assert_eq!(binder_hash.as_ref(), binder.field("binder hash"));
        let early = KeyScheduleEarly::new(self.suite, psk, Protocol::Tls13);
        let tag = early.psk_binder(BinderLabel::Resumption, binder_hash.as_ref());
        assert_eq!(tag.as_ref(), binder.field("finished"));
        // The server compares the binder the client sent, which ends the
        // ClientHello, with the one it computes.
        assert!(bytes.ends_with(binder.field("finished")));
        let sent = &bytes[bytes.len() - tag.as_ref().len()..];
        assert!(crate::ct::constant_time_eq(tag.as_ref(), sent));

        self.transcript.add(bytes);
        let hash = self.hash();
        assert_eq!(
            hash,
            self.trace
                .step(Side::Client, "derive secret \"tls13 c e traffic\"")
                .field("hash")
        );
        // The client writes its 0-RTT data under the early traffic key;
        // the server that accepts the data reads it under that key.
        if self.early_data {
            early.client_early_traffic_secret(
                &hash,
                &self.key_log,
                &self.client_random,
                &mut self.common,
                16384,
            );
        }
        // The early exporter's secret reaches the key log (checked there):
        // the client's whenever it offers a PSK, the server's when it
        // accepts 0-RTT data.
        if self.side == Side::Client || self.early_data {
            early.early_exporter(&hash, &self.key_log, &self.client_random);
        }
        self.stage = Stage::Early(early);
    }

    fn server_hello(&mut self) {
        let hash = self.hash();
        let c_hs = self
            .trace
            .step(Side::Server, "derive secret \"tls13 c hs traffic\"");
        assert_eq!(hash, c_hs.field("hash"), "§{}", self.trace.section);
        let ikm = self
            .trace
            .step(Side::Server, "extract secret \"handshake\"")
            .field("IKM");
        #[cfg(feature = "native")]
        self.check_key_exchange(ikm);
        let pre = match core::mem::replace(&mut self.stage, Stage::Moved) {
            Stage::Start => KeySchedulePreHandshake::new(self.suite, Protocol::Tls13),
            Stage::Early(early) => early.into_pre_handshake(),
            _ => panic!("ServerHello out of order"),
        };
        let start = pre.into_handshake_with_shared_secret(&SharedSecret::from(ikm));
        let ks = match self.side {
            Side::Client => start.derive_client_handshake_secrets(
                self.early_data,
                &hash,
                &self.key_log,
                &self.client_random,
                &mut self.common,
            ),
            // As `server::tls13` does: the server's write key at once, the
            // client's handshake key for reading unless 0-RTT data was
            // accepted (it is read under the early key until
            // EndOfEarlyData).
            Side::Server => {
                let ks = start.derive_client_handshake_secrets(
                    true,
                    &hash,
                    &self.key_log,
                    &self.client_random,
                    &mut self.common,
                );
                if !self.early_data {
                    ks.set_handshake_decrypter(None, &mut self.common);
                }
                ks
            }
        };
        self.stage = Stage::Handshake(ks);
    }

    /// The shared secret of the trace's ephemeral keys (the last pair the
    /// client made, after a HelloRetryRequest) from the replayed side's
    /// private key and the peer's public key, with this crate's X25519 or
    /// P-256.
    #[cfg(feature = "native")]
    fn check_key_exchange(&self, ikm: &[u8]) {
        let p256 = self.trace.has(Side::Client, "create an ephemeral P-256");
        let title = match p256 {
            true => "create an ephemeral P-256",
            false => "create an ephemeral x25519",
        };
        let peer = match self.side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        // The last key pair of each side (a HelloRetryRequest makes the
        // client generate another).
        let last = |side| {
            self.trace
                .steps
                .iter()
                .rev()
                .find(|s| s.actor == side && s.title.starts_with(title))
                .unwrap_or_else(|| panic!("§{}: no {title:?}", self.trace.section))
        };
        let (ours, theirs) = (last(self.side), last(peer));
        let shared = if p256 {
            use browntls_crypto::nist::p256;
            let secret = p256::SecretKey::from_bytes(ours.field("private key")).unwrap();
            let public = p256::PublicKey::from_sec1_bytes(theirs.field("public key")).unwrap();
            secret.diffie_hellman(&public).unwrap().to_vec()
        } else {
            use browntls_crypto::curve25519::x25519;
            // RFC 7748 §5 clamps the scalar (RFC 8448 erratum 5645).
            let scalar: [u8; 32] = ours.field("private key").try_into().unwrap();
            let point: [u8; 32] = theirs.field("public key").try_into().unwrap();
            assert_eq!(
                x25519::x25519_base(&scalar).as_slice(),
                ours.field("public key")
            );
            x25519::x25519(&scalar, &point).to_vec()
        };
        assert_eq!(shared, ikm, "§{} as {:?}", self.trace.section, self.side);
    }

    /// Checks a CertificateVerify signature over the content this crate
    /// builds for the transcript so far, with the sender's end-entity
    /// certificate.
    fn certificate_verify(&self, from: Side, dss: &DigitallySignedStruct) {
        use rsa::pkcs8::DecodePublicKey;
        use rsa::signature::Verifier;

        let hash = self.transcript.current_hash();
        let message = match from {
            Side::Server => crate::client::tls13::construct_server_verify_message(&hash),
            Side::Client => crate::client::tls13::construct_client_verify_message(&hash),
        };
        let cert = match from {
            Side::Server => &self.certificates[0],
            Side::Client => &self.certificates[1],
        };
        let der = browntls_pki::CertificateDer::from_slice(cert);
        let ours = verify_tls13_signature(&message, &der, dss, self.algs);
        let what = alloc::format!("§{}: {from:?} {:?}", self.trace.section, dss.scheme);
        match dss.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => {
                ours.unwrap_or_else(|e| panic!("{what}: {e}"));
            }
            SignatureScheme::RSA_PSS_SHA256 => {
                // RSA keys of 1024 bits are refused.
                assert!(ours.is_err(), "{what}");
                let parsed = browntls_pki::Cert::try_from(&der).unwrap();
                let spki = parsed.subject_public_key_info();
                let key = rsa::PublicKey::from_public_key_der(spki.as_ref()).unwrap();
                let signature = rsa::pss::Signature::try_from(dss.signature()).unwrap();
                rsa::pss::VerifyingKey::<sha2::Sha256>::new(key)
                    .verify(&message, &signature)
                    .unwrap_or_else(|e| panic!("{what}: {e}"));
            }
            other => panic!("{what}: unexpected {other:?}"),
        }
    }

    fn server_finished(&mut self, verify_data: &[u8], bytes: &[u8]) {
        let Stage::Handshake(ks) = &self.stage else {
            panic!("server Finished out of order");
        };
        let tag = ks.sign_server_finish(self.hash().as_ref());
        assert_eq!(tag.as_ref(), verify_data, "§{}", self.trace.section);
        let step = self.trace.step(Side::Server, "calculate finished");
        assert_eq!(step.field("finished"), verify_data);
        self.transcript.add(bytes);
        let hash = self.hash();
        let c_ap = self
            .trace
            .step(Side::Server, "derive secret \"tls13 c ap traffic\"");
        assert_eq!(hash, c_ap.field("hash"), "§{}", self.trace.section);
        self.server_finished_hash = Some(hash);
        // The server writes under its application key at once. With
        // 0-RTT, the client sends EndOfEarlyData under the early key before
        // it moves on (see `message`).
        if self.side == Side::Server || !self.early_data {
            self.enter_traffic();
        }
    }

    /// Derives the application secrets and installs the server's: the
    /// server's encrypter (installed by the key schedule on the server's
    /// side) or the client's decrypter for it.
    fn enter_traffic(&mut self) {
        let Stage::Handshake(ks) = core::mem::replace(&mut self.stage, Stage::Moved) else {
            panic!("application secrets out of order");
        };
        let hash = self.server_finished_hash.clone().unwrap();
        let pending = ks.into_traffic_with_client_finished_pending(
            &hash,
            &self.key_log,
            &self.client_random,
            &mut self.common,
        );
        if self.side == Side::Client {
            pending.set_server_application_decrypter(&mut self.common);
        }
        self.stage = Stage::Pending(pending);
    }

    fn client_finished(&mut self, verify_data: &[u8], bytes: &[u8]) {
        let Stage::Pending(pending) = core::mem::replace(&mut self.stage, Stage::Moved) else {
            panic!("client Finished out of order");
        };
        let tag = pending.sign_client_finish(self.hash().as_ref());
        assert_eq!(tag.as_ref(), verify_data, "§{}", self.trace.section);
        let step = self
            .trace
            .nth(Side::Client, "calculate finished \"tls13 finished\":", 0);
        assert_eq!(step.field("finished"), verify_data);
        self.transcript.add(bytes);
        let hash = self.hash();
        let res = self
            .trace
            .step(Side::Client, "derive secret \"tls13 res master\"");
        assert_eq!(hash, res.field("hash"), "§{}", self.trace.section);
        self.client_finished_hash = Some(hash);
        self.stage = Stage::Traffic(pending.into_traffic(&mut self.common));
    }

    /// Checks what the key log received against the trace.
    #[cfg(feature = "key-log")]
    fn check_key_log(&self) {
        let mut expected = Vec::new();
        if self.trace.has(Side::Client, "calculate PSK binder") {
            if self.early_data {
                expected.push((
                    "CLIENT_EARLY_TRAFFIC_SECRET",
                    self.trace
                        .step(Side::Client, "derive secret \"tls13 c e traffic\"")
                        .field("expanded"),
                ));
            }
            if self.side == Side::Client || self.early_data {
                expected.push((
                    "EARLY_EXPORTER_SECRET",
                    self.trace
                        .step(Side::Client, "derive secret \"tls13 e exp master\"")
                        .field("expanded"),
                ));
            }
        }
        for (label, name) in [
            ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "tls13 c hs traffic"),
            ("SERVER_HANDSHAKE_TRAFFIC_SECRET", "tls13 s hs traffic"),
            ("CLIENT_TRAFFIC_SECRET_0", "tls13 c ap traffic"),
            ("SERVER_TRAFFIC_SECRET_0", "tls13 s ap traffic"),
            ("EXPORTER_SECRET", "tls13 exp master"),
        ] {
            expected.push((label, self.trace.secret(name)));
        }
        let logged = self.key_log.0.lock().unwrap();
        let logged: Vec<(&str, &[u8])> = logged
            .iter()
            .map(|(label, random, secret)| {
                assert_eq!(random, &self.client_random);
                (label.as_str(), secret.as_slice())
            })
            .collect();
        assert_eq!(
            logged, expected,
            "§{} as {:?}",
            self.trace.section, self.side
        );
    }
}

/// A provider's `TLS_AES_128_GCM_SHA256`, which every trace uses, and its
/// signature verification algorithms.
type Provider = (
    &'static Tls13CipherSuite,
    &'static WebPkiSupportedAlgorithms,
);

/// Replays section `section` with `provider` as `side` and returns the
/// side's state.
fn replay(section: u8, provider: Provider, side: Side) -> Replay<'static> {
    let trace = alloc::boxed::Box::leak(alloc::boxed::Box::new(Trace::load(section)));
    let mut replay = Replay::new(trace, provider, side);
    replay.run();
    assert!(
        matches!(replay.stage, Stage::Traffic(_)),
        "§{section} as {side:?}"
    );
    #[cfg(feature = "key-log")]
    replay.check_key_log();
    replay
}

/// Both sides with each provider built.
fn sides() -> Vec<(Provider, Side)> {
    providers()
        .into_iter()
        .flat_map(|provider| [(provider, Side::Client), (provider, Side::Server)])
        .collect()
}

/// Each provider built.
#[allow(clippy::vec_init_then_push)] // each push depends on a feature
fn providers() -> Vec<Provider> {
    let mut providers = Vec::new();
    #[cfg(feature = "native")]
    providers.push((
        crate::crypto::native::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap(),
        &crate::crypto::native::SUPPORTED_SIG_ALGS,
    ));
    #[cfg(feature = "rustcrypto")]
    providers.push((
        crate::crypto::rustcrypto::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap(),
        &crate::crypto::rustcrypto::SUPPORTED_SIG_ALGS,
    ));
    providers
}

fn seen(replay: &Replay<'_>, typ: HandshakeType) -> usize {
    replay.seen.iter().filter(|t| **t == typ).count()
}

/// §3: a full handshake, a NewSessionTicket, application data and
/// close_notify both ways.
#[test]
fn simple_1rtt_handshake() {
    for (provider, side) in sides() {
        let replayed = replay(3, provider, side);
        assert_eq!(seen(&replayed, HandshakeType::NewSessionTicket), 1);
        assert_eq!(seen(&replayed, HandshakeType::CertificateVerify), 1);
    }
}

/// §4: resumption with the PSK of §3's ticket, 0-RTT data and the early
/// exporter, then EndOfEarlyData and a client Finished under the
/// handshake key.
#[test]
fn resumed_0rtt_handshake() {
    for (provider, side) in sides() {
        let first = replay(3, provider, side);
        let resumed = Trace::load(4);
        let psk = resumed
            .step(Side::Client, "extract secret \"early\"")
            .field("IKM");
        assert_eq!(first.ticket_psk.as_deref(), Some(psk));
        let replayed = replay(4, provider, side);
        assert!(replayed.early_data);
        assert_eq!(seen(&replayed, HandshakeType::EndOfEarlyData), 1);
        assert_eq!(seen(&replayed, HandshakeType::Certificate), 0);
    }
}

/// §5: a HelloRetryRequest for a P-256 key share, its cookie echoed, and
/// the transcript restarted with a message_hash.
#[test]
fn hello_retry_request() {
    for (provider, side) in sides() {
        let replayed = replay(5, provider, side);
        assert_eq!(seen(&replayed, HandshakeType::ClientHello), 2);
        assert_eq!(seen(&replayed, HandshakeType::HelloRetryRequest), 1);
        assert_eq!(seen(&replayed, HandshakeType::ServerHello), 1);
    }
}

/// §6: the server asks for a certificate; the client's Certificate,
/// CertificateVerify and Finished share one record.
#[test]
fn client_authentication() {
    for (provider, side) in sides() {
        let replayed = replay(6, provider, side);
        assert_eq!(seen(&replayed, HandshakeType::CertificateRequest), 1);
        assert_eq!(seen(&replayed, HandshakeType::CertificateVerify), 2);
        assert_eq!(replayed.certificates.len(), 2);
    }
}

/// §7: middlebox compatibility mode, with a legacy session ID and a
/// change_cipher_spec record from each side.
#[test]
fn compatibility_mode() {
    for (provider, side) in sides() {
        let replayed = replay(7, provider, side);
        assert_eq!(seen(&replayed, HandshakeType::Finished), 2);
    }
}
