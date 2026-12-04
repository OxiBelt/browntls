//! The client-authentication operation with a signature identity instead
//! of a delegated credential: an ML-DSA client (`draft-ietf-tls-mldsa-06`;
//! ML-DSA-44, -65 or -87, its key loaded by either provider) or an RSA
//! client whose key signs with RSASSA-PKCS1-v1_5 only (RFC 9963,
//! `native::sign::any_rsa_pkcs1_legacy_type`), against a server whose
//! client verifier is built with or without the matching opt-in table of
//! either provider, makes client authentication mandatory or optional, and
//! offers a fuzz-chosen subset of its schemes; in the handshake or after it
//! (RFC 9846 §4.6.2), between buffered or unbuffered ends, with resumption.
//!
//! Checked against a model: the client signs exactly when the server's
//! CertificateRequest lists a scheme its key signs with (the set's own
//! ML-DSA scheme, or the legacy scheme of the largest hash), which never
//! happens without the opt-in; the server's verifier then sees exactly one
//! signature, of that scheme, and the server reports the client's chain.
//! Otherwise the client sends an empty Certificate: mandatory
//! authentication fails with `NoCertificatesPresented`, optional
//! authentication completes (a post-handshake request is `Declined`) and
//! the verifier sees no signature. A server whose CertificateRequest
//! would list no scheme at all refuses to send it.
//!
//! The keys and certificates are made once per process: the ML-DSA end
//! entities (the keys of `tls_config`'s fixtures, from fixed seeds) under
//! an ML-DSA-44 root built here, and `tls_config`'s RSA key and chain.

use std::sync::{Arc, Mutex, OnceLock};

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::client::danger::HandshakeSignatureValid;
use browntls_core::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, native, rustcrypto};
use browntls_core::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use browntls_core::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls_core::server::{
    PostHandshakeAuthStatus, UnbufferedServerConnection, WebPkiClientVerifier,
};
use browntls_core::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use browntls_core::{
    ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, Error, HandshakeKind,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, version,
};

use super::super::unbuffered::{Client, End, Server, connect};
use super::super::{FixedTime, fixture, tls13_scheme, unix};
use super::exchange;
use crate::input::Input;
use crate::tls_config::fixtures;

/// The ML-DSA schemes, in parameter-set order.
const ML_DSA: [SignatureScheme; 3] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];

/// The legacy schemes in the order the PKCS #1-only key prefers them.
const LEGACY: [SignatureScheme; 3] = [
    SignatureScheme::RSA_PKCS1_SHA512_LEGACY,
    SignatureScheme::RSA_PKCS1_SHA384_LEGACY,
    SignatureScheme::RSA_PKCS1_SHA256_LEGACY,
];

/// The schemes a fuzzed mask selects from for the CertificateRequest: both
/// families, and two that neither key signs with.
const CANDIDATES: [SignatureScheme; 8] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
    SignatureScheme::RSA_PKCS1_SHA512_LEGACY,
    SignatureScheme::RSA_PKCS1_SHA384_LEGACY,
    SignatureScheme::RSA_PKCS1_SHA256_LEGACY,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

/// The client's identity.
#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    /// An ML-DSA key and certificate.
    MlDsa,
    /// The PKCS #1-only RSA key.
    Legacy,
}

/// The identities, made once per process.
struct Identities {
    /// The ML-DSA-44 root that issued [`Self::ml_dsa`].
    ml_dsa_roots: Arc<RootCertStore>,
    /// Per parameter set: the end entity, and its key as the native and as
    /// the RustCrypto loader give it.
    ml_dsa: Vec<(CertificateDer<'static>, [Arc<dyn SigningKey>; 2])>,
    rsa_roots: Arc<RootCertStore>,
    rsa_chain: Vec<CertificateDer<'static>>,
    /// `tls_config`'s RSA key, loaded by `any_rsa_pkcs1_legacy_type`.
    rsa_key: Arc<dyn SigningKey>,
}

/// A DER TLV (definite length).
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0xff => out.extend([0x81, len as u8]),
        len => {
            out.push(0x82);
            out.extend(u16::try_from(len).expect("short").to_be_bytes());
        }
    }
    out.extend_from_slice(contents);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// `Name` with one `commonName`.
fn name(common_name: &str) -> Vec<u8> {
    let attribute = seq(&[
        &tlv(0x06, &[0x55, 0x04, 0x03]),
        &tlv(0x0c, common_name.as_bytes()),
    ]);
    seq(&[&tlv(0x31, &attribute)])
}

/// An extension with OID 2.5.29.`id`, critical.
fn extension(id: u8, value: &[u8]) -> Vec<u8> {
    seq(&[
        &tlv(0x06, &[0x55, 0x1d, id]),
        &[0x01, 0x01, 0xff],
        &tlv(0x04, value),
    ])
}

/// A certificate for `subject`'s key, issued by the ML-DSA-44 `issuer`
/// (RFC 9881: pure ML-DSA, empty context, which the TLS scheme's signer
/// makes too).
fn certify(
    issuer: &dyn SigningKey,
    serial: u8,
    subject: (&str, &dyn SigningKey),
    extensions: &[Vec<u8>],
) -> CertificateDer<'static> {
    // id-ml-dsa-44 (2.16.840.1.101.3.4.3.17), parameters absent.
    let alg = seq(&[&tlv(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
    )]);
    let spki = subject.1.public_key().expect("public key");
    let validity = seq(&[&tlv(0x17, b"250101000000Z"), &tlv(0x18, b"20491231235959Z")]);
    let extensions: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let tbs = seq(&[
        &tlv(0xa0, &[0x02, 0x01, 0x02]),
        &[0x02, 0x01, serial],
        &alg,
        &name("browntls fuzz ML-DSA root"),
        &validity,
        &name(subject.0),
        spki.as_ref(),
        &tlv(0xa3, &seq(&extensions)),
    ]);
    let signature = issuer
        .choose_scheme(&[SignatureScheme::ML_DSA_44])
        .expect("an ML-DSA-44 key")
        .sign(&tbs)
        .expect("signature");
    let bits = [&[0][..], &signature].concat();
    CertificateDer::from(seq(&[&tbs, &alg, &tlv(0x03, &bits)]))
}

fn identities() -> &'static Identities {
    static IDENTITIES: OnceLock<Identities> = OnceLock::new();
    IDENTITIES.get_or_init(|| {
        let fixtures = fixtures::get();
        let root_key = {
            use browntls_crypto::mldsa::{MlDsa44, PrivateKeyFormat, SigningKey};
            let key = SigningKey::<MlDsa44>::from_seed(&[0x4a; 32]);
            let mut der = vec![0; SigningKey::<MlDsa44>::PKCS8_MAX_LEN];
            let len = key
                .to_pkcs8_der(PrivateKeyFormat::Seed, &mut der)
                .expect("PKCS #8");
            der.truncate(len);
            native::sign::any_ml_dsa_type(&PrivatePkcs8KeyDer::from(der)).expect("ML-DSA key")
        };
        // basicConstraints (CA) and keyUsage keyCertSign.
        let ca = [
            extension(0x13, &seq(&[&[0x01, 0x01, 0xff]])),
            extension(0x0f, &[0x03, 0x02, 0x02, 0x04]),
        ];
        let root = certify(
            &*root_key,
            1,
            ("browntls fuzz ML-DSA root", &*root_key),
            &ca,
        );
        // basicConstraints (not a CA), keyUsage digitalSignature,
        // extKeyUsage id-kp-clientAuth.
        let client_auth = tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
        let end_entity = [
            extension(0x13, &seq(&[])),
            extension(0x0f, &[0x03, 0x02, 0x07, 0x80]),
            extension(0x25, &seq(&[&client_auth])),
        ];
        let ml_dsa = fixtures
            .ml_dsa
            .iter()
            .enumerate()
            .map(|(i, pkcs8)| {
                let der = PrivatePkcs8KeyDer::from(pkcs8.clone());
                let keys = [
                    native::sign::any_ml_dsa_type(&der).expect("native ML-DSA key"),
                    rustcrypto::sign::any_ml_dsa_type(&der).expect("RustCrypto ML-DSA key"),
                ];
                let serial = 2 + i as u8;
                let cert = certify(
                    &*root_key,
                    serial,
                    ("client.example", &*keys[0]),
                    &end_entity,
                );
                (cert, keys)
            })
            .collect();
        let mut ml_dsa_roots = RootCertStore::empty();
        ml_dsa_roots.add(root).expect("ML-DSA root");

        let rsa = &fixtures.keys[fixtures::RSA];
        let mut rsa_roots = RootCertStore::empty();
        rsa_roots.add(fixtures.ca.clone()).expect("root");
        Identities {
            ml_dsa_roots: Arc::new(ml_dsa_roots),
            ml_dsa,
            rsa_roots: Arc::new(rsa_roots),
            rsa_chain: rsa.chain.clone(),
            rsa_key: native::sign::any_rsa_pkcs1_legacy_type(&rsa.der()).expect("RSA key"),
        }
    })
}

/// A client certificate verifier that offers the schemes of its inner
/// verifier that `mask` keeps (all without one), and records the scheme of
/// every signature it checks.
#[derive(Debug)]
struct Recording {
    inner: Arc<dyn ClientCertVerifier>,
    mask: Option<Vec<SignatureScheme>>,
    seen: Mutex<Vec<SignatureScheme>>,
}

impl Recording {
    fn seen(&self) -> Vec<SignatureScheme> {
        self.seen.lock().expect("no panic while recording").clone()
    }

    fn record(&self, dss: &DigitallySignedStruct) {
        self.seen
            .lock()
            .expect("no panic while recording")
            .push(dss.scheme);
    }
}

impl ClientCertVerifier for Recording {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.record(dss);
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.record(dss);
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner
            .supported_verify_schemes()
            .into_iter()
            .filter(|scheme| self.mask.as_ref().is_none_or(|m| m.contains(scheme)))
            .collect()
    }
}

/// The verification table of the server's client verifier: the table for
/// `kind` of the chosen provider (for ML-DSA its default), or that
/// provider's classical table, which has neither.
fn table(kind: Kind, rustcrypto: bool, opt_in: bool) -> Arc<CryptoProvider> {
    let mut provider = match rustcrypto {
        false => crate::native_provider(),
        true => crate::rustcrypto_provider(),
    };
    let algs: Option<WebPkiSupportedAlgorithms> = match (opt_in, kind, rustcrypto) {
        (false, _, false) => Some(native::SUPPORTED_SIG_ALGS),
        (false, _, true) => Some(rustcrypto::SUPPORTED_SIG_ALGS),
        (true, Kind::MlDsa, false) => Some(native::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13),
        (true, Kind::MlDsa, true) => Some(rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13),
        (true, Kind::Legacy, false) => Some(native::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY),
        (true, Kind::Legacy, true) => Some(rustcrypto::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY),
    };
    if let Some(algs) = algs {
        provider.signature_verification_algorithms = algs;
    }
    Arc::new(provider)
}

/// Input (after the mode byte, whose flags [`super::client_auth`]
/// documents; here bit 2 means a verifier without the opt-in): a flags
/// byte (bit 0: the verifier is RustCrypto's, bit 1:
/// client authentication optional, bit 2: the ML-DSA key as RustCrypto
/// loads it, the rest modulo 3: the ML-DSA parameter set), and the scheme
/// selector (with a mask over [`CANDIDATES`]). Returns the scheme the
/// client authenticated with, if it did.
pub(super) fn client_auth(input: &mut Input, kind: Kind, mode: u8) -> Option<SignatureScheme> {
    let unbuffered_client = mode & 1 != 0;
    let unbuffered_server = mode & 2 != 0;
    let opt_in = mode & 4 == 0;
    let after_handshake = mode & 8 != 0;
    let resume = mode & 16 != 0;
    let flags = input.byte();
    let rustcrypto_verifier = flags & 1 != 0;
    let mandatory = flags & 2 == 0;
    let rustcrypto_key = flags & 4 != 0;
    let set = usize::from(flags >> 3) % ML_DSA.len();
    let mask = (input.choose(4) == 0).then(|| input.byte());

    let ids = identities();
    let (roots, chain, key) = match kind {
        Kind::MlDsa => {
            let (cert, keys) = &ids.ml_dsa[set];
            let key = keys[usize::from(rustcrypto_key)].clone();
            (ids.ml_dsa_roots.clone(), vec![cert.clone()], key)
        }
        Kind::Legacy => (
            ids.rsa_roots.clone(),
            ids.rsa_chain.clone(),
            ids.rsa_key.clone(),
        ),
    };
    let builder = WebPkiClientVerifier::builder_with_provider(
        roots,
        table(kind, rustcrypto_verifier, opt_in),
    );
    let builder = match mandatory {
        true => builder,
        false => builder.allow_unauthenticated(),
    };
    let verifier = Arc::new(Recording {
        inner: builder.build().expect("client verifier"),
        mask: mask.map(|mask| {
            CANDIDATES
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, scheme)| *scheme)
                .collect()
        }),
        seen: Mutex::default(),
    });

    // What the CertificateRequest lists, and the scheme the client's key
    // signs with from it.
    let offered: Vec<SignatureScheme> = verifier
        .supported_verify_schemes()
        .into_iter()
        .filter(|scheme| tls13_scheme(*scheme) || LEGACY.contains(scheme))
        .collect();
    let expected = match kind {
        Kind::MlDsa => Some(ML_DSA[set]).filter(|scheme| offered.contains(scheme)),
        Kind::Legacy => LEGACY.into_iter().find(|scheme| offered.contains(scheme)),
    };
    // Neither the classical tables nor the other kind's table list them.
    assert!(opt_in || expected.is_none(), "{offered:?}");

    // The certificates are valid a day into the fixture's year.
    let time = Arc::new(FixedTime(unix(fixture().not_before + 86_400)));
    let mut server_config =
        ServerConfig::builder_with_details(fixture().provider.clone(), time.clone())
            .with_protocol_versions(&[&version::TLS13])
            .expect("versions")
            .with_client_cert_verifier(verifier.clone())
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(
                fixture().ea_server.clone(),
            )));
    server_config.request_client_auth_after_handshake = after_handshake;
    let mut client_config = ClientConfig::builder_with_details(fixture().provider.clone(), time)
        .with_protocol_versions(&[&version::TLS13])
        .expect("versions")
        .with_root_certificates(fixture().roots.clone())
        .with_client_auth_certified_key(CertifiedKey::new(chain.clone(), key));
    client_config.enable_post_handshake_auth = after_handshake;
    let (client_config, server_config) = (Arc::new(client_config), Arc::new(server_config));
    let pair = || {
        let name = ServerName::try_from("localhost").expect("name");
        let client: Client = if unbuffered_client {
            End::unbuffered(
                UnbufferedClientConnection::new(client_config.clone(), name).expect("client"),
            )
        } else {
            End::Buffered(ClientConnection::new(client_config.clone(), name).expect("client"))
        };
        let server: Server = if unbuffered_server {
            End::unbuffered(UnbufferedServerConnection::new(server_config.clone()).expect("server"))
        } else {
            End::Buffered(ServerConnection::new(server_config.clone()).expect("server"))
        };
        (client, server)
    };

    let (mut client, mut server) = pair();
    let mut result = connect(&mut client, &mut server);
    if after_handshake {
        // Nothing is asked for in the handshake.
        assert!(result.is_ok(), "{result:?}");
        assert!(server.peer_certificates().is_none());
        assert!(verifier.seen().is_empty());
        result = server
            .request_client_auth()
            .and_then(|()| exchange(&mut client, &mut server));
    }

    let status = server.post_handshake_auth_status();
    if offered.is_empty() {
        // A CertificateRequest must list a scheme: the server refuses to
        // send one, in the handshake or after it.
        assert!(matches!(result, Err(Error::General(_))), "{result:?}");
        assert!(verifier.seen().is_empty());
        assert!(server.peer_certificates().is_none());
        assert_eq!(status, None);
        return None;
    }
    match expected {
        Some(scheme) => {
            assert!(result.is_ok(), "{kind:?} {scheme:?}: {result:?}");
            assert_eq!(verifier.seen(), [scheme]);
            assert_eq!(server.peer_certificates(), Some(&chain[..]));
            if after_handshake {
                assert_eq!(status, Some(PostHandshakeAuthStatus::Authenticated));
            }
        }
        None => {
            assert!(verifier.seen().is_empty());
            assert!(server.peer_certificates().is_none());
            if mandatory {
                assert_eq!(result, Err(Error::NoCertificatesPresented));
            } else {
                assert!(result.is_ok(), "{result:?}");
            }
            if after_handshake {
                let declined = (!mandatory).then_some(PostHandshakeAuthStatus::Declined);
                let status_expected = declined.or(Some(PostHandshakeAuthStatus::Requested));
                assert_eq!(status, status_expected);
            }
        }
    }

    // A resumed connection signs nothing and keeps what the server knew.
    if resume && !after_handshake && result.is_ok() {
        let (mut client, mut server) = pair();
        let result = connect(&mut client, &mut server);
        if result.is_ok() && server.handshake_kind() == Some(HandshakeKind::Resumed) {
            assert_eq!(verifier.seen().len(), usize::from(expected.is_some()));
            let peer = server.peer_certificates();
            assert_eq!(peer, expected.map(|_| &chain[..]));
        }
    }
    expected
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The identity seeds authenticate with every ML-DSA parameter set and
    /// every legacy hash, in and after the handshake, and also decline and
    /// fail for want of the opt-in or of a listed scheme.
    #[test]
    fn seeds_reach_every_scheme_and_the_refusals() {
        crate::init();
        let mut reached = Vec::new();
        let mut refused = [0usize; 2];
        for seed in super::super::super::seeds() {
            if seed.first() != Some(&8) || seed[1] & 0x60 == 0 {
                continue;
            }
            // Mode bits 5-6: 1 is ML-DSA, 2 legacy RSA; 3 belongs to the
            // delegated-credential path of `client_auth.rs`.
            let (mode, kind) = match seed[1] & 0x60 {
                0x20 => (seed[1], Kind::MlDsa),
                0x40 => (seed[1], Kind::Legacy),
                _ => continue,
            };
            let after = mode & 8 != 0;
            match client_auth(&mut Input::new(&seed[2..]), kind, mode) {
                Some(scheme) => reached.push((scheme, after)),
                None => refused[usize::from(mode & 4 != 0)] += 1,
            }
        }
        for scheme in ML_DSA.into_iter().chain(LEGACY) {
            for after in [false, true] {
                assert!(reached.contains(&(scheme, after)), "{scheme:?} {after}");
            }
        }
        // Without the opt-in, and with it but an unlisted scheme.
        assert!(refused.iter().all(|n| *n > 0), "{refused:?}");
    }
}
