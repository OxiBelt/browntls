//! OpenPGP certificates for TLS 1.2 (RFC 6091).
//!
//! ```text
//! browntls-e2e openpgp-cert --key KEY --user-id UID --out FILE
//!     [--openpgp-created-at UNIX_SECONDS] (test fixture only)
//! client|server --openpgp-cert FILE --openpgp-key KEY   (own credential)
//!               --openpgp-peer FILE                     (trusted peer)
//!               --openpgp-send-fingerprint
//! ```
//!
//! `openpgp-cert` makes a version 4 certificate for the PKCS#8 key `KEY`
//! (its primary key, which may certify, sign and authenticate), with one
//! user ID, created a minute ago, and writes it to `FILE` in binary form.
//!
//! A client offers OpenPGP (before X.509) when it trusts a peer
//! certificate (`--openpgp-peer`, pinned by its primary key fingerprint)
//! and presents its own when the server asks. A server selects OpenPGP
//! when it has a credential and, with `--openpgp-peer`, requires an
//! OpenPGP client certificate with that fingerprint. The credential's
//! signing key is the certificate's primary key. With
//! `--openpgp-send-fingerprint` a side sends its certificate's fingerprint
//! alone (`subkey_cert_fingerprint`); either side finds a peer's
//! fingerprint in its `--openpgp-peer` certificate.
//!
//! The blocking `connection` events then report `certificate_type`
//! (`OpenPGP` when the peer authenticated with an OpenPGP certificate,
//! else `X.509`) and `peer_openpgp_user_id`, its first user ID.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use browntls::crypto::native;
use browntls::openpgp::{
    Fingerprint, OpenPgpCertificate, OpenPgpCertificateBuilder, OpenPgpClientConfig,
    OpenPgpCredential, OpenPgpServerConfig, PinnedOpenPgpVerifier, ResolvesOpenPgpFingerprint,
};
use browntls::pki_types::pem::PemObject;
use browntls::pki_types::{PrivateKeyDer, UnixTime};
use browntls::sign::SigningKey;
use browntls::{ClientConfig, CommonState, ServerConfig};

use super::output::Value;
use super::{Options, Result, emit, read_file};

fn signing_key(path: &str, o: &Options) -> Result<Arc<dyn SigningKey>> {
    let key = PrivateKeyDer::from_pem_file(path).map_err(|e| format!("{path}: {e:?}"))?;
    o.provider()
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("{path}: {e}"))
}

fn certificate(path: &str) -> Result<OpenPgpCertificate> {
    OpenPgpCertificate::parse(&read_file(path)?, &native::OPENPGP_HASHES)
        .map_err(|e| format!("{path}: {e}"))
}

/// `openpgp-cert`: writes the certificate and reports its fingerprint.
pub(super) fn make_certificate(o: &Options) -> Result<()> {
    let (Some(key), Some(user_id), Some(out)) = (&o.key, &o.openpgp_user_id, &o.out) else {
        return Err("openpgp-cert needs --key, --user-id and --out".into());
    };
    let now = UnixTime::now().as_secs();
    let created_at = o.openpgp_created_at.unwrap_or(now.saturating_sub(60));
    if created_at > now.saturating_sub(60) || created_at > u64::from(u32::MAX) {
        return Err(
            "--openpgp-created-at must be a version 4 time at least 60 seconds in the past".into(),
        );
    }
    let created = UnixTime::since_unix_epoch(Duration::from_secs(created_at));
    let cert = OpenPgpCertificateBuilder::new(signing_key(key, o)?, created)
        .user_id(user_id.as_bytes())
        .build(&native::OPENPGP_HASHES)
        .map_err(|e| e.to_string())?;
    std::fs::write(out, &cert).map_err(|e| format!("{out}: {e}"))?;
    let parsed =
        OpenPgpCertificate::parse(&cert, &native::OPENPGP_HASHES).map_err(|e| e.to_string())?;
    emit(&[
        ("event", "openpgp-cert".into()),
        ("fingerprint", format!("{:?}", parsed.fingerprint()).into()),
    ]);
    Ok(())
}

/// The `--openpgp-cert`/`--openpgp-key` credential, if given.
fn credential(o: &Options) -> Result<Option<Arc<OpenPgpCredential>>> {
    let (cert, key) = match (&o.openpgp_cert, &o.openpgp_key) {
        (Some(cert), Some(key)) => (cert, key),
        (None, None) => return Ok(None),
        _ => return Err("--openpgp-cert and --openpgp-key go together".into()),
    };
    let key_id = certificate(cert)?.key_ids()[0];
    OpenPgpCredential::new(
        read_file(cert)?,
        key_id,
        signing_key(key, o)?,
        &o.provider(),
        &native::OPENPGP_HASHES,
    )
    .map(|c| Some(Arc::new(c)))
    .map_err(|e| format!("{cert}: {e}"))
}

/// The `--openpgp-peer` certificate, by fingerprint.
#[derive(Debug)]
struct PeerCertificate(OpenPgpCertificate);

/// Set once the peer's fingerprint was resolved (each command runs one
/// OpenPGP connection); the `connection` event reports it as
/// `openpgp_fingerprint_resolved`.
static RESOLVED: AtomicBool = AtomicBool::new(false);

impl ResolvesOpenPgpFingerprint for PeerCertificate {
    fn resolve(&self, fingerprint: &Fingerprint) -> Option<Vec<u8>> {
        let found = self.0.fingerprint() == *fingerprint;
        if found {
            RESOLVED.store(true, Ordering::Relaxed);
        }
        found.then(|| self.0.as_bytes().to_vec())
    }
}

type Peer = (Arc<PinnedOpenPgpVerifier>, Arc<PeerCertificate>);

/// The `--openpgp-peer` verifier and fingerprint resolver, if given.
fn peer(o: &Options) -> Result<Option<Peer>> {
    o.openpgp_peer
        .as_deref()
        .map(|path| {
            let cert = certificate(path)?;
            let verifier = PinnedOpenPgpVerifier {
                fingerprints: vec![cert.fingerprint()],
            };
            Ok((Arc::new(verifier), Arc::new(PeerCertificate(cert))))
        })
        .transpose()
}

pub(super) fn client(o: &Options, config: &mut ClientConfig) -> Result<()> {
    let credential = credential(o)?;
    match peer(o)? {
        Some((verifier, resolver)) => {
            let mut openpgp = OpenPgpClientConfig::new(verifier, native::OPENPGP_HASHES);
            openpgp.credential = credential;
            openpgp.fingerprint_resolver = Some(resolver);
            openpgp.send_fingerprint = o.openpgp_send_fingerprint;
            config.openpgp = Some(Arc::new(openpgp));
        }
        None if credential.is_some() => {
            return Err("client --openpgp-cert needs --openpgp-peer".into());
        }
        None => {}
    }
    Ok(())
}

pub(super) fn server(o: &Options, config: &mut ServerConfig) -> Result<()> {
    let peer = peer(o)?;
    match credential(o)? {
        Some(credential) => {
            let mut openpgp = OpenPgpServerConfig::new(credential, native::OPENPGP_HASHES);
            openpgp.send_fingerprint = o.openpgp_send_fingerprint;
            if let Some((verifier, resolver)) = peer {
                openpgp.client_verifier = Some(verifier);
                openpgp.client_auth_mandatory = true;
                openpgp.fingerprint_resolver = Some(resolver);
            }
            config.openpgp = Some(Arc::new(openpgp));
        }
        None if peer.is_some() => {
            return Err("server --openpgp-peer needs --openpgp-cert".into());
        }
        None => {}
    }
    Ok(())
}

/// The fields of a `connection` event, when OpenPGP is configured.
pub(super) fn fields(o: &Options, conn: &CommonState) -> Vec<(&'static str, Value)> {
    if o.openpgp_cert.is_none() && o.openpgp_peer.is_none() {
        return Vec::new();
    }
    let peer = conn.peer_openpgp();
    let user_id = peer.and_then(|p| p.user_ids().first()).map_or_else(
        || "none".to_owned(),
        |u| String::from_utf8_lossy(u).into_owned(),
    );
    vec![
        (
            "certificate_type",
            if peer.is_some() { "OpenPGP" } else { "X.509" }.into(),
        ),
        ("peer_openpgp_user_id", user_id.into()),
        (
            "openpgp_fingerprint_resolved",
            Value::Bool(RESOLVED.load(Ordering::Relaxed)),
        ),
    ]
}
