//! RFC 6066 §6 `trusted_ca_keys` (TLS 1.2):
//! `client --trusted-ca-key TYPE[:CA]` (repeatable) and
//! `server --trusted-ca-chain CA,CERT,KEY` (repeatable).
//!
//! A client lists one identifier per option, in order: `pre_agreed`, or
//! `cert_sha1_hash`, `key_sha1_hash` or `x509_name` of the CA certificate in
//! the PEM file `CA`. Its `connection` event reports whether the server
//! acknowledged the list (`trusted_ca_keys_acknowledged`).
//!
//! A server registers each chain under the three identifiers of the CA
//! certificate it ends in, with `ResolvesServerCertUsingTrustedCaKeys`, and
//! falls back to its `--cert` and `--key` chain.

use std::sync::Arc;

use browntls::crypto::native;
use browntls::pki_types::PrivateKeyDer;
use browntls::pki_types::pem::PemObject;
use browntls::server::{ResolvesServerCert, ResolvesServerCertUsingTrustedCaKeys};
use browntls::sign::{CertifiedKey, SingleCertAndKey};
use browntls::{ClientConfig, TrustedAuthority};

use super::{Options, Result, certs};

/// The identifier of one `--trusted-ca-key` value.
fn authority(value: &str) -> Result<TrustedAuthority> {
    if value == "pre_agreed" {
        return Ok(TrustedAuthority::PreAgreed);
    }
    let (kind, path) = value
        .split_once(':')
        .ok_or_else(|| format!("--trusted-ca-key {value:?}: expected TYPE:CA or pre_agreed"))?;
    let ca = certs(path)?
        .into_iter()
        .next()
        .ok_or_else(|| format!("{path}: no certificate"))?;
    match kind {
        "cert_sha1_hash" => Ok(TrustedAuthority::cert_sha1_hash(&ca, native::sha1)),
        "key_sha1_hash" => TrustedAuthority::key_sha1_hash(&ca, native::sha1),
        "x509_name" => TrustedAuthority::x509_name(&ca),
        _ => {
            return Err(format!(
                "--trusted-ca-key: unknown identifier type {kind:?}"
            ));
        }
    }
    .map_err(|e| format!("{path}: {e}"))
}

/// Gives a client the `--trusted-ca-key` list, if any.
pub(super) fn client(o: &Options, config: &mut ClientConfig) -> Result<()> {
    if !o.trusted_ca_keys.is_empty() {
        let list = o
            .trusted_ca_keys
            .iter()
            .map(|value| authority(value))
            .collect::<Result<Vec<_>>>()?;
        config.trusted_ca_keys = Some(list);
    }
    Ok(())
}

/// The resolver of a server with `--trusted-ca-chain` options: those
/// chains under their roots' identifiers, then `fallback`.
pub(super) fn resolver(
    o: &Options,
    fallback: Arc<CertifiedKey>,
) -> Result<Option<Arc<dyn ResolvesServerCert>>> {
    if o.trusted_ca_chains.is_empty() {
        return Ok(None);
    }
    let provider = o.provider();
    let mut resolver =
        ResolvesServerCertUsingTrustedCaKeys::new(Arc::new(SingleCertAndKey::from(fallback)));
    for (ca, cert, key) in &o.trusted_ca_chains {
        let root = certs(ca)?
            .into_iter()
            .next()
            .ok_or_else(|| format!("{ca}: no certificate"))?;
        let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e:?}"))?;
        let certified =
            CertifiedKey::from_der(certs(cert)?, key, &provider).map_err(|e| e.to_string())?;
        resolver
            .add_for_root(&root, native::sha1, Arc::new(certified))
            .map_err(|e| format!("{ca}: {e}"))?;
    }
    Ok(Some(Arc::new(resolver)))
}
