//! Certificate Transparency 2.0 (RFC 9162): the `transparency_info`
//! extension.
//!
//! ```text
//! client --ct-log IDFILE,SPKIFILE   (repeatable) a trusted log: its ID
//!                                   (the OID's contents) and its key
//!        --ct-min-scts N            SCTs that must verify, from as many
//!                                   logs (default 1)
//!        --ct-require-inclusion     only SCTs with proven inclusion count
//! server --transparency-info FILE   the TransItemList to send
//! ```
//!
//! A client with logs verifies the server certificate with a WebPKI
//! verifier and `CtV2Requirements`, so it offers the extension and refuses
//! a certificate without enough evidence. Its `connection` event reports
//! `transparency`: `scts=N,logs=N,inclusion=N`, what the verifier counted.

use std::sync::Arc;

use browntls::ClientConnection;
use browntls::client::WebPkiServerVerifier;
use browntls::revocation::RevocationDigests;
use browntls::sign::CertifiedKey;
use browntls::transparency::{CtV2LogConfig, CtV2Requirements};

use super::output::Value;
use super::{Options, Result, read_file, roots};

pub(super) fn enabled(o: &Options) -> bool {
    !o.ct_logs.is_empty()
}

/// The client's verifier: the roots in `ca` and the trusted logs.
pub(super) fn verifier(o: &Options, ca: &str) -> Result<Arc<WebPkiServerVerifier>> {
    let mut logs = Vec::new();
    for value in &o.ct_logs {
        let (id, spki) = value
            .split_once(',')
            .ok_or_else(|| format!("--ct-log {value:?}: expected IDFILE,SPKIFILE"))?;
        logs.push(CtV2LogConfig::new(read_file(id)?, read_file(spki)?));
    }
    let mut requirements = CtV2Requirements::new(RevocationDigests::native(), logs);
    let min = o.ct_min_scts.unwrap_or(1);
    requirements.min_verified_scts = min;
    requirements.min_distinct_logs = min;
    requirements.require_inclusion = o.ct_require_inclusion;
    WebPkiServerVerifier::builder_with_provider(roots(ca)?, o.provider())
        .with_certificate_transparency(requirements)
        .build()
        .map_err(|e| e.to_string())
}

/// Puts the `--transparency-info` list on a server's credential.
pub(super) fn set_list(o: &Options, certified: &mut CertifiedKey) -> Result<()> {
    if let Some(path) = &o.transparency_info {
        certified
            .set_transparency_info(Some(read_file(path)?))
            .map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(())
}

/// The `connection` event's field of a client with logs.
pub(super) fn fields(o: &Options, conn: &ClientConnection) -> Vec<(&'static str, Value)> {
    if !enabled(o) {
        return Vec::new();
    }
    let value = conn.peer_transparency_status().map_or_else(
        || "none".to_owned(),
        |s| {
            format!(
                "scts={},logs={},inclusion={}",
                s.verified_scts, s.distinct_logs, s.inclusion_proven
            )
        },
    );
    vec![("transparency", value.into())]
}
