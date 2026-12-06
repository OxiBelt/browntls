//! Certificate Transparency for `connect` (version 2.0, RFC 9162: checking
//! the server's SCTs) and `serve` (serving SCT lists of RFC 6962 and RFC
//! 9162).

use std::path::{Path, PathBuf};

use browntls::ClientConnection;
use browntls::client::ServerCertVerifierBuilder;
use browntls::revocation::RevocationDigests;
use browntls::sign::CertifiedKey;
use browntls::transparency::{CtV2LogConfig, CtV2Requirements};
use clap::Args;

use crate::cmd::key::load_public_key;
use crate::error::{Context, Error, Result};
use crate::output::Report;
use crate::x509;

/// The Certificate Transparency options of `connect`.
#[derive(Args, Debug)]
pub(crate) struct CtClientArgs {
    /// Require Certificate Transparency 2.0 (RFC 9162) SCTs for the
    /// server's certificate from this log, given as `OID=FILE`: the log ID
    /// as a dotted OID and the log's public key (P-256 or Ed25519, PEM or
    /// DER); repeatable. The SCTs may come in the TLS extension, a stapled
    /// OCSP response or the certificate.
    #[arg(
        long,
        value_name = "OID=KEY",
        conflicts_with_all = ["insecure", "psk_identity", "tls12_psk_identity"]
    )]
    ct_log: Vec<String>,
    /// With `--ct-log`, how many verified SCTs are needed.
    #[arg(long, value_name = "N", default_value_t = 1, requires = "ct_log")]
    ct_min_scts: usize,
    /// With `--ct-log`, from how many distinct logs.
    #[arg(long, value_name = "N", default_value_t = 1, requires = "ct_log")]
    ct_min_logs: usize,
    /// Ask the server for its Certificate Transparency 2.0 items (the
    /// `transparency_info` extension) without checking them, to report or
    /// save them.
    #[arg(long)]
    request_transparency: bool,
    /// Write the `TransItemList` the server sent (binary) to this new file.
    #[arg(long, value_name = "FILE")]
    save_transparency_info: Option<PathBuf>,
}

impl CtClientArgs {
    /// Whether a CT policy is configured.
    pub(super) fn enabled(&self) -> bool {
        !self.ct_log.is_empty()
    }

    /// Whether the extension is to be requested without a policy.
    pub(super) fn request(&self) -> bool {
        self.request_transparency || self.save_transparency_info.is_some()
    }

    /// Adds the CT requirements of `--ct-log` to `builder`.
    pub(super) fn apply(
        &self,
        builder: ServerCertVerifierBuilder,
    ) -> Result<ServerCertVerifierBuilder> {
        if self.ct_log.is_empty() {
            return Ok(builder);
        }
        let mut logs = Vec::new();
        for entry in &self.ct_log {
            let (oid, path) = entry
                .split_once('=')
                .ok_or_else(|| Error::new(format!("--ct-log {entry:?} is not OID=FILE")))?;
            let id = x509::oid_from_dotted(oid)
                .ok_or_else(|| Error::new(format!("--ct-log: {oid:?} is not a dotted OID")))?;
            let spki = load_public_key(Path::new(path))?.to_spki_der()?;
            logs.push(CtV2LogConfig::new(id, spki));
        }
        if self.ct_min_scts == 0 || self.ct_min_logs == 0 || self.ct_min_logs > self.ct_min_scts {
            return Err(Error::new(
                "--ct-min-scts and --ct-min-logs must be at least 1, with no more logs than SCTs",
            ));
        }
        let mut requirements = CtV2Requirements::new(RevocationDigests::native(), logs);
        requirements.min_verified_scts = self.ct_min_scts;
        requirements.min_distinct_logs = self.ct_min_logs;
        Ok(builder.with_certificate_transparency(requirements))
    }

    /// Adds what the server sent and what was verified to the report, and
    /// saves the list if asked.
    pub(super) fn report(&self, report: Report, conn: &ClientConnection) -> Result<Report> {
        let mut report = report;
        if let Some(status) = conn.peer_transparency_status() {
            report = report.str(
                "Transparency",
                format!(
                    "{} verified SCTs from {} logs ({} with proven inclusion)",
                    status.verified_scts, status.distinct_logs, status.inclusion_proven
                ),
            );
        }
        let info = conn.peer_transparency_info();
        if self.enabled() || self.request() {
            report = report.str(
                "Transparency info",
                info.map_or_else(|| "(none)".to_owned(), |i| format!("{} bytes", i.len())),
            );
        }
        if let Some(path) = &self.save_transparency_info {
            let info = info.ok_or_else(|| Error::new("the server sent no transparency_info"))?;
            crate::io::write_new(path, info)?;
        }
        Ok(report)
    }
}

/// The Certificate Transparency options of `serve`.
#[derive(Args, Debug)]
pub(crate) struct CtServerArgs {
    /// Send this RFC 6962 `SignedCertificateTimestampList` (binary, TLS
    /// encoding) to clients that ask for SCTs.
    #[arg(long, value_name = "FILE", requires = "cert")]
    sct_list: Option<PathBuf>,
    /// Send this RFC 9162 `TransItemList` (binary) in the
    /// `transparency_info` extension to clients that offer it.
    #[arg(long, value_name = "FILE", requires = "cert")]
    transparency_info: Option<PathBuf>,
}

impl CtServerArgs {
    /// Adds the lists to the server's credential.
    pub(super) fn apply(&self, key: &mut CertifiedKey) -> Result<()> {
        if let Some(path) = &self.sct_list {
            key.set_sct_list(Some(crate::io::read_object(path)?))
                .map_err(|e| Error::new(e.to_string()))
                .context(path.display())?;
        }
        if let Some(path) = &self.transparency_info {
            key.set_transparency_info(Some(crate::io::read_object(path)?))
                .map_err(|e| Error::new(e.to_string()))
                .context(path.display())?;
        }
        Ok(())
    }
}
