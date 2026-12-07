//! Encrypted Client Hello (RFC 9849) for `connect` (offering a server's
//! configuration, or GREASE) and `serve` (shared mode: decrypting with its
//! own keys).

use std::path::PathBuf;
use std::sync::Arc;

use browntls::crypto::native::hpke::{ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128};
use browntls::ech::pem::EchPem;
use browntls::ech::{EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchStatus, RejectedEch};
use browntls::tokio::TlsConnector;
use browntls::tokio::client::TlsStream;
use browntls::{ClientConfig, ServerConfig};
use clap::Args;
use tokio::net::TcpStream;

use super::connect::Target;
use super::handshake_error;
use crate::cmd::ech::load;
use crate::error::{Error, Result};
use crate::output::Report;

/// The ECH options of `connect`.
#[derive(Args, Debug)]
pub(crate) struct EchClientArgs {
    /// Offer Encrypted Client Hello (RFC 9849; TLS 1.3) with the first
    /// usable configuration in this file: an `ECHCONFIG` PEM file (RFC
    /// 9934), the Base64 `ECHConfigList` of a DNS HTTPS record, or the
    /// binary list. The server name is sent in the encrypted inner
    /// ClientHello; the outer one carries the configuration's public
    /// name.
    #[arg(long, value_name = "FILE", conflicts_with = "ech_grease")]
    ech_config: Option<PathBuf>,
    /// Send a GREASE ECH extension (RFC 9849 §6.2): one shaped like a real
    /// offer, for a client without a configuration.
    #[arg(long)]
    ech_grease: bool,
    /// If the server rejects ECH and sends retry configurations, connect
    /// once more with them (RFC 9849 §6.1.6).
    #[arg(long, requires = "ech_config", conflicts_with = "resume")]
    ech_retry: bool,
    /// Write the retry configurations of a server that rejects ECH to this
    /// new file (`ECHCONFIG` PEM).
    #[arg(long, value_name = "FILE", requires = "ech_config")]
    save_ech_retry: Option<PathBuf>,
}

impl EchClientArgs {
    /// Whether ECH or GREASE is offered.
    pub(super) fn enabled(&self) -> bool {
        self.ech_config.is_some() || self.ech_grease
    }

    /// The client's ECH mode, if any.
    pub(super) fn mode(&self) -> Result<Option<EchMode>> {
        if let Some(path) = &self.ech_config {
            let pem = load(path)?;
            let config = EchConfig::from_pem(&pem, ALL_SUPPORTED_SUITES)
                .map_err(|e| Error::new(format!("{}: {e}", path.display())))?;
            return Ok(Some(EchMode::Enable(config)));
        }
        if self.ech_grease {
            let grease = EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128)
                .map_err(|e| Error::new(format!("cannot prepare GREASE ECH: {e}")))?;
            return Ok(Some(EchMode::Grease(grease)));
        }
        Ok(None)
    }

    /// Connects with `config` (and `connector` around it); if the server
    /// rejects ECH, saves its retry configurations and, with
    /// `--ech-retry`, connects once more with them. Returns the stream and
    /// whether it is the retry.
    pub(super) async fn connect(
        &self,
        target: &Target<'_>,
        config: &Arc<ClientConfig>,
        connector: impl Fn(Arc<ClientConfig>) -> TlsConnector,
    ) -> Result<(TlsStream<TcpStream>, bool)> {
        let error = match target.try_handshake(connector(Arc::clone(config))).await? {
            Ok(tls) => return Ok((tls, false)),
            Err(e) => e,
        };
        let Some(rejected) = rejected(&error) else {
            return Err(handshake_error(&error));
        };
        let retry = rejected.retry_configs();
        if let (Some(path), Some(list)) = (&self.save_ech_retry, retry) {
            let pem = EchPem::from_config_list(list)
                .map_err(|e| Error::new(format!("unusable retry configurations: {e}")))?;
            crate::io::write_new(path, &pem.to_public_pem())?;
        }
        match retry {
            Some(list) if self.ech_retry && rejected.can_retry() => {
                let ech = EchConfig::new(list, ALL_SUPPORTED_SUITES)
                    .map_err(|e| Error::new(format!("unusable retry configurations: {e}")))?;
                let mut again = ClientConfig::clone(config);
                again.ech_mode = Some(EchMode::Enable(ech));
                let tls = target.handshake(connector(Arc::new(again))).await?;
                Ok((tls, true))
            }
            Some(_) => Err(Error::negative(
                "handshake failed: the server rejected ECH and sent retry \
                 configurations (see --save-ech-retry and --ech-retry)",
            )),
            None => Err(Error::negative(
                "handshake failed: the server rejected ECH without retry configurations",
            )),
        }
    }

    /// Adds the ECH outcome to the report.
    pub(super) fn report(
        &self,
        report: Report,
        conn: &browntls::ClientConnection,
        retried: bool,
    ) -> Report {
        if !self.enabled() {
            return report;
        }
        let status = status_name(conn.ech_status());
        let status = if retried {
            format!("{status} (after retry)")
        } else {
            status.to_owned()
        };
        report.str("ECH", status)
    }
}

/// The ECH rejection inside a handshake error, if it is one.
fn rejected(e: &std::io::Error) -> Option<&RejectedEch> {
    match e.get_ref()?.downcast_ref::<browntls::Error>()? {
        browntls::Error::RejectedEch(rejected) => Some(rejected),
        _ => None,
    }
}

/// How an ECH status is reported.
pub(super) fn status_name(status: EchStatus) -> &'static str {
    match status {
        EchStatus::NotOffered => "not offered",
        EchStatus::Grease => "GREASE",
        EchStatus::Offered => "offered",
        EchStatus::Accepted => "accepted",
        EchStatus::Rejected => "rejected",
        _ => "unknown",
    }
}

/// The ECH options of `serve`.
#[derive(Args, Debug)]
pub(crate) struct EchServerArgs {
    /// Accept Encrypted Client Hello (RFC 9849, shared mode) with this key
    /// (`browntls ech generate`); repeatable. The certificate must also
    /// cover the keys' public names, which clients authenticate when the
    /// server rejects ECH.
    #[arg(long, value_name = "FILE", requires = "cert")]
    ech_key: Vec<PathBuf>,
    /// Send these configurations to clients whose ECH offer does not
    /// decrypt, instead of the configurations of `--ech-key`; repeatable.
    #[arg(long, value_name = "FILE", requires = "ech_key")]
    ech_retry_config: Vec<PathBuf>,
}

impl EchServerArgs {
    /// Whether ECH keys are configured.
    pub(super) fn enabled(&self) -> bool {
        !self.ech_key.is_empty()
    }

    /// Installs the keys and retry configurations in `config`.
    pub(super) fn apply(&self, config: &mut ServerConfig) -> Result<()> {
        if self.ech_key.is_empty() {
            return Ok(());
        }
        let keys = self
            .ech_key
            .iter()
            .map(|path| {
                let pem = load(path)?;
                if pem.has_private_key() {
                    Ok(pem)
                } else {
                    Err(Error::new(format!(
                        "{}: no ECH private key in the file",
                        path.display()
                    )))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let retry = if self.ech_retry_config.is_empty() {
            keys.iter()
                .map(|k| {
                    EchPem::from_config_list(k.ech_config_list())
                        .map_err(|e| Error::new(format!("unusable ECH configuration: {e}")))
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            self.ech_retry_config
                .iter()
                .map(|p| load(p))
                .collect::<Result<Vec<_>>>()?
        };
        let ech = EchServerConfig::from_pems(&keys, &retry, ALL_SUPPORTED_SUITES)
            .map_err(|e| Error::new(format!("unusable ECH keys: {e}")))?;
        config.ech = Some(Arc::new(ech));
        Ok(())
    }
}
