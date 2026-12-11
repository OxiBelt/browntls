//! `browntls connect`: a TLS client that prints what it negotiated and
//! then, unless told to stop after the handshake, carries standard input
//! to the server and the server's data to standard output.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use browntls::ClientConfig;
use browntls::client::WebPkiServerVerifier;
use browntls::pki_types::ServerName;
use browntls::tokio::TlsConnector;
use browntls::tokio::client::TlsStream;
use clap::Args;
use tokio::net::TcpStream;

use super::ech::EchClientArgs;
use super::psk::{self, PskArgs};
use super::revocation::{self, OcspClientArgs};
use super::rpk::RpkClientArgs;
use super::session::{Exporter, SessionArgs, SessionOutcome};
use super::transparency::CtClientArgs;
use super::{
    TlsArgs, chain_and_key, dtls, handshake_error, insecure, pump, resume, roots, runtime,
    save_peer_certs, session_report,
};
use crate::error::{Error, Result};
use crate::output::Format;

/// The port when `HOST` has none.
const DEFAULT_PORT: u16 = 443;

/// Connect to a TLS server, show the session and exchange data.
#[derive(Args, Debug)]
pub(crate) struct ConnectArgs {
    /// The server: `HOST`, `HOST:PORT` or `[IPv6]:PORT` (default port
    /// 443).
    #[arg(value_name = "HOST[:PORT]")]
    target: String,
    /// The name to send in SNI and to check the certificate against
    /// (default: the host).
    #[arg(long, value_name = "NAME")]
    server_name: Option<String>,
    /// Trust anchors (PEM or DER), repeatable (default: `SSL_CERT_FILE`
    /// or the system's CA bundle).
    #[arg(long, value_name = "FILE")]
    roots: Vec<PathBuf>,
    /// Do not check the server's certificate (chain, validity or name):
    /// anyone on the network path can impersonate the server. The
    /// handshake signature is still checked against the certificate's
    /// key. A warning is printed to standard error. For testing only;
    /// trust a private CA with `--roots` instead where possible.
    #[arg(long, conflicts_with = "roots")]
    insecure: bool,
    /// Client certificate chain (PEM or DER) for client authentication.
    #[arg(long, value_name = "FILE", requires = "key")]
    cert: Option<PathBuf>,
    /// Private key of `--cert`.
    #[arg(long, value_name = "FILE", requires = "cert")]
    key: Option<PathBuf>,
    #[command(flatten)]
    tls: TlsArgs,
    #[command(flatten)]
    session: SessionArgs,
    #[command(flatten)]
    psk: PskArgs,
    #[command(flatten)]
    ocsp: OcspClientArgs,
    #[command(flatten)]
    ct: CtClientArgs,
    #[command(flatten)]
    rpk: RpkClientArgs,
    #[command(flatten)]
    ech: EchClientArgs,
    /// First make a full handshake and close, then connect again and
    /// resume that session (a TLS 1.3 ticket, or a TLS 1.2 session ID or
    /// ticket). The report describes the second connection and the kind of
    /// the first handshake.
    #[arg(long)]
    resume: bool,
    /// With `--resume`, send the content of this file as 0-RTT ("early")
    /// data on the second connection, if the server's ticket allows it
    /// (TLS 1.3). Early data can be replayed by an attacker: send only
    /// what is safe to repeat. Data the server declines is sent again
    /// after the handshake.
    #[arg(long, value_name = "FILE", requires = "resume")]
    early_data: Option<PathBuf>,
    /// Use DTLS over UDP instead of TLS over TCP: DTLS 1.3 (RFC 9147), or
    /// DTLS 1.2 (RFC 6347) with `--tls-version 1.2`. Each read of standard
    /// input is sent as one datagram, and each datagram received is
    /// written out whole; after the end of standard input the client waits
    /// for the server's last datagrams (`--dtls-linger`).
    #[arg(
        long,
        conflicts_with_all = [
            "resume", "early_data", "ocsp_fetch", "ech_retry", "save_ech_retry",
            "ct_log", "request_transparency", "save_transparency_info",
        ]
    )]
    dtls: bool,
    /// With `--dtls`, seconds to wait for the server's last datagrams
    /// after the end of standard input (each new datagram restarts the
    /// wait).
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 1,
        requires = "dtls",
        value_parser = clap::value_parser!(u64).range(0..=3600)
    )]
    dtls_linger: u64,
    /// Print the session report to standard output and close after the
    /// handshake, without reading standard input.
    #[arg(long)]
    handshake_only: bool,
    /// Do not print the session report (data mode only).
    #[arg(long, short, conflicts_with = "handshake_only")]
    quiet: bool,
    /// Write the server's certificate chain as PEM to this file.
    #[arg(long, value_name = "FILE")]
    save_certs: Option<PathBuf>,
    /// Seconds allowed for connecting and the handshake.
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    timeout: u64,
    /// Report format (the report goes to standard error in data mode).
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// Runs `browntls connect`.
pub(crate) fn run(args: &ConnectArgs) -> Result<()> {
    let (host, port) = split_target(&args.target)?;
    let name = args.server_name.clone().unwrap_or_else(|| host.clone());
    let server_name = ServerName::try_from(name.clone())
        .map_err(|_| Error::new(format!("{name:?} is not a valid server name")))?;
    let exporter = args.session.exporter()?;
    let early = match &args.early_data {
        Some(path) => {
            let data = crate::io::read_object(path)?;
            Some(resume::EarlyData::new(data)?)
        }
        None => None,
    };
    let mut config = config(args)?;
    config.enable_early_data = early.is_some();
    let config = Arc::new(config);
    if args.insecure {
        eprintln!("{}", insecure::WARNING);
    }
    let limit = Duration::from_secs(args.timeout);
    let target = Target {
        host: &host,
        port,
        server_name,
        limit,
        timeout: args.timeout,
    };
    let rt = runtime()?;
    if args.dtls {
        let name = target.server_name.clone();
        let result = rt.block_on(run_dtls(args, &host, port, name, config, exporter));
        rt.shutdown_background();
        return result;
    }
    let result = rt.block_on(async {
        let mut first = None;
        let mut ech_retried = false;
        if args.resume {
            let mut tls = target
                .handshake(args.ocsp.connector(TlsConnector::from(Arc::clone(&config))))
                .await?;
            first = tls.get_ref().1.handshake_kind();
            super::close(&mut tls).await;
        }
        let (mut tls, early_outcome) = match &early {
            Some(early) => {
                let connector = args.ocsp.connector(TlsConnector::from(config));
                early.connect(&target, connector).await?
            }
            None => {
                let (tls, retried) = args
                    .ech
                    .connect(&target, &config, |c| {
                        args.ocsp.connector(TlsConnector::from(c))
                    })
                    .await?;
                ech_retried = retried;
                (tls, None)
            }
        };
        let mut outcome = SessionOutcome::default();
        if args.session.key_update() {
            tls.refresh_traffic_keys()
                .await
                .map_err(|e| Error::new(format!("cannot send a KeyUpdate: {e}")))?;
            outcome.key_update_sent = true;
        }
        let state = tls.get_ref().1;
        if let Some(exporter) = &exporter {
            outcome.exported = Some(exporter.derive(state)?);
        }
        if let Some(path) = &args.save_certs {
            save_peer_certs(state, path)?;
        }
        let mut report = session_report(state);
        report = revocation::report(psk::report(report, state), state);
        report = args.ct.report(report, state)?;
        report = args.ech.report(report, state.ech_status(), ech_retried);
        let mut report = outcome.add_to(report);
        if args.resume {
            report = resume::report(report, first, early_outcome);
        }
        if args.insecure {
            report = report.str("Server certificate", "not verified (--insecure)");
        }
        let report = report.render(args.format);
        if args.handshake_only {
            crate::io::write_stdout(report.as_bytes())?;
            super::close(&mut tls).await;
            return Ok(());
        }
        if !args.quiet {
            eprint!("{report}");
        }
        pump(tls).await
    });
    // A read of standard input may still be blocked on its thread.
    rt.shutdown_background();
    result
}

/// `connect --dtls`: the handshake, the report, then datagrams.
async fn run_dtls(
    args: &ConnectArgs,
    host: &str,
    port: u16,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    exporter: Option<Exporter>,
) -> Result<()> {
    let limit = Duration::from_secs(args.timeout);
    let versions = args.tls.dtls_versions();
    let mut client = dtls::connect(host, port, name, config, versions, limit).await?;
    let outcome =
        dtls::client_outcome(&mut client, exporter.as_ref(), args.session.key_update()).await?;
    let state = client.connection();
    if let Some(path) = &args.save_certs {
        save_peer_certs(state, path)?;
    }
    let mut report = session_report(state);
    report = revocation::report(psk::report(report, state), state);
    report = args.ech.report(report, state.ech_status(), false);
    let mut report = outcome.add_to(report);
    if args.insecure {
        report = report.str("Server certificate", "not verified (--insecure)");
    }
    let report = report.render(args.format);
    if args.handshake_only {
        crate::io::write_stdout(report.as_bytes())?;
        let _ = tokio::time::timeout(super::CLOSE_TIMEOUT, client.close()).await;
        return Ok(());
    }
    if !args.quiet {
        eprint!("{report}");
    }
    dtls::pump_client(client, Duration::from_secs(args.dtls_linger)).await
}

/// Where and how long to connect.
pub(super) struct Target<'a> {
    host: &'a str,
    port: u16,
    server_name: ServerName<'static>,
    /// The time allowed for connecting and the handshake.
    pub(super) limit: Duration,
    /// The same in seconds, for messages.
    pub(super) timeout: u64,
}

impl Target<'_> {
    /// Connects and completes the handshake with `connector` within the
    /// time limit; with early data enabled on `connector`, returns when
    /// early data may be written.
    pub(super) async fn handshake(&self, connector: TlsConnector) -> Result<TlsStream<TcpStream>> {
        self.try_handshake(connector)
            .await?
            .map_err(|e| handshake_error(&e))
    }

    /// As [`Self::handshake`], with the handshake's own error left for the
    /// caller to examine.
    pub(super) async fn try_handshake(
        &self,
        connector: TlsConnector,
    ) -> Result<std::io::Result<TlsStream<TcpStream>>> {
        let handshake = async {
            let sock = TcpStream::connect((self.host, self.port))
                .await
                .map_err(|e| {
                    Error::new(format!(
                        "cannot connect to {}:{}: {e}",
                        self.host, self.port
                    ))
                })?;
            Ok(connector.connect(self.server_name.clone(), sock).await)
        };
        tokio::time::timeout(self.limit, handshake)
            .await
            .map_err(|_| Error::new(format!("no handshake within {} s", self.timeout)))?
    }
}

/// The client configuration of the options.
fn config(args: &ConnectArgs) -> Result<ClientConfig> {
    if args.psk.tls12() && !args.tls.tls12() {
        return Err(Error::new(
            "--tls12-psk-identity needs --tls-version with 1.2",
        ));
    }
    let provider = args.tls.provider(args.psk.tls12());
    let versions = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&args.tls.versions())
        .map_err(|e| Error::new(format!("unusable protocol versions: {e}")))?;
    let builder = if args.insecure {
        let verifier =
            insecure::AcceptAnyServerCertificate::new(provider.signature_verification_algorithms);
        versions
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    } else if args.rpk.server_keys() {
        versions
            .dangerous()
            .with_custom_certificate_verifier(args.rpk.verifier(&provider)?)
    } else if args.ocsp.enabled() || args.ct.enabled() {
        let builder = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots(&args.roots)?),
            Arc::clone(&provider),
        );
        let verifier = args
            .ct
            .apply(args.ocsp.apply(builder))?
            .build()
            .map_err(|e| Error::new(format!("unusable verifier settings: {e}")))?;
        versions.with_webpki_verifier(verifier)
    } else if args.psk.any() && args.roots.is_empty() {
        // The server authenticates with the key: no trust anchor is
        // needed, and a server certificate is refused.
        let verifier = psk::NoServerCertificates::new(Arc::clone(&provider));
        versions
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    } else {
        versions.with_root_certificates(roots(&args.roots)?)
    };
    let raw_key = args.rpk.resolver(&provider)?;
    let mut config = match (&args.cert, &args.key, raw_key) {
        (_, _, Some(raw_key)) => builder.with_client_cert_resolver(raw_key),
        (Some(cert), Some(key), None) => {
            let (chain, key) = chain_and_key(cert, key)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::new(format!("unusable client certificate or key: {e}")))?
        }
        _ => builder.with_no_client_auth(),
    };
    config.alpn_protocols = args.tls.alpn()?;
    if args.ech.enabled() && !args.tls.versions().contains(&&browntls::version::TLS13) {
        return Err(Error::new("ECH needs TLS 1.3"));
    }
    config.ech_mode = args.ech.mode()?;
    config.request_transparency_info = args.ct.request();
    if args.psk.any() {
        config.external_psks.extend(args.psk.tls13_key()?);
        config.tls12_psks.extend(args.psk.tls12_key()?);
        config.require_external_psk = true;
    }
    if let Some(key_log) = args.session.key_log()? {
        config.key_log = key_log;
    }
    Ok(config)
}

/// Splits `HOST`, `HOST:PORT` or `[IPv6]:PORT` into host and port; a bare
/// IPv6 address (more than one colon) takes the default port.
fn split_target(target: &str) -> Result<(String, u16)> {
    let bad = || Error::new(format!("{target:?} is not HOST[:PORT]"));
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(bad);
    if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(bad)?;
        return match after {
            "" => Ok((host.to_owned(), DEFAULT_PORT)),
            _ => Ok((
                host.to_owned(),
                port(after.strip_prefix(':').ok_or_else(bad)?)?,
            )),
        };
    }
    let (host, port) = match target.matches(':').count() {
        0 => (target, DEFAULT_PORT),
        1 => {
            let (host, p) = target.split_once(':').ok_or_else(bad)?;
            (host, port(p)?)
        }
        _ => (target, DEFAULT_PORT),
    };
    if host.is_empty() {
        return Err(bad());
    }
    Ok((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn targets_split_into_host_and_port() {
        let cases = [
            ("example.com", ("example.com", 443)),
            ("example.com:8443", ("example.com", 8443)),
            ("127.0.0.1:4433", ("127.0.0.1", 4433)),
            ("[::1]:4433", ("::1", 4433)),
            ("[::1]", ("::1", 443)),
            ("::1", ("::1", 443)),
        ];
        for (target, (host, port)) in cases {
            assert_eq!(
                split_target(target).unwrap(),
                (host.to_owned(), port),
                "{target}"
            );
        }
        for bad in [
            "",
            ":443",
            "host:",
            "host:0",
            "host:70000",
            "[::1",
            "[::1]x",
        ] {
            assert!(split_target(bad).is_err(), "{bad}");
        }
    }
}
