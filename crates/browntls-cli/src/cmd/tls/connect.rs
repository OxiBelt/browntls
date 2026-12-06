//! `browntls connect`: a TLS client that prints what it negotiated and
//! then, unless told to stop after the handshake, carries standard input
//! to the server and the server's data to standard output.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use browntls::ClientConfig;
use browntls::pki_types::ServerName;
use browntls::tokio::TlsConnector;
use clap::Args;
use tokio::net::TcpStream;

use super::session::{SessionArgs, SessionOutcome};
use super::{
    TlsArgs, chain_and_key, handshake_error, insecure, pump, roots, runtime, save_peer_certs,
    session_report,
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
    let config = Arc::new(config(args)?);
    if args.insecure {
        eprintln!("{}", insecure::WARNING);
    }
    let limit = Duration::from_secs(args.timeout);
    let rt = runtime()?;
    let result = rt.block_on(async {
        let handshake = async {
            let sock = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| Error::new(format!("cannot connect to {host}:{port}: {e}")))?;
            TlsConnector::from(config)
                .connect(server_name, sock)
                .await
                .map_err(|e| handshake_error(&e))
        };
        let mut tls = tokio::time::timeout(limit, handshake)
            .await
            .map_err(|_| Error::new(format!("no handshake within {} s", args.timeout)))??;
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
        let mut report = outcome.add_to(session_report(state));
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

/// The client configuration of the options.
fn config(args: &ConnectArgs) -> Result<ClientConfig> {
    let provider = args.tls.provider();
    let versions = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&args.tls.versions())
        .map_err(|e| Error::new(format!("unusable protocol versions: {e}")))?;
    let builder = if args.insecure {
        let verifier =
            insecure::AcceptAnyServerCertificate::new(provider.signature_verification_algorithms);
        versions
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    } else {
        versions.with_root_certificates(roots(&args.roots)?)
    };
    let mut config = match (&args.cert, &args.key) {
        (Some(cert), Some(key)) => {
            let (chain, key) = chain_and_key(cert, key)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::new(format!("unusable client certificate or key: {e}")))?
        }
        _ => builder.with_no_client_auth(),
    };
    config.alpn_protocols = args.tls.alpn()?;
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
