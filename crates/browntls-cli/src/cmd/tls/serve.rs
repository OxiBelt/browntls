//! `browntls serve`: a TLS server for trying out clients. It echoes what
//! it receives, answers HTTP requests with a report on the session, or
//! (for one connection) carries standard input and output.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use browntls::ServerConfig;
use browntls::server::WebPkiClientVerifier;
use browntls::tokio::TlsAcceptor;
use clap::{Args, ValueEnum};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use super::session::{Exporter, SessionArgs, SessionOutcome};
use super::{TlsArgs, chain_and_key, close, handshake_error, pump, roots, runtime, session_report};
use crate::error::{Error, Result};
use crate::output::Format;

/// The longest HTTP request head read.
const MAX_REQUEST_HEAD: usize = 16 * 1024;

/// What the server does with an established connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Reply {
    /// Send back every byte received.
    Echo,
    /// Answer one HTTP/1.1 request with the session report as plain
    /// text.
    Http,
    /// Carry standard input to the client and the client's data to
    /// standard output (needs `--once`).
    Stdio,
}

/// Accept TLS connections and echo, answer HTTP or relay standard I/O.
#[derive(Args, Debug)]
pub(crate) struct ServeArgs {
    /// Address to listen on (port 0 picks a free port; the address is
    /// printed to standard error).
    #[arg(long, value_name = "ADDRESS", default_value = "127.0.0.1:4433")]
    listen: SocketAddr,
    /// Server certificate chain (PEM or DER), end-entity first.
    #[arg(long, value_name = "FILE")]
    cert: PathBuf,
    /// Private key of `--cert`.
    #[arg(long, value_name = "FILE")]
    key: PathBuf,
    /// Require client certificates issued under these trust anchors,
    /// repeatable.
    #[arg(long, value_name = "FILE")]
    client_ca: Vec<PathBuf>,
    /// With `--client-ca`, also accept clients without a certificate.
    #[arg(long, requires = "client_ca")]
    client_auth_optional: bool,
    #[command(flatten)]
    tls: TlsArgs,
    #[command(flatten)]
    session: SessionArgs,
    /// What to do with each connection.
    #[arg(long, value_enum, default_value_t = Reply::Echo)]
    reply: Reply,
    /// Serve one connection, then exit with its result.
    #[arg(long)]
    once: bool,
    /// Connections served at the same time.
    #[arg(long, value_name = "N", default_value_t = 64)]
    max_connections: usize,
    /// Seconds allowed for each handshake.
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    timeout: u64,
    /// Seconds an echo or HTTP connection may wait for the client (at
    /// most a day): for each read or write of `--reply echo`, and for the
    /// whole request head of `--reply http`, which a client trickling
    /// bytes cannot extend (`--reply stdio` has no limit).
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..=86_400)
    )]
    idle_timeout: u64,
}

/// Runs `browntls serve`.
pub(crate) fn run(args: &ServeArgs) -> Result<()> {
    if args.reply == Reply::Stdio && !args.once {
        return Err(Error::new("--reply stdio needs --once"));
    }
    if args.max_connections == 0 {
        return Err(Error::new("--max-connections must be at least 1"));
    }
    let exporter = args.session.exporter()?;
    let acceptor = TlsAcceptor::from(Arc::new(config(args)?));
    let rt = runtime()?;
    let result = rt.block_on(async {
        let listener = TcpListener::bind(args.listen)
            .await
            .map_err(|e| Error::new(format!("cannot listen on {}: {e}", args.listen)))?;
        let local = listener.local_addr()?;
        eprintln!("listening on {local}");
        let ctx = Arc::new(Connection {
            acceptor,
            reply: args.reply,
            handshake_timeout: Duration::from_secs(args.timeout),
            idle_timeout: Duration::from_secs(args.idle_timeout),
            exporter,
            key_update: args.session.key_update(),
        });
        if args.once {
            let (sock, peer) = listener.accept().await?;
            return ctx.serve(sock, peer).await;
        }
        let slots = Arc::new(Semaphore::new(args.max_connections));
        loop {
            let permit = Arc::clone(&slots)
                .acquire_owned()
                .await
                .map_err(|_| Error::new("connection limit closed"))?;
            let (sock, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Running out of descriptors and similar conditions
                    // pass; keep serving after a pause.
                    eprintln!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let ctx = Arc::clone(&ctx);
            tokio::spawn(async move {
                // Each connection logs its own result.
                let _ = ctx.serve(sock, peer).await;
                drop(permit);
            });
        }
    });
    // Standard input may still be read on a blocking thread.
    rt.shutdown_background();
    result
}

/// The server configuration of the options.
fn config(args: &ServeArgs) -> Result<ServerConfig> {
    let provider = args.tls.provider();
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&args.tls.versions())
        .map_err(|e| Error::new(format!("unusable protocol versions: {e}")))?;
    let builder = if args.client_ca.is_empty() {
        builder.with_no_client_auth()
    } else {
        let mut verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(&args.client_ca)?),
            provider,
        );
        if args.client_auth_optional {
            verifier = verifier.allow_unauthenticated();
        }
        let verifier = verifier
            .build()
            .map_err(|e| Error::new(format!("unusable client trust anchors: {e}")))?;
        builder.with_client_cert_verifier(verifier)
    };
    let (chain, key) = chain_and_key(&args.cert, &args.key)?;
    let mut config = builder
        .with_single_cert(chain, key)
        .map_err(|e| Error::new(format!("unusable certificate or key: {e}")))?;
    config.alpn_protocols = args.tls.alpn()?;
    if let Some(key_log) = args.session.key_log()? {
        config.key_log = key_log;
    }
    Ok(config)
}

/// What every connection shares.
struct Connection {
    acceptor: TlsAcceptor,
    reply: Reply,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    /// The keying material to export from each session.
    exporter: Option<Exporter>,
    /// Whether to send a KeyUpdate after each handshake.
    key_update: bool,
}

impl Connection {
    /// Waits for `io` up to the idle timeout.
    async fn idle<T>(&self, io: impl Future<Output = std::io::Result<T>>) -> Result<T> {
        match tokio::time::timeout(self.idle_timeout, io).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(e)) => Err(Error::new(format!("connection failed: {e}"))),
            Err(_) => Err(Error::new("connection idle for too long")),
        }
    }

    /// Serves one connection and logs its result to standard error.
    async fn serve(&self, sock: TcpStream, peer: SocketAddr) -> Result<()> {
        let result = self.serve_inner(sock, peer).await;
        if let Err(e) = &result {
            eprintln!("{peer}: {e}");
        }
        result
    }

    async fn serve_inner(&self, sock: TcpStream, peer: SocketAddr) -> Result<()> {
        let accept = self.acceptor.accept(sock);
        let mut tls = tokio::time::timeout(self.handshake_timeout, accept)
            .await
            .map_err(|_| Error::new("no handshake in time"))?
            .map_err(|e| handshake_error(&e))?;
        let mut outcome = SessionOutcome::default();
        if self.key_update {
            self.idle(tls.refresh_traffic_keys())
                .await
                .map_err(|e| e.context("cannot send a KeyUpdate"))?;
            outcome.key_update_sent = true;
        }
        let state = tls.get_ref().1;
        if let Some(exporter) = &self.exporter {
            outcome.exported = Some(exporter.derive(state)?);
        }
        eprintln!("{peer}: {}{}", summary(state), outcome.summary());
        match self.reply {
            Reply::Stdio => pump(tls).await,
            Reply::Echo => {
                let mut buf = vec![0; 16 * 1024];
                loop {
                    let n = self.idle(tls.read(&mut buf)).await?;
                    if n == 0 {
                        break;
                    }
                    self.idle(tls.write_all(&buf[..n])).await?;
                    self.idle(tls.flush()).await?;
                }
                close(&mut tls).await;
                Ok(())
            }
            Reply::Http => {
                // One deadline for the whole head: a client sending a byte
                // at a time cannot extend it.
                tokio::time::timeout(self.idle_timeout, read_request_head(&mut tls))
                    .await
                    .map_err(|_| Error::new("no complete HTTP request head in time"))??;
                let body = outcome
                    .add_to(session_report(tls.get_ref().1))
                    .render(Format::Text);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                self.idle(tls.write_all(response.as_bytes())).await?;
                self.idle(tls.flush()).await?;
                close(&mut tls).await;
                Ok(())
            }
        }
    }
}

/// A one-line summary of the session for the log.
fn summary(state: &browntls::CommonState) -> String {
    let version = state
        .protocol_version()
        .map_or_else(|| "?".to_owned(), |v| format!("{v:?}"));
    let suite = state
        .negotiated_cipher_suite()
        .map_or_else(|| "?".to_owned(), |s| format!("{:?}", s.suite()));
    let alpn = state.alpn_protocol().map_or_else(
        || "none".to_owned(),
        |p| String::from_utf8_lossy(p).into_owned(),
    );
    let client_cert = state.peer_certificates().is_some_and(|c| !c.is_empty());
    let alpn = alpn.escape_debug();
    format!("{version} {suite} ALPN {alpn} client certificate {client_cert}")
}

/// Reads an HTTP request head (up to the blank line) and discards it.
async fn read_request_head<S: tokio::io::AsyncRead + Unpin>(tls: &mut S) -> Result<()> {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        if head.len() > MAX_REQUEST_HEAD {
            return Err(Error::new("HTTP request head too long"));
        }
        let n = tls
            .read(&mut buf)
            .await
            .map_err(|e| Error::new(format!("connection failed: {e}")))?;
        if n == 0 {
            return Err(Error::new(
                "connection closed before the end of the request head",
            ));
        }
        head.extend_from_slice(&buf[..n]);
    }
    Ok(())
}
