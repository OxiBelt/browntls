//! `browntls serve`: a TLS server for trying out clients. It echoes what
//! it receives, answers HTTP requests with a report on the session, or
//! (for one connection) carries standard input and output.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use browntls::ServerConfig;
use browntls::server::WebPkiClientVerifier;
use browntls::sign::CertifiedKey;
use browntls::tokio::TlsAcceptor;
use browntls::tokio::server::TlsStream;
use clap::{Args, ValueEnum};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use super::dtls::DtlsServer;
use super::ech::{self, EchServerArgs};
use super::psk::{self, PskArgs};
use super::revocation::OcspServerArgs;
use super::rpk::RpkServerArgs;
use super::session::{Exporter, SessionArgs, SessionOutcome};
use super::transparency::CtServerArgs;
use super::{TlsArgs, chain_and_key, close, handshake_error, pump, roots, runtime, session_report};
use crate::error::{Error, Result};
use crate::output::Format;

/// The longest HTTP request head, including the final blank line.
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
    /// Server certificate chain (PEM or DER), end-entity first (needed
    /// unless a PSK or a raw key is given).
    #[arg(
        long,
        value_name = "FILE",
        requires = "key",
        required_unless_present_any = ["psk_identity", "tls12_psk_identity", "raw_key"]
    )]
    cert: Option<PathBuf>,
    /// Private key of `--cert`.
    #[arg(long, value_name = "FILE", requires = "cert")]
    key: Option<PathBuf>,
    /// Require client certificates issued under these trust anchors,
    /// repeatable. Not with a PSK, which would replace the check.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["psk_identity", "tls12_psk_identity"]
    )]
    client_ca: Vec<PathBuf>,
    /// With `--client-ca`, also accept clients without a certificate.
    #[arg(long, requires = "client_ca")]
    client_auth_optional: bool,
    #[command(flatten)]
    tls: TlsArgs,
    #[command(flatten)]
    session: SessionArgs,
    #[command(flatten)]
    psk: PskArgs,
    #[command(flatten)]
    ocsp: OcspServerArgs,
    #[command(flatten)]
    ct: CtServerArgs,
    #[command(flatten)]
    rpk: RpkServerArgs,
    #[command(flatten)]
    ech: EchServerArgs,
    /// Accept up to this many bytes of 0-RTT ("early") data from clients
    /// that resume a TLS 1.3 session (0, the default, accepts none). Early
    /// data is replayable; this server reads it like other data (echoed,
    /// relayed, or the start of an HTTP request) and logs its size.
    #[arg(long, value_name = "BYTES", default_value_t = 0)]
    max_early_data: u32,
    /// TLS 1.3 session tickets sent after each handshake (0 to 16).
    #[arg(
        long,
        value_name = "N",
        default_value_t = 2,
        value_parser = clap::value_parser!(u8).range(0..=16)
    )]
    tickets: u8,
    /// What to do with each connection.
    #[arg(long, value_enum, default_value_t = Reply::Echo)]
    reply: Reply,
    /// Serve one connection, then exit with its result (with `--dtls`, the
    /// first connection whose handshake completes).
    #[arg(long)]
    once: bool,
    /// Serve DTLS over UDP instead of TLS over TCP: DTLS 1.3 (RFC 9147),
    /// or DTLS 1.2 (RFC 6347) with `--tls-version 1.2`. Clients first
    /// prove their address with a HelloRetryRequest cookie. Echo and
    /// standard I/O work per datagram; `--reply http` is not available.
    #[arg(long, conflicts_with = "max_early_data")]
    dtls: bool,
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
    let config = config(args)?;
    let rt = runtime()?;
    if args.dtls {
        let server = DtlsServer {
            listen: args.listen,
            versions: args.tls.dtls_versions(),
            reply: args.reply,
            once: args.once,
            max_sessions: args.max_connections,
            handshake_timeout: Duration::from_secs(args.timeout),
            idle_timeout: Duration::from_secs(args.idle_timeout),
            exporter,
            key_update: args.session.key_update(),
            ech: args.ech.enabled(),
        };
        let result = rt.block_on(server.run(config));
        rt.shutdown_background();
        return result;
    }
    let acceptor = TlsAcceptor::from(Arc::new(config));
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
            ech: args.ech.enabled(),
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
    if args.psk.tls12() && !args.tls.tls12() {
        return Err(Error::new(
            "--tls12-psk-identity needs --tls-version with 1.2",
        ));
    }
    let provider = args.tls.provider(args.psk.tls12());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&args.tls.versions())
        .map_err(|e| Error::new(format!("unusable protocol versions: {e}")))?;
    let builder = if let Some(verifier) = args.rpk.client_verifier(&provider)? {
        builder.with_client_cert_verifier(verifier)
    } else if args.client_ca.is_empty() {
        builder.with_no_client_auth()
    } else {
        let mut verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(&args.client_ca)?),
            Arc::clone(&provider),
        );
        if args.client_auth_optional {
            verifier = verifier.allow_unauthenticated();
        }
        let verifier = verifier
            .build()
            .map_err(|e| Error::new(format!("unusable client trust anchors: {e}")))?;
        builder.with_client_cert_verifier(verifier)
    };
    let tls13_psk = args.psk.tls13_key()?;
    let tls12_psk = args.psk.tls12_key()?;
    let mut config = match (&args.cert, &args.key) {
        (Some(cert), Some(key)) => {
            let (chain, key) = chain_and_key(cert, key)?;
            let mut certified = CertifiedKey::from_der(chain, key, &provider)
                .map_err(|e| Error::new(format!("unusable certificate or key: {e}")))?;
            let ocsp = args.ocsp.response()?;
            if !ocsp.is_empty() {
                certified.ocsp = Some(ocsp);
            }
            args.ct.apply(&mut certified)?;
            builder.with_single_certified_key(certified)
        }
        _ => match args.rpk.resolver(&provider)? {
            Some(raw_key) => builder.with_cert_resolver(raw_key),
            // No certificate: clients must authenticate the server with a
            // key.
            None => match &tls13_psk {
                Some(psk) => builder.with_external_psks_only(Arc::new(vec![Arc::clone(psk)])),
                None => builder.with_tls12_psks_only(Arc::new(Vec::new())),
            },
        },
    };
    if let Some(psk) = tls13_psk {
        config.external_psks = Some(Arc::new(vec![psk]));
    }
    if let Some(psk) = tls12_psk {
        config.tls12_psks = Some(Arc::new(vec![psk]));
    }
    args.ech.apply(&mut config)?;
    config.max_early_data_size = args.max_early_data;
    config.send_tls13_tickets = usize::from(args.tickets);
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
    /// Whether ECH keys are configured (and their outcome logged).
    ech: bool,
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
        let early = read_early_data(&mut tls).await?;
        let state = tls.get_ref().1;
        let mut early_note = match &early {
            Some(data) => format!(" early data {} bytes", data.len()),
            None => String::new(),
        };
        if self.ech {
            early_note.push_str(&ech_note(state.ech_status(), state.server_name()));
        }
        eprintln!(
            "{peer}: {}{early_note}{}",
            summary(state),
            outcome.summary()
        );
        let early = early.unwrap_or_default();
        match self.reply {
            Reply::Stdio => {
                let mut stdout = tokio::io::stdout();
                stdout.write_all(&early).await?;
                stdout.flush().await?;
                pump(tls).await
            }
            Reply::Echo => {
                if !early.is_empty() {
                    self.idle(tls.write_all(&early)).await?;
                }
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
                tokio::time::timeout(self.idle_timeout, read_request_head(&mut tls, early))
                    .await
                    .map_err(|_| Error::new("no complete HTTP request head in time"))??;
                let state = tls.get_ref().1;
                let body = outcome
                    .add_to(psk::report(session_report(state), state))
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

/// The 0-RTT data the client sent, read in full (the handshake is
/// complete, so it is all buffered), or `None` when it sent none or the
/// server declined it.
async fn read_early_data(tls: &mut TlsStream<TcpStream>) -> Result<Option<Vec<u8>>> {
    let Some(mut reader) = tls.early_data() else {
        return Ok(None);
    };
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .await
        .map_err(|e| Error::new(format!("cannot read the early data: {e}")))?;
    Ok(Some(data))
}

/// The ECH outcome and server name for the log, starting with a space.
/// With ECH accepted, the name is the inner ClientHello's.
pub(super) fn ech_note(status: browntls::ech::EchStatus, name: Option<&str>) -> String {
    format!(
        " ECH {} SNI {}",
        ech::status_name(status),
        name.unwrap_or("(none)").escape_debug()
    )
}

/// A one-line summary of the session for the log.
pub(super) fn summary(state: &browntls::CommonState) -> String {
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
    let kind = state
        .handshake_kind()
        .map_or_else(|| "?".to_owned(), |k| format!("{k:?}"));
    let mut line =
        format!("{version} {suite} ALPN {alpn} client certificate {client_cert} handshake {kind}");
    if let Some(identity) = state.external_psk_identity() {
        line.push_str(&format!(
            " PSK {}",
            String::from_utf8_lossy(identity).escape_debug()
        ));
    }
    line
}

/// Reads an HTTP request head (up to the blank line), after the `early`
/// bytes already received, and discards it.
async fn read_request_head<S: tokio::io::AsyncRead + Unpin>(
    tls: &mut S,
    early: Vec<u8>,
) -> Result<()> {
    let mut head = early;
    let mut buf = [0u8; 1024];
    let mut search_from = 0;
    loop {
        let scan_end = head.len().min(MAX_REQUEST_HEAD);
        if head[search_from..scan_end]
            .windows(4)
            .any(|w| w == b"\r\n\r\n")
        {
            return Ok(());
        }
        if head.len() >= MAX_REQUEST_HEAD {
            return Err(Error::new("HTTP request head too long"));
        }
        // Retain the overlap needed for a delimiter split across reads.
        search_from = head.len().saturating_sub(3);
        let read_len = buf.len().min(MAX_REQUEST_HEAD - head.len());
        let n = tls
            .read(&mut buf[..read_len])
            .await
            .map_err(|e| Error::new(format!("connection failed: {e}")))?;
        if n == 0 {
            return Err(Error::new(
                "connection closed before the end of the request head",
            ));
        }
        head.extend_from_slice(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, ReadBuf};

    use super::{MAX_REQUEST_HEAD, read_request_head};

    struct Fragmented<'a> {
        remaining: &'a [u8],
        chunk: usize,
        read: usize,
    }

    impl AsyncRead for Fragmented<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let n = self.remaining.len().min(self.chunk).min(buf.remaining());
            buf.put_slice(&self.remaining[..n]);
            self.remaining = &self.remaining[n..];
            self.read += n;
            Poll::Ready(Ok(()))
        }
    }

    fn head(len: usize) -> Vec<u8> {
        let mut bytes = b"GET / HTTP/1.1\r\nX-Padding: ".to_vec();
        bytes.resize(len - 4, b'a');
        bytes.extend_from_slice(b"\r\n\r\n");
        bytes
    }

    #[tokio::test]
    async fn request_head_limit_includes_the_final_delimiter() {
        for len in [
            MAX_REQUEST_HEAD - 1,
            MAX_REQUEST_HEAD,
            MAX_REQUEST_HEAD + 1,
            17_408,
            17_409,
        ] {
            let bytes = head(len);
            for chunk in [1, 3, 1023, 1024] {
                let mut input = Fragmented {
                    remaining: &bytes,
                    chunk,
                    read: 0,
                };
                let result = read_request_head(&mut input, Vec::new()).await;
                assert_eq!(result.is_ok(), len <= MAX_REQUEST_HEAD, "{len}, {chunk}");
                assert!(input.read <= MAX_REQUEST_HEAD, "read {} bytes", input.read);
            }
        }
    }

    #[tokio::test]
    async fn initial_bytes_and_split_delimiters_obey_the_same_limit() {
        for len in [MAX_REQUEST_HEAD, MAX_REQUEST_HEAD + 1] {
            let bytes = head(len);
            for split in [0, len - 3, len - 2, len - 1, len] {
                let mut input = &bytes[split..];
                let result = read_request_head(&mut input, bytes[..split].to_vec()).await;
                assert_eq!(result.is_ok(), len <= MAX_REQUEST_HEAD, "{len}, {split}");
            }
        }
    }

    #[tokio::test]
    async fn body_in_the_same_read_or_initial_buffer_is_not_a_header() {
        for len in [128, MAX_REQUEST_HEAD] {
            let mut bytes = head(len);
            bytes.extend_from_slice(&[b'b'; MAX_REQUEST_HEAD]);
            let mut input = bytes.as_slice();
            read_request_head(&mut input, Vec::new()).await.unwrap();
            let mut empty: &[u8] = &[];
            read_request_head(&mut empty, bytes).await.unwrap();
        }
    }

    #[tokio::test]
    async fn incomplete_head_stops_at_the_limit_or_reports_eof() {
        let bytes = vec![b'a'; MAX_REQUEST_HEAD * 2];
        let mut input = Fragmented {
            remaining: &bytes,
            chunk: 1024,
            read: 0,
        };
        let error = read_request_head(&mut input, Vec::new()).await.unwrap_err();
        assert!(error.to_string().contains("HTTP request head too long"));
        assert_eq!(input.read, MAX_REQUEST_HEAD);
        let mut short: &[u8] = b"GET / HTTP/1.1\r\n";
        let error = read_request_head(&mut short, Vec::new()).await.unwrap_err();
        assert!(error.to_string().contains("closed before the end"));
    }
}
