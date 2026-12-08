//! `--async`: the same line exchange as the blocking client and server, over
//! `browntls-tokio` streams on a single-threaded Tokio runtime.

use std::sync::Arc;
use std::time::{Duration, Instant};

use browntls::ech::EchStatus;
use browntls::pki_types::ServerName;
use browntls::tokio::server::TlsStream;
use browntls::tokio::{TlsAcceptor, TlsConnector};
use browntls::{ClientConfig, ClientServerIdentity, ServerConfig, ServiceIdentity};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::output::{Value, emit, is_ech_required_io, negotiated};
use crate::{IO_TIMEOUT, MAX_LINE, Options, Result, required};

pub(super) fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("runtime: {e}"))
}

/// Bounds `fut` by [`IO_TIMEOUT`], naming `what` on expiry.
pub(super) async fn bounded<T>(
    what: &str,
    fut: impl Future<Output = std::io::Result<T>>,
) -> Result<T> {
    match timeout(IO_TIMEOUT, fut).await {
        Ok(Ok(value)) => Ok(value),
        // A TLS failure carries the `browntls::Error` (already in `e`'s
        // message); other failures are transport errors.
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: timed out")),
    }
}

/// A failed [`read_line`].
#[derive(Debug)]
pub(super) struct LineError {
    message: String,
    ech_required: bool,
}

impl LineError {
    /// Whether the read failed on the client's `ech_required` alert, which
    /// a server reports as such (RFC 9849 §6.1.6).
    pub(super) fn is_ech_required(&self) -> bool {
        self.ech_required
    }
}

impl From<&str> for LineError {
    fn from(message: &str) -> Self {
        Self {
            message: message.to_owned(),
            ech_required: false,
        }
    }
}

impl From<LineError> for String {
    fn from(error: LineError) -> Self {
        error.message
    }
}

impl std::fmt::Display for LineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Reads one line, without its line ending, of at most [`MAX_LINE`] bytes.
pub(super) async fn read_line<R: AsyncRead + Unpin>(r: R) -> Result<String, LineError> {
    let mut line = Vec::new();
    let mut limited = BufReader::new(r.take(MAX_LINE as u64 + 1));
    match timeout(IO_TIMEOUT, limited.read_until(b'\n', &mut line)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            return Err(LineError {
                message: format!("read: {e}"),
                ech_required: is_ech_required_io(&e),
            });
        }
        Err(_) => return Err("read: timed out".into()),
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    } else if line.len() > MAX_LINE {
        return Err("line too long".into());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| "line is not UTF-8".into())
}

/// Sends `close_notify` and half-closes, then drains what the peer still
/// sends (its own `close_notify`) for up to two seconds.
async fn close<S: AsyncRead + AsyncWrite + Unpin>(tls: &mut S) {
    let _ = timeout(IO_TIMEOUT, tls.shutdown()).await;
    let mut sink = [0u8; 4096];
    let drain = async { while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {} };
    let _ = timeout(Duration::from_secs(2), drain).await;
}

pub(super) fn server(o: &Options, config: Arc<ServerConfig>) -> Result<()> {
    runtime()?.block_on(async {
        let listen = required(o.listen.as_ref(), "--listen")?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|e| format!("bind {listen}: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        emit(&[
            ("event", "listening".into()),
            ("addr", addr.to_string().into()),
            ("io", "async".into()),
        ]);
        let acceptor = TlsAcceptor::from(config);
        let mut failed = None;
        for index in 0..o.accept {
            let (sock, peer) = listener
                .accept()
                .await
                .map_err(|e| format!("accept: {e}"))?;
            if let Err(e) = serve(&acceptor, sock, index, o).await {
                emit(&[
                    ("event", "error".into()),
                    ("index", Value::Num(index)),
                    ("peer", peer.to_string().into()),
                    ("message", e.clone().into()),
                ]);
                failed = Some(e);
            }
        }
        failed.map_or(Ok(()), |e| {
            Err(format!("at least one connection failed: {e}"))
        })
    })
}

async fn serve(acceptor: &TlsAcceptor, sock: TcpStream, index: usize, o: &Options) -> Result<()> {
    #[cfg(feature = "zstd")]
    super::observed_zstd::reset();
    let tls = bounded("handshake", acceptor.accept(sock)).await?;
    answer(tls, index, o).await
}

/// Answers one line on the established `tls`, reports the connection and
/// closes it.
pub(super) async fn answer(mut tls: TlsStream<TcpStream>, index: usize, o: &Options) -> Result<()> {
    let line = match read_line(&mut tls).await {
        Ok(line) => line,
        Err(e) if e.is_ech_required() => {
            let ech = tls.get_ref().1.ech_status();
            ech_required(index, ech, "async");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let reply: String = line.chars().rev().collect();
    if o.key_update {
        bounded("key update", tls.refresh_traffic_keys()).await?;
    }
    bounded("write", tls.write_all(format!("{reply}\n").as_bytes())).await?;
    bounded("write", tls.flush()).await?;
    let conn = tls.get_ref().1;
    let mut fields = vec![
        ("event", "connection".into()),
        ("role", "server".into()),
        ("index", Value::Num(index)),
        ("io", "async".into()),
    ];
    fields.extend(negotiated(conn));
    fields.push((
        "srp_username",
        conn.srp_username().unwrap_or("none").to_owned().into(),
    ));
    fields.push((
        "pwd_username",
        conn.pwd_username().unwrap_or("none").to_owned().into(),
    ));
    if let Some(field) = super::zstd_compression_diagnostic(o) {
        fields.push(field);
    }
    fields.extend(super::key_update_field(o));
    fields.push(("ech", format!("{:?}", conn.ech_status()).into()));
    fields.push((
        "delegated_credential",
        Value::Bool(conn.client_delegated_credential().is_some()),
    ));
    fields.push((
        "record_size_limit_configured",
        super::configured_record_size_limit(o),
    ));
    fields.push((
        "server_name",
        conn.server_name().unwrap_or("none").to_owned().into(),
    ));
    fields.push(("received", line.into()));
    fields.push(("sent", reply.into()));
    emit(&fields);
    close(&mut tls).await;
    Ok(())
}

/// Reports a client that refused the server's ECH rejection with
/// `ech_required`, as expected before its retry (RFC 9849 §6.1.6).
pub(super) fn ech_required(index: usize, ech: EchStatus, io: &str) {
    emit(&[
        ("event", "ech-required".into()),
        ("role", "server".into()),
        ("index", Value::Num(index)),
        ("ech", format!("{ech:?}").into()),
        ("io", io.into()),
    ]);
}

pub(super) fn client(
    o: &Options,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    identity: Option<ServiceIdentity>,
    message: &str,
) -> Result<()> {
    let connect = required(o.connect.as_ref(), "--connect")?;
    runtime()?.block_on(async {
        let connector = TlsConnector::from(config);
        for index in 0..o.connections {
            #[cfg(feature = "zstd")]
            super::observed_zstd::reset();
            let sock = connect_with_retry(connect, o.wait).await?;
            let handshake = match &identity {
                Some(identity) => connector.connect_with_identity(
                    ClientServerIdentity::new(server_name.clone(), identity.clone()),
                    sock,
                ),
                None => connector.connect(server_name.clone(), sock),
            };
            let mut tls = bounded("handshake", handshake).await?;
            if o.key_update {
                bounded("key update", tls.refresh_traffic_keys()).await?;
            }
            bounded("write", tls.write_all(format!("{message}\n").as_bytes())).await?;
            bounded("write", tls.flush()).await?;
            let reply = read_line(&mut tls)
                .await
                .map_err(|e| format!("connection {index}: {e}"))?;
            let conn = tls.get_ref().1;
            let mut fields = vec![
                ("event", "connection".into()),
                ("role", "client".into()),
                ("index", Value::Num(index)),
                ("io", "async".into()),
            ];
            fields.extend(negotiated(conn));
            if let Some(field) = super::zstd_compression_diagnostic(o) {
                fields.push(field);
            }
            fields.extend(super::key_update_field(o));
            fields.push((
                "delegated_credential",
                Value::Bool(conn.delegated_credential().is_some()),
            ));
            fields.push((
                "record_size_limit_configured",
                super::configured_record_size_limit(o),
            ));
            fields.push(("ech", format!("{:?}", conn.ech_status()).into()));
            fields.push(("sent", message.into()));
            fields.push(("received", reply.clone().into()));
            fields.push((
                "service_identity_matched",
                Value::Bool(conn.matched_service_identity().is_some()),
            ));
            emit(&fields);
            close(&mut tls).await;
            if let Some(expected) = o.expect_reply.as_ref().filter(|e| **e != reply) {
                return Err(format!(
                    "connection {index}: reply {reply:?}, expected {expected:?}"
                ));
            }
        }
        Ok(())
    })
}

/// Connects to `addr`, retrying while the server is starting up.
pub(super) async fn connect_with_retry(addr: &str, wait: Duration) -> Result<TcpStream> {
    let deadline = Instant::now() + wait;
    loop {
        match TcpStream::connect(addr).await {
            Ok(sock) => return Ok(sock),
            Err(e) if Instant::now() >= deadline => return Err(format!("connect {addr}: {e}")),
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}
