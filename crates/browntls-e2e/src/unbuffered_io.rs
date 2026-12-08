//! `--unbuffered`: the same bounded line exchange through Tokio's
//! `UnbufferedTlsConnector` and `UnbufferedTlsAcceptor` adapters.
//!
//! With `--early-data` the acceptor returns before the handshake completes
//! when the connection accepted the client's 0-RTT data: the server reads
//! the request from the early data and answers it as 0.5-RTT data before
//! the client's Finished arrives.
//!
//! With `--split` (servers) each connection goes through the halves of the
//! stream's `into_split`; the read half reads the early data with its own
//! `early_data_reader`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use browntls::pki_types::ServerName;
use browntls::tokio::unbuffered::{ServerTlsStream, TlsAcceptor, TlsConnector};
use browntls::{ClientConfig, ClientServerIdentity, ServerConfig, ServiceIdentity};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::async_io::{ech_required, read_line};
use crate::output::{Value, emit, negotiated};
use crate::{IO_TIMEOUT, Options, Result, required};

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| format!("runtime: {error}"))
}

async fn bounded<T>(what: &str, fut: impl Future<Output = std::io::Result<T>>) -> Result<T> {
    match timeout(IO_TIMEOUT, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(format!("{what}: {error}")),
        Err(_) => Err(format!("{what}: timed out")),
    }
}

async fn close<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let _ = timeout(IO_TIMEOUT, stream.shutdown()).await;
    let mut sink = [0u8; 4096];
    let drain = async { while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {} };
    let _ = timeout(Duration::from_secs(2), drain).await;
}

pub(super) fn server(options: &Options, config: Arc<ServerConfig>) -> Result<()> {
    runtime()?.block_on(async {
        let address = required(options.listen.as_ref(), "--listen")?;
        let listener = TcpListener::bind(address)
            .await
            .map_err(|error| format!("bind {address}: {error}"))?;
        let local = listener.local_addr().map_err(|error| error.to_string())?;
        emit(&[
            ("event", "listening".into()),
            ("addr", local.to_string().into()),
            ("io", "tokio-unbuffered".into()),
        ]);
        let acceptor = TlsAcceptor::from(config).early_data(options.early_data);
        let mut failed = None;
        for index in 0..options.accept {
            let (socket, peer) = listener
                .accept()
                .await
                .map_err(|error| format!("accept: {error}"))?;
            if let Err(error) = serve(&acceptor, socket, index, options).await {
                emit(&[
                    ("event", "error".into()),
                    ("index", Value::Num(index)),
                    ("peer", peer.to_string().into()),
                    ("message", error.clone().into()),
                ]);
                failed = Some(error);
            }
        }
        failed.map_or(Ok(()), |error| {
            Err(format!("at least one connection failed: {error}"))
        })
    })
}

async fn serve(
    acceptor: &TlsAcceptor,
    socket: TcpStream,
    index: usize,
    options: &Options,
) -> Result<()> {
    #[cfg(feature = "zstd")]
    super::observed_zstd::reset();
    let tls = bounded("handshake", acceptor.accept(socket)).await?;
    answer(tls, index, options).await
}

/// What one exchange came to: the stream, the request, whether it came as
/// early data, and whether the reply left before the handshake completed.
struct Exchange {
    tls: ServerTlsStream<TcpStream>,
    request: String,
    early_data: bool,
    half_rtt: bool,
}

/// Answers one request on the established (or, with early data, still
/// handshaking) `tls`, reports the connection and closes it.
pub(super) async fn answer(
    tls: ServerTlsStream<TcpStream>,
    index: usize,
    options: &Options,
) -> Result<()> {
    let exchange = if options.split_io {
        exchange_split(tls, index, options).await?
    } else {
        exchange_whole(tls, index, options).await?
    };
    let Some(Exchange {
        mut tls,
        request,
        early_data,
        half_rtt,
    }) = exchange
    else {
        return Ok(());
    };
    let reply: String = request.chars().rev().collect();
    let connection = tls.get_ref().1;
    let mut fields = vec![
        ("event", "connection".into()),
        ("role", "server".into()),
        ("index", Value::Num(index)),
        ("io", "tokio-unbuffered".into()),
    ];
    fields.extend(negotiated(connection));
    fields.push((
        "srp_username",
        connection
            .srp_username()
            .unwrap_or("none")
            .to_owned()
            .into(),
    ));
    fields.push((
        "pwd_username",
        connection
            .pwd_username()
            .unwrap_or("none")
            .to_owned()
            .into(),
    ));
    if let Some(field) = super::zstd_compression_diagnostic(options) {
        fields.push(field);
    }
    fields.extend(super::key_update_field(options));
    fields.extend([
        (
            "delegated_credential",
            Value::Bool(connection.client_delegated_credential().is_some()),
        ),
        (
            "record_size_limit_configured",
            super::configured_record_size_limit(options),
        ),
        ("ech", format!("{:?}", connection.ech_status()).into()),
        (
            "server_name",
            connection.server_name().unwrap_or("none").to_owned().into(),
        ),
        ("early_data", Value::Bool(early_data)),
        ("half_rtt", Value::Bool(half_rtt)),
        ("split", Value::Bool(options.split_io)),
        ("received", request.into()),
        ("sent", reply.into()),
    ]);
    emit(&fields);
    close(&mut tls).await;
    Ok(())
}

/// Reads the request and writes the reply on the whole stream. `None`
/// when the client refused the rejection of its ECH offer (reported here).
async fn exchange_whole(
    mut tls: ServerTlsStream<TcpStream>,
    index: usize,
    options: &Options,
) -> Result<Option<Exchange>> {
    // A request sent as early data is read before the handshake completes;
    // early data that ends before a line came (the client sent its request
    // after the handshake) leaves it to an ordinary read.
    let early = match tls.early_data_reader() {
        Some(reader) => Some(read_line(reader).await?).filter(|line| !line.is_empty()),
        None => None,
    };
    let early_data = early.is_some();
    let request = match early {
        Some(request) => request,
        // A client refusing the rejection of its ECH offer sends
        // `ech_required` after its Finished: the handshake completed, and
        // the first read takes the alert.
        None => match read_line(&mut tls).await {
            Ok(request) => request,
            Err(error) if error.is_ech_required() => {
                let ech = tls.get_ref().1.ech_status();
                ech_required(index, ech, "tokio-unbuffered");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        },
    };
    let reply: String = request.chars().rev().collect();
    if options.key_update {
        bounded("key update", tls.refresh_traffic_keys()).await?;
    }
    bounded("write", tls.write_all(format!("{reply}\n").as_bytes())).await?;
    // Still handshaking: the reply left as 0.5-RTT data, before the server
    // processed the client's Finished. The flush completes the handshake.
    let half_rtt = tls.get_ref().1.is_handshaking();
    bounded("write", tls.flush()).await?;
    Ok(Some(Exchange {
        tls,
        request,
        early_data,
        half_rtt,
    }))
}

/// [`exchange_whole`] through the halves of `tls.into_split()`: the read
/// half reads the request (from the early data through its own reader),
/// the write half writes the reply, and the halves are put back together.
async fn exchange_split(
    tls: ServerTlsStream<TcpStream>,
    index: usize,
    options: &Options,
) -> Result<Option<Exchange>> {
    let (mut read, mut write) = tls.into_split();
    let early = match bounded("early data reader", read.early_data_reader()).await? {
        Some(reader) => Some(read_line(reader).await?).filter(|line| !line.is_empty()),
        None => None,
    };
    let early_data = early.is_some();
    let request = match early {
        Some(request) => request,
        None => match read_line(&mut read).await {
            Ok(request) => request,
            Err(error) if error.is_ech_required() => {
                let ech = bounded(
                    "ECH status",
                    read.with_stream(|tls| tls.get_ref().1.ech_status()),
                )
                .await?;
                ech_required(index, ech, "tokio-unbuffered");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        },
    };
    let reply: String = request.chars().rev().collect();
    if options.key_update {
        bounded("key update", write.refresh_traffic_keys()).await?;
    }
    bounded("write", write.write_all(format!("{reply}\n").as_bytes())).await?;
    let half_rtt = bounded(
        "handshake state",
        write.with_stream(|tls| tls.get_ref().1.is_handshaking()),
    )
    .await?;
    bounded("write", write.flush()).await?;
    let tls = read
        .reunite(write)
        .map_err(|_| "the halves of one stream did not reunite".to_owned())?;
    Ok(Some(Exchange {
        tls,
        request,
        early_data,
        half_rtt,
    }))
}

pub(super) fn client(
    options: &Options,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    identity: Option<ServiceIdentity>,
    message: &str,
) -> Result<()> {
    let address = required(options.connect.as_ref(), "--connect")?;
    runtime()?.block_on(async {
        let connector = TlsConnector::from(config);
        for index in 0..options.connections {
            #[cfg(feature = "zstd")]
            super::observed_zstd::reset();
            let socket = connect_with_retry(address, options.wait).await?;
            let handshake = match &identity {
                Some(identity) => connector.connect_with_identity(
                    ClientServerIdentity::new(server_name.clone(), identity.clone()),
                    socket,
                ),
                None => connector.connect(server_name.clone(), socket),
            };
            let mut tls = bounded("handshake", handshake).await?;
            if options.key_update {
                bounded("key update", tls.refresh_traffic_keys()).await?;
            }
            bounded("write", tls.write_all(format!("{message}\n").as_bytes())).await?;
            bounded("write", tls.flush()).await?;
            let reply = read_line(&mut tls)
                .await
                .map_err(|error| format!("connection {index}: {error}"))?;
            let connection = tls.get_ref().1;
            let mut fields = vec![
                ("event", "connection".into()),
                ("role", "client".into()),
                ("index", Value::Num(index)),
                ("io", "tokio-unbuffered".into()),
            ];
            fields.extend(negotiated(connection));
            if let Some(field) = super::zstd_compression_diagnostic(options) {
                fields.push(field);
            }
            fields.extend(super::key_update_field(options));
            fields.extend([
                (
                    "delegated_credential",
                    Value::Bool(connection.delegated_credential().is_some()),
                ),
                (
                    "record_size_limit_configured",
                    super::configured_record_size_limit(options),
                ),
                ("ech", format!("{:?}", connection.ech_status()).into()),
                ("sent", message.into()),
                ("received", reply.clone().into()),
                (
                    "service_identity_matched",
                    Value::Bool(connection.matched_service_identity().is_some()),
                ),
            ]);
            emit(&fields);
            close(&mut tls).await;
            if let Some(expected) = options
                .expect_reply
                .as_ref()
                .filter(|expected| **expected != reply)
            {
                return Err(format!(
                    "connection {index}: reply {reply:?}, expected {expected:?}"
                ));
            }
        }
        Ok(())
    })
}

async fn connect_with_retry(address: &str, wait: Duration) -> Result<TcpStream> {
    let deadline = Instant::now() + wait;
    loop {
        match TcpStream::connect(address).await {
            Ok(socket) => return Ok(socket),
            Err(error) if Instant::now() >= deadline => {
                return Err(format!("connect {address}: {error}"));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}
