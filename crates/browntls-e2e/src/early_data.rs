//! A bounded PSK-only test peer for the Phase 1 TCP Service scenarios.

use std::io::Read as _;
use std::io::{self, Write as _};
use std::net::TcpStream as SyncTcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use browntls::crypto::hash::HashAlgorithm;
use browntls::crypto::native;
use browntls::pki_types::{ServerName, UnixTime};
use browntls::psk::{
    ExternalPsk, ExternalPskReplayDecision, ExternalPskReplayKey, ExternalPskReplayPolicy,
};
use browntls::tokio::{self as tls, EarlyDataOutcome};
use browntls::{CipherSuite, ClientConfig, RootCertStore, ServerConfig, version};
use tokio::io::BufWriter;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::Result;
use crate::async_io::bounded;
use crate::output::{Value, emit};

const IDENTITY: &[u8] = b"browntls-phase1-test";
const ALPN: &[u8] = b"browntls-test";
const EARLY: &[u8] = b"early request";
const ORDINARY: &[u8] = b"ordinary request";
const REPLY: &[u8] = b"ordinary reply";
const HALF_RTT_REQUEST: &[u8] = b"half RTT early request";
const HALF_RTT_REPLY: &[u8] = b"half RTT reply";
const HALF_RTT_POST_REPLY: &[u8] = b"post-handshake protected reply";
const HALF_RTT_IDENTITY: &[u8] = b"browntls-half-rtt-test";
const HALF_RTT_ALPN: &[u8] = b"browntls-half-rtt";
const HALF_RTT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct SingleMark(Mutex<Option<Vec<u8>>>);

impl ExternalPskReplayPolicy for SingleMark {
    fn check_and_mark(
        &self,
        key: &ExternalPskReplayKey,
        expires_at: UnixTime,
    ) -> ExternalPskReplayDecision {
        use ExternalPskReplayDecision::*;
        let Ok(mut mark) = self.0.lock() else {
            return Unavailable;
        };
        if UnixTime::now() >= expires_at {
            return Unavailable;
        }
        match &*mark {
            Some(prior) if prior == key.as_ref() => Duplicate,
            Some(_) => Unavailable,
            None => {
                *mark = Some(key.as_ref().to_vec());
                FirstUse
            }
        }
    }
}

#[derive(Debug)]
struct UnavailablePolicy;

impl ExternalPskReplayPolicy for UnavailablePolicy {
    fn check_and_mark(
        &self,
        _key: &ExternalPskReplayKey,
        _expires_at: UnixTime,
    ) -> ExternalPskReplayDecision {
        ExternalPskReplayDecision::Unavailable
    }
}

pub(super) fn run(command: &str, args: &[String]) -> Result<()> {
    if matches!(
        command,
        "half-rtt-refresh-server" | "half-rtt-refresh-client"
    ) {
        return run_half_rtt_refresh(command, args);
    }
    let [address, key_file, style, decision] = args else {
        return Err(format!(
            "usage: {command} ADDR KEY_FILE buffered|unbuffered accept|decline"
        ));
    };
    let buffered = match style.as_str() {
        "buffered" => true,
        "unbuffered" => false,
        _ => return Err("expected buffered or unbuffered".into()),
    };
    let accepted = match decision.as_str() {
        "accept" => true,
        "decline" => false,
        _ => return Err("expected accept or decline".into()),
    };
    let key = std::fs::read(key_file).map_err(|error| error.to_string())?;
    let psk = ExternalPsk::new(IDENTITY.to_vec(), key, HashAlgorithm::SHA256)
        .map_err(|error| error.to_string())?
        .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
        .with_alpn_protocol(ALPN.to_vec())
        .with_early_data(2048);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| error.to_string())?;
    if command == "early-data-server" {
        runtime.block_on(server(address, psk, buffered, accepted))
    } else {
        runtime.block_on(client(address, psk, buffered, accepted))
    }
}

fn run_half_rtt_refresh(command: &str, args: &[String]) -> Result<()> {
    let [address, key_file, mode] = args else {
        return Err(format!(
            "usage: {command} ADDR KEY_FILE buffered|flush-control"
        ));
    };
    let flush_control = match mode.as_str() {
        "buffered" => false,
        "flush-control" => true,
        _ => return Err("expected buffered or flush-control".into()),
    };
    let key = std::fs::read(key_file).map_err(|_| "could not read external PSK file")?;
    if key.len() != 32 {
        return Err("external PSK file must contain exactly 32 bytes".into());
    }
    let psk = ExternalPsk::new(HALF_RTT_IDENTITY.to_vec(), key, HashAlgorithm::SHA256)
        .map_err(|_| "could not configure external PSK")?
        .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
        .with_alpn_protocol(HALF_RTT_ALPN.to_vec())
        .with_early_data(1024);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| "could not start Tokio runtime")?;
    if command == "half-rtt-refresh-server" {
        runtime.block_on(half_rtt_refresh_server(address, psk, flush_control))
    } else {
        runtime.block_on(half_rtt_refresh_client(address, psk, flush_control))
    }
}

async fn half_rtt_refresh_server(
    address: &str,
    psk: ExternalPsk,
    flush_control: bool,
) -> Result<()> {
    let expiry = UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() + 300));
    let mut config = ServerConfig::builder_with_provider(Arc::new(native::default_provider()))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|_| "could not configure TLS 1.3")?
        .with_no_client_auth()
        .with_external_psks_only(Arc::new(vec![Arc::new(psk.with_early_data_expiry(expiry))]));
    config.alpn_protocols = vec![HALF_RTT_ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    config.send_half_rtt_data = true;
    config.external_psk_replay_policy = Some(Arc::new(SingleMark::default()));
    let listener = bounded("half-RTT refresh listen", TcpListener::bind(address)).await?;
    emit(&[("event", "listening".into())]);
    let (socket, _) = bounded("half-RTT refresh accept", listener.accept()).await?;
    let transport = BufWriter::with_capacity(32 * 1024, socket);
    let acceptor = tls::TlsAcceptor::from(Arc::new(config)).early_data(true);
    let mut stream = bounded("half-RTT refresh handshake", acceptor.accept(transport)).await?;

    let mut request = [0; HALF_RTT_REQUEST.len()];
    {
        let mut early = stream
            .early_data()
            .ok_or("server did not accept early data")?;
        bounded(
            "half-RTT early request read",
            early.read_exact(&mut request),
        )
        .await?;
    }
    if request != HALF_RTT_REQUEST {
        return Err("server received an unexpected early request".into());
    }
    emit(&[("event", "early_request_read".into())]);
    bounded("half-RTT reply write", stream.write_all(HALF_RTT_REPLY)).await?;
    emit(&[("event", "half_rtt_reply_queued".into())]);
    if flush_control {
        bounded("control reply flush", stream.flush()).await?;
        emit(&[("event", "control_reply_flushed".into())]);
    }

    bounded("refresh traffic keys", stream.refresh_traffic_keys()).await?;
    if stream.get_ref().1.is_handshaking() {
        return Err("traffic-key refresh completed before the client Finished".into());
    }
    emit(&[("event", "refresh_complete_after_finished".into())]);
    bounded(
        "post-handshake reply write",
        stream.write_all(HALF_RTT_POST_REPLY),
    )
    .await?;
    bounded("post-handshake reply flush", stream.flush()).await?;
    emit(&[("event", "post_handshake_reply_sent".into())]);
    bounded("half-RTT refresh shutdown", stream.shutdown()).await?;
    Ok(())
}

async fn half_rtt_refresh_client(
    address: &str,
    psk: ExternalPsk,
    _flush_control: bool,
) -> Result<()> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(native::default_provider()))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|_| "could not configure TLS 1.3")?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![HALF_RTT_ALPN.to_vec()];
    config.enable_early_data = true;
    config.require_external_psk = true;
    config.external_psks.push(Arc::new(psk));
    let name = ServerName::try_from("browntls-half-rtt.test")
        .map_err(|_| "could not configure test server name")?;
    let mut conn = browntls::ClientConnection::new(Arc::new(config), name)
        .map_err(|_| "could not create TLS client")?;
    conn.early_data()
        .ok_or("client did not offer early data")?
        .write_all(HALF_RTT_REQUEST)
        .map_err(|_| "could not encode early request")?;

    let socket = bounded("half-RTT refresh connect", TcpStream::connect(address)).await?;
    let mut socket = socket
        .into_std()
        .map_err(|_| "could not prepare bounded TLS socket")?;
    socket
        .set_nonblocking(false)
        .map_err(|_| "could not configure bounded TLS socket")?;
    socket
        .set_read_timeout(Some(HALF_RTT_TIMEOUT))
        .map_err(|_| "could not set bounded read timeout")?;
    socket
        .set_write_timeout(Some(HALF_RTT_TIMEOUT))
        .map_err(|_| "could not set bounded write timeout")?;
    write_pending(&mut conn, &mut socket)?;

    let mut reply = [0; HALF_RTT_REPLY.len()];
    read_plaintext(&mut conn, &mut socket, &mut reply)?;
    if reply != HALF_RTT_REPLY {
        return Err("half-RTT reply did not match".into());
    }
    if !conn.is_early_data_accepted()
        || conn.external_psk_identity() != Some(HALF_RTT_IDENTITY)
        || conn.alpn_protocol() != Some(HALF_RTT_ALPN)
    {
        return Err(
            "server rejected early data or selected an unexpected PSK identity/ALPN".into(),
        );
    }
    emit(&[("event", "half_rtt_reply_before_finished".into())]);

    // The queued EndOfEarlyData and Finished were not written while awaiting
    // the reply; send them only after the reply has been received and checked.
    if !conn.wants_write() {
        return Err("client had no pending Finished flight".into());
    }
    write_pending(&mut conn, &mut socket)?;
    emit(&[("event", "client_finished_sent".into())]);
    while conn.is_handshaking() {
        read_tls_record(&mut conn, &mut socket)?;
    }
    let mut post_reply = [0; HALF_RTT_POST_REPLY.len()];
    read_plaintext(&mut conn, &mut socket, &mut post_reply)?;
    if post_reply != HALF_RTT_POST_REPLY {
        return Err("post-handshake protected reply did not match".into());
    }
    emit(&[("event", "post_handshake_reply_verified".into())]);
    Ok(())
}

fn write_pending(conn: &mut browntls::ClientConnection, socket: &mut SyncTcpStream) -> Result<()> {
    while conn.wants_write() {
        let written = conn
            .write_tls(socket)
            .map_err(|_| "could not write bounded TLS flight")?;
        if written == 0 {
            return Err("TLS transport accepted no pending bytes".into());
        }
    }
    socket
        .flush()
        .map_err(|_| "could not flush TLS flight".to_string())
}

fn read_tls_record(
    conn: &mut browntls::ClientConnection,
    socket: &mut SyncTcpStream,
) -> Result<()> {
    let read = conn
        .read_tls(socket)
        .map_err(|error| format!("bounded TLS read failed: {}", safe_io_kind(&error)))?;
    if read == 0 {
        return Err("server closed before the TLS exchange completed".into());
    }
    conn.process_new_packets()
        .map_err(|_| "server sent an invalid TLS record")?;
    Ok(())
}

fn read_plaintext(
    conn: &mut browntls::ClientConnection,
    socket: &mut SyncTcpStream,
    output: &mut [u8],
) -> Result<()> {
    let mut received = 0;
    while received < output.len() {
        match conn.reader().read(&mut output[received..]) {
            Ok(0) => return Err("server closed before the bounded reply completed".into()),
            Ok(n) => received += n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                read_tls_record(conn, socket)?;
            }
            Err(error) => {
                return Err(format!(
                    "TLS plaintext read failed: {}",
                    safe_io_kind(&error)
                ));
            }
        }
    }
    Ok(())
}

fn safe_io_kind(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::TimedOut => "timed out",
        io::ErrorKind::WouldBlock => "would block",
        io::ErrorKind::UnexpectedEof => "unexpected EOF",
        _ => "I/O error",
    }
}

async fn server(address: &str, psk: ExternalPsk, buffered: bool, accepted: bool) -> Result<()> {
    let cutoff = UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() + 300));
    let mut config = ServerConfig::builder_with_provider(Arc::new(native::default_provider()))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|error| error.to_string())?
        .with_no_client_auth()
        .with_external_psks_only(Arc::new(vec![Arc::new(psk.with_early_data_expiry(cutoff))]));
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    config.external_psk_replay_policy = Some(if accepted {
        Arc::new(SingleMark::default())
    } else {
        Arc::new(UnavailablePolicy)
    });
    let config = Arc::new(config);
    let listener = bounded("listen", TcpListener::bind(address)).await?;
    emit(&[("event", "listening".into())]);
    let (socket, _) = bounded("accept", listener.accept()).await?;
    if buffered {
        let mut stream =
            bounded("handshake", tls::TlsAcceptor::from(config).accept(socket)).await?;
        verify_identity(stream.get_ref().1)?;
        let mut early = Vec::new();
        if let Some(mut reader) = stream.get_mut().1.early_data() {
            reader
                .read_to_end(&mut early)
                .map_err(|error| error.to_string())?;
        }
        verify_early(&early, accepted)?;
        ordinary_server(&mut stream).await?;
    } else {
        let mut stream = bounded(
            "handshake",
            tls::unbuffered::TlsAcceptor::from(config).accept(socket),
        )
        .await?;
        verify_identity(stream.get_ref().1)?;
        verify_early(stream.early_data(), accepted)?;
        ordinary_server(&mut stream).await?;
    }
    report("server", buffered, accepted)
}

async fn client(address: &str, psk: ExternalPsk, buffered: bool, accepted: bool) -> Result<()> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(native::default_provider()))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.enable_early_data = true;
    config.require_external_psk = true;
    config.external_psks.push(Arc::new(psk));
    let config = Arc::new(config);
    let socket = bounded("connect TCP", TcpStream::connect(address)).await?;
    let name = ServerName::try_from("browntls-phase1.test").map_err(|error| error.to_string())?;
    if buffered {
        let connector = tls::TlsConnector::from(config).early_data(true);
        let mut stream = bounded("connect TLS", connector.connect(name, socket)).await?;
        bounded("early write", stream.write_all(EARLY)).await?;
        let outcome = bounded("settle early data", stream.finish_early_data()).await?;
        verify_outcome(outcome, accepted)?;
        verify_identity(stream.get_ref().1)?;
        verify_ack(stream.acknowledge_rejected_early_data(), accepted)?;
        ordinary_client(&mut stream).await?;
    } else {
        let connector = tls::unbuffered::TlsConnector::from(config).early_data(true);
        let mut stream = bounded("connect TLS", connector.connect(name, socket)).await?;
        bounded("early write", stream.write_all(EARLY)).await?;
        let outcome = bounded("settle early data", stream.finish_early_data()).await?;
        verify_outcome(outcome, accepted)?;
        verify_identity(stream.get_ref().1)?;
        verify_ack(stream.acknowledge_rejected_early_data(), accepted)?;
        ordinary_client(&mut stream).await?;
    }
    report("client", buffered, accepted)
}

fn verify_identity(state: &browntls::CommonState) -> Result<()> {
    if state.is_handshaking()
        || state.external_psk_identity() != Some(IDENTITY)
        || state.alpn_protocol() != Some(ALPN)
    {
        return Err("expected a completed external PSK handshake and the selected ALPN".into());
    }
    Ok(())
}

fn verify_early(early: &[u8], accepted: bool) -> Result<()> {
    let expected = if accepted { EARLY } else { &[] };
    if early == expected {
        Ok(())
    } else {
        Err("server received unexpected early data".into())
    }
}

fn verify_outcome(outcome: EarlyDataOutcome, accepted: bool) -> Result<()> {
    let expected = if accepted {
        EarlyDataOutcome::Accepted {
            early_bytes: EARLY.len(),
        }
    } else {
        EarlyDataOutcome::Rejected {
            early_bytes: EARLY.len(),
            resent_bytes: 0,
            unresent_bytes: EARLY.len(),
        }
    };
    if outcome == expected {
        Ok(())
    } else {
        Err(format!("unexpected client early-data outcome: {outcome:?}"))
    }
}

fn verify_ack(acknowledged: Option<usize>, accepted: bool) -> Result<()> {
    if acknowledged == (!accepted).then_some(EARLY.len()) {
        Ok(())
    } else {
        Err("unexpected client acknowledgement count".into())
    }
}

async fn ordinary_server(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<()> {
    let mut request = [0; ORDINARY.len()];
    bounded("ordinary read", stream.read_exact(&mut request)).await?;
    if request != ORDINARY {
        return Err("server received a different ordinary request".into());
    }
    bounded("reply", stream.write_all(REPLY)).await?;
    bounded("flush reply", stream.flush()).await?;
    bounded("shutdown", stream.shutdown()).await
}

async fn ordinary_client(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<()> {
    bounded("ordinary write", stream.write_all(ORDINARY)).await?;
    bounded("flush request", stream.flush()).await?;
    let mut reply = [0; REPLY.len()];
    bounded("read reply", stream.read_exact(&mut reply)).await?;
    if reply != REPLY {
        return Err("client received a different ordinary reply".into());
    }
    bounded("shutdown", stream.shutdown()).await
}

fn report(role: &str, buffered: bool, accepted: bool) -> Result<()> {
    emit(&[
        ("event", "early-data".into()),
        ("role", role.into()),
        (
            "style",
            if buffered { "buffered" } else { "unbuffered" }.into(),
        ),
        ("accepted", Value::Bool(accepted)),
        (
            "early_bytes",
            Value::Num(if role == "client" || accepted {
                EARLY.len()
            } else {
                0
            }),
        ),
        (
            "unresent_bytes",
            Value::Num(if role == "client" && !accepted {
                EARLY.len()
            } else {
                0
            }),
        ),
        ("ordinary_exchange", Value::Bool(true)),
    ]);
    Ok(())
}
