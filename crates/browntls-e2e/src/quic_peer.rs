//! The QUIC-TLS commands, `quic-client` and `quic-server`: RFC 9001
//! handshakes through `browntls::quic` over the test transport of
//! [`quic_wire`](super::quic_wire), against the Go crypto/tls QUIC API or
//! browntls itself.
//!
//! ```text
//! browntls-e2e quic-server --listen ADDR --cert FILE --key FILE
//!                          --alpn PROTO... [--accept N]
//!                          [--early-data [--refuse-early-data]]
//!                          [--quic-v2] [--quic-multipath]
//!                          [--extended-key-update]
//!                          [--sni-cert NAME,CERT,KEY]... [ECH-SERVER...]
//!                          [--suite NAME]... [--group NAME]...
//! browntls-e2e quic-client --connect HOST:PORT --server-name NAME --ca FILE
//!                          --alpn PROTO... [--connections N] [--early-data]
//!                          [--wait SECS] [ECH-CLIENT...]
//!                          [--quic-v2] [--quic-multipath]
//!                          [--extended-key-update]
//!                          [--suite NAME]... [--group NAME]...
//! ```
//!
//! Each side sends fixed transport parameters and feeds CRYPTO data at a
//! level only while that level is open for reading: Initial until it has
//! the Handshake keys, Handshake until the handshake is complete, and 1-RTT
//! once it has the 1-RTT keys (a client) or once the handshake is complete
//! (a server, RFC 9001 §5.7). It sends one test packet under its Handshake
//! keys as soon as it has them and one under its 1-RTT keys after the
//! handshake, and opens the peer's. Its `connection` event reports the
//! negotiated parameters, the ALPN protocol, an exporter value, the peer's
//! transport parameters, the CRYPTO levels it received data at and whether
//! the peer's packets opened, for the harness to compare with the peer's.
//!
//! With `--quic-multipath`, follow this exchange with pairs of 1-RTT
//! packets on paths 0 and 1 before and after a key update. If Extended
//! Key Update is negotiated, send pairs throughout those updates instead.
//!
//! With `--connections 2` (`--accept 2`) the second connection resumes the
//! first. `--early-data` makes a server issue tickets that allow 0-RTT
//! (the RFC 9001 sentinel size) and check, with the 0-RTT check hook, the
//! data it stored with the session and the client's transport parameters;
//! it makes a client send a test packet under the 0-RTT keys of a resumed
//! connection, which a server that accepted 0-RTT opens and one that
//! refused it drops. `--refuse-early-data` makes the server's 0-RTT check
//! refuse every attempt after checking it.
//!
//! Connections are numbered by attempt on both sides: a client's retry
//! after an ECH rejection is its connection 1, as it is the server's.
//!
//! A side whose handshake fails sends a close with the CRYPTO_ERROR of its
//! alert and reports a `closed` event (`"by":"local"`); the side that
//! receives a close reports it too (`"by":"peer"`). A client whose ECH offer
//! was rejected reports `ech-rejected` with the retry configurations, and
//! with `--ech-retry` connects once more with them; a server whose client
//! closed with `ech_required` (CRYPTO_ERROR 0x0179) counts that as the
//! expected first half of a retry, not as an error.

use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use browntls::pki_types::ServerName;
use browntls::quic::{self, DirectionalKeys, KeyChange, Keys};
use browntls::{AlertDescription, ClientConfig, Error, version};

use super::output::{Value, emit, negotiated};
use super::quic_wire::{
    CLIENT_HANDSHAKE_PAYLOAD, CLIENT_PARAMS, CLIENT_PAYLOAD, EARLY_PAYLOAD, EXPORTER_CONTEXT,
    EXPORTER_LABEL, EXPORTER_LEN, Frame, HANDSHAKE, HANDSHAKE_PACKET, HANDSHAKE_PN, INITIAL,
    ONE_RTT, ONE_RTT_PACKET, ONE_RTT_PN, PROTOCOL_VIOLATION, SERVER_HANDSHAKE_PAYLOAD,
    SERVER_PARAMS, SERVER_PAYLOAD, V2_CLIENT_PARAMS, V2_SERVER_PARAMS, Wire, ZERO_RTT_PACKET,
    ZERO_RTT_PN, hex, level_name, open, seal,
};
use super::{IO_TIMEOUT, Options, Result, connect_with_retry, required, roots, set_timeouts};

mod extended_key_update;
mod multipath;

fn peer_wire(sock: TcpStream, o: &Options) -> Wire {
    if o.extended_key_update || o.quic_multipath {
        Wire::with_deadline(sock, Instant::now() + IO_TIMEOUT)
    } else {
        Wire::new(sock)
    }
}

/// What the server stores with each session for its 0-RTT check (RFC 9001
/// §4.6.3: the state the QUIC layer needs to judge a 0-RTT attempt).
const RESUMPTION_DATA: &[u8] = b"browntls-e2e 0-RTT state";

/// Why a connection ended early.
#[derive(Debug)]
enum Failure {
    /// The TLS handshake failed here; the close carried `code`.
    Tls { error: Error, code: u64 },
    /// The peer broke a transport rule; the close carried `code`.
    Local { message: String, code: u64 },
    /// The peer closed with `code`.
    Peer(u64),
    /// The TCP connection failed.
    Transport(String),
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::Transport(message)
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls { error, code } => write!(f, "{error} (closed with {})", code_str(*code)),
            Self::Local { message, code } => {
                write!(f, "{message} (closed with {})", code_str(*code))
            }
            Self::Peer(code) => write!(f, "peer closed with {}", code_str(*code)),
            Self::Transport(message) => f.write_str(message),
        }
    }
}

impl Failure {
    /// The `closed` event of a connection that ended with a close frame.
    fn closed_event(&self, role: &str, index: usize) -> Option<Vec<(&'static str, Value)>> {
        let (by, code) = match self {
            Self::Tls { code, .. } | Self::Local { code, .. } => ("local", *code),
            Self::Peer(code) => ("peer", *code),
            Self::Transport(_) => return None,
        };
        Some(vec![
            ("event", "closed".into()),
            ("role", role.into()),
            ("index", Value::Num(index)),
            ("by", by.into()),
            ("code", code_str(code).into()),
            ("message", self.to_string().into()),
        ])
    }
}

fn code_str(code: u64) -> String {
    format!("0x{code:04x}")
}

/// The CRYPTO_ERROR of `ech_required`.
fn ech_required_code() -> u64 {
    quic::crypto_error_code(AlertDescription::EncryptedClientHelloRequired)
}

/// One QUIC-TLS connection over the test transport.
struct Driver {
    conn: quic::Connection,
    wire: Wire,
    write_level: u8,
    /// The levels open for reading.
    readable: [bool; 3],
    handshake: Option<Keys>,
    one_rtt: Option<Keys>,
    multipath: bool,
    next: Option<quic::Secrets>,
    /// A client's 0-RTT keys for sending, a server's for receiving.
    early: Option<DirectionalKeys>,
    early_offered: bool,
    early_opened: bool,
    early_discarded: bool,
    /// The levels CRYPTO data arrived at, in order, without repeats.
    levels: Vec<&'static str>,
    sent_packet: bool,
    peer_packet: bool,
    peer_handshake_packet: bool,
    extended_key_updates: Option<usize>,
}

impl Driver {
    fn new(conn: quic::Connection, wire: Wire, multipath: bool) -> Self {
        Self {
            conn,
            wire,
            write_level: INITIAL,
            readable: [true, false, false],
            handshake: None,
            one_rtt: None,
            multipath,
            next: None,
            early: None,
            early_offered: false,
            early_opened: false,
            early_discarded: false,
            levels: Vec::new(),
            sent_packet: false,
            peer_packet: false,
            peer_handshake_packet: false,
            extended_key_updates: None,
        }
    }

    fn is_client(&self) -> bool {
        matches!(self.conn, quic::Connection::Client(_))
    }

    /// Sends what TLS has to send, switching levels as the keys come.
    fn flush(&mut self) -> Result<()> {
        loop {
            let mut buf = Vec::new();
            let change = self.conn.write_hs(&mut buf);
            if !buf.is_empty() {
                self.wire.send(self.write_level, &buf)?;
            }
            match change {
                None => return Ok(()),
                // RFC 9001 §4.9.1: no Initial data follows once the
                // Handshake keys exist.
                Some(KeyChange::Handshake { keys }) => {
                    self.write_level = HANDSHAKE;
                    self.readable = [false, true, false];
                    let payload = if self.is_client() {
                        CLIENT_HANDSHAKE_PAYLOAD
                    } else {
                        SERVER_HANDSHAKE_PAYLOAD
                    };
                    let packet = seal(&keys.local, HANDSHAKE_PN, payload)?;
                    self.wire.send(HANDSHAKE_PACKET, &packet)?;
                    self.handshake = Some(keys);
                }
                // RFC 9001 §5.7: a server reads nothing at 1-RTT before the
                // handshake is complete.
                Some(KeyChange::OneRtt { keys, next }) => {
                    if self.multipath && !self.conn.is_extended_key_update_negotiated() {
                        self.next = Some(next);
                    }
                    self.write_level = ONE_RTT;
                    if self.is_client() {
                        self.readable[usize::from(ONE_RTT)] = true;
                    }
                    self.one_rtt = Some(keys);
                }
            }
        }
    }

    /// Closes for a transport rule the peer broke.
    fn violation(&mut self, message: String) -> Failure {
        self.wire.close(PROTOCOL_VIOLATION);
        Failure::Local {
            message,
            code: PROTOCOL_VIOLATION,
        }
    }

    /// Runs the handshake and the packet exchange.
    fn run(&mut self, send_early: bool, extended_key_update: bool) -> Result<(), Failure> {
        self.flush()?;
        if send_early && let Some(keys) = self.conn.zero_rtt_keys() {
            let packet = seal(&keys, ZERO_RTT_PN, EARLY_PAYLOAD)?;
            self.wire.send(ZERO_RTT_PACKET, &packet)?;
            self.early = Some(keys);
            self.early_offered = true;
        }
        loop {
            if !self.conn.is_handshaking() {
                // RFC 9001 §4.9.2: the handshake is over (confirmed, as
                // far as this transport goes); no more Handshake data.
                self.readable = [false, false, true];
                if !self.sent_packet {
                    let keys = self.one_rtt.as_ref().ok_or_else(|| {
                        Failure::from("handshake complete without 1-RTT keys".to_owned())
                    })?;
                    let payload = if self.is_client() {
                        CLIENT_PAYLOAD
                    } else {
                        SERVER_PAYLOAD
                    };
                    let packet = seal(&keys.local, ONE_RTT_PN, payload)?;
                    self.wire.send(ONE_RTT_PACKET, &packet)?;
                    self.sent_packet = true;
                }
                if self.peer_packet {
                    if self.multipath {
                        self.check_multipath_parameters()?;
                    }
                    if extended_key_update {
                        self.exercise_extended_key_updates()?;
                    }
                    if self.multipath && !self.conn.is_extended_key_update_negotiated() {
                        self.exercise_multipath()?;
                    }
                    return Ok(());
                }
            }
            match self.wire.recv()? {
                Frame::Crypto(level, data) => self.crypto(level, &data)?,
                Frame::Packet(ZERO_RTT_PACKET, packet) => self.early_packet(&packet)?,
                Frame::Packet(HANDSHAKE_PACKET, packet) => self.handshake_packet(&packet)?,
                Frame::Packet(_, packet) => self.one_rtt_packet(&packet)?,
                Frame::Close(code) => return Err(Failure::Peer(code)),
            }
        }
    }

    fn crypto(&mut self, level: u8, data: &[u8]) -> Result<(), Failure> {
        if !self.readable[usize::from(level)] {
            return Err(self.violation(format!(
                "CRYPTO data at the {} level without its read keys",
                level_name(level)
            )));
        }
        self.record_crypto_level(level);
        self.conn
            .read_hs(data)
            .map_err(|error| self.tls_failure(error))?;
        if !self.is_client() && self.early.is_none() && self.conn.is_handshaking() {
            self.early = self.conn.zero_rtt_keys();
        }
        Ok(self.flush()?)
    }

    fn record_crypto_level(&mut self, level: u8) {
        let name = level_name(level);
        if self.levels.last() != Some(&name) {
            self.levels.push(name);
        }
    }

    fn tls_failure(&mut self, error: Error) -> Failure {
        // No alert: the peer broke a rule RFC 9001 makes a QUIC
        // PROTOCOL_VIOLATION.
        let code = self
            .conn
            .alert()
            .map_or(PROTOCOL_VIOLATION, quic::crypto_error_code);
        self.wire.close(code);
        Failure::Tls { error, code }
    }

    /// A server receives the client's 0-RTT packet: opened if it accepted
    /// 0-RTT, dropped (as QUIC drops it) otherwise.
    fn early_packet(&mut self, packet: &[u8]) -> Result<(), Failure> {
        if self.is_client() || self.early_opened || self.early_discarded {
            return Err(self.violation("unexpected 0-RTT packet".into()));
        }
        let Some(keys) = &self.early else {
            self.early_discarded = true;
            return Ok(());
        };
        match open(keys, ZERO_RTT_PN, packet) {
            Ok(payload) if payload == EARLY_PAYLOAD => {
                self.early_opened = true;
                Ok(())
            }
            Ok(_) => Err(self.violation("0-RTT payload differs".into())),
            Err(e) => Err(self.violation(format!("0-RTT packet: {e}"))),
        }
    }

    fn handshake_packet(&mut self, packet: &[u8]) -> Result<(), Failure> {
        let ready = self.readable[usize::from(HANDSHAKE)] && !self.peer_handshake_packet;
        let opened = match (&self.handshake, ready) {
            (Some(keys), true) => open(&keys.remote, HANDSHAKE_PN, packet),
            _ => Err("unexpected Handshake packet".into()),
        };
        let expected = if self.is_client() {
            SERVER_HANDSHAKE_PAYLOAD
        } else {
            CLIENT_HANDSHAKE_PAYLOAD
        };
        match opened {
            Ok(payload) if payload == expected => {
                self.peer_handshake_packet = true;
                Ok(())
            }
            Ok(_) => Err(self.violation("Handshake payload differs".into())),
            Err(e) => Err(self.violation(format!("Handshake packet: {e}"))),
        }
    }

    fn one_rtt_packet(&mut self, packet: &[u8]) -> Result<(), Failure> {
        // RFC 9001 §5.7: a server opens no 1-RTT packet before the
        // handshake is complete.
        let ready = self.is_client() || !self.conn.is_handshaking();
        let opened = match (&self.one_rtt, ready && !self.peer_packet) {
            (Some(keys), true) => open(&keys.remote, ONE_RTT_PN, packet),
            _ => Err("unexpected 1-RTT packet".into()),
        };
        let expected = if self.is_client() {
            SERVER_PAYLOAD
        } else {
            CLIENT_PAYLOAD
        };
        match opened {
            Ok(payload) if payload == expected => {
                self.peer_packet = true;
                Ok(())
            }
            Ok(_) => Err(self.violation("1-RTT payload differs".into())),
            Err(e) => Err(self.violation(format!("1-RTT packet: {e}"))),
        }
    }

    /// The `connection` event.
    fn report(&self, role: &str, index: usize) -> Result<Vec<(&'static str, Value)>> {
        let mut fields = vec![
            ("event", "connection".into()),
            ("role", role.into()),
            ("index", Value::Num(index)),
            ("transport", "quic-tls".into()),
        ];
        let version = match self.conn.version() {
            quic::Version::V1 => "v1",
            quic::Version::V2 => "v2",
            other => return Err(format!("unexpected QUIC version {other:?}")),
        };
        fields.push(("quic_version", version.into()));
        fields.extend(negotiated(&self.conn));
        let alpn = self.conn.alpn_protocol().map(String::from_utf8_lossy);
        fields.push(("alpn", alpn.map_or("none".into(), String::from).into()));
        let updated = self.extended_key_updates.is_some_and(|count| count > 0);
        if let Some(count) = self.extended_key_updates {
            fields.push(("extended_key_update", Value::Bool(updated)));
            fields.push(("extended_key_update_generations", Value::Num(count)));
        }
        if self.multipath {
            fields.push(("multipath_paths", Value::Num(2)));
            let count = self.extended_key_updates.unwrap_or_default().max(1);
            fields.push(("multipath_updates", Value::Num(count)));
        }
        if updated {
            fields.push(("extended_key_update_exporter_agreement", Value::Bool(true)));
        } else {
            let exporter = self
                .conn
                .export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
                .map_err(|e| format!("exporter: {e}"))?;
            fields.push(("exporter", hex(&exporter).into()));
        }
        let params = self.conn.quic_transport_parameters().unwrap_or_default();
        fields.push(("peer_transport_parameters", hex(params).into()));
        fields.push(("crypto_levels", self.levels.join(",").into()));
        fields.push(("packet_opened", Value::Bool(self.peer_packet)));
        fields.push((
            "handshake_packet_opened",
            Value::Bool(self.peer_handshake_packet),
        ));
        let (accepted, ech) = match &self.conn {
            quic::Connection::Client(c) => (c.is_early_data_accepted(), c.ech_status()),
            quic::Connection::Server(s) => (s.is_early_data_accepted(), s.ech_status()),
        };
        let offered = self.early_offered || self.early_discarded || accepted;
        let zero_rtt = match (offered, accepted) {
            (_, true) => "accepted",
            (true, false) => "rejected",
            (false, false) => "none",
        };
        fields.push(("zero_rtt", zero_rtt.into()));
        fields.push(("ech", format!("{ech:?}").into()));
        if let quic::Connection::Server(s) = &self.conn {
            fields.push(("zero_rtt_opened", Value::Bool(self.early_opened)));
            let name = s.server_name().unwrap_or("none").to_owned();
            fields.push(("server_name", name.into()));
        }
        Ok(fields)
    }

    fn finish(self) {
        self.wire.finish();
    }
}

fn alpn(o: &Options) -> Vec<Vec<u8>> {
    o.alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
}

fn client_config(o: &Options) -> Result<ClientConfig> {
    let ca = required(o.ca.as_ref(), "--ca")?;
    let mut config = ClientConfig::builder_with_provider(o.provider())
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots(ca)?)
        .with_no_client_auth();
    config.alpn_protocols = alpn(o);
    config.enable_early_data = o.early_data;
    config.extended_key_update = o.extended_key_update;
    config.ech_mode = o.ech_client(None)?;
    Ok(config)
}

pub(super) fn client(o: &Options) -> Result<()> {
    let connect = required(o.connect.as_ref(), "--connect")?;
    let name = required(o.server_name.as_ref(), "--server-name")?;
    let server_name = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    let version = if o.quic_v2 {
        quic::Version::V2
    } else {
        quic::Version::V1
    };
    let mut config = Arc::new(client_config(o)?);
    if o.quic_multipath && !config.supports_quic_multipath() {
        return Err("client configuration lacks multipath support".into());
    }
    let mut retried = false;
    let mut completed = 0;
    // The attempt number: a retry after an ECH rejection is a new
    // connection, numbered as the server numbers it.
    let mut index = 0;
    while completed < o.connections {
        let sock = connect_with_retry(connect, o.wait)?;
        set_timeouts(&sock)?;
        let conn = quic::ClientConnection::new(
            config.clone(),
            version,
            server_name.clone(),
            multipath::parameters(o.quic_v2, true, o.quic_multipath),
        )
        .map_err(|e| e.to_string())?;
        let mut driver = Driver::new(conn.into(), peer_wire(sock, o), o.quic_multipath);
        let failure = match driver.run(o.early_data, o.extended_key_update) {
            Ok(()) => {
                let fields = driver.report("client", index)?;
                driver.finish();
                emit(&fields);
                completed += 1;
                index += 1;
                continue;
            }
            Err(failure) => failure,
        };
        driver.finish();
        if let Some(fields) = failure.closed_event("client", index) {
            emit(&fields);
        }
        let Failure::Tls {
            error: Error::RejectedEch(rejected),
            code,
        } = &failure
        else {
            return Err(format!("connection {index}: {failure}"));
        };
        let list = rejected.retry_configs().filter(|_| rejected.can_retry());
        emit(&[
            ("event", "ech-rejected".into()),
            ("index", Value::Num(index)),
            ("code", code_str(*code).into()),
            ("retry_configs", Value::Bool(list.is_some())),
            ("retry_config_list", hex(list.unwrap_or_default()).into()),
        ]);
        // RFC 9849 §6.1.6: one retry with the new configurations.
        match list {
            Some(list) if o.ech_retry && !retried => {
                retried = true;
                index += 1;
                let mut next = (*config).clone();
                next.ech_mode = o.ech_client(Some(list))?;
                config = Arc::new(next);
            }
            _ => return Err(format!("connection {index}: ECH rejected")),
        }
    }
    Ok(())
}

/// The configuration of `quic-server` and of the connections a
/// `quic-client-facing` server completes itself.
pub(super) fn server_config(
    o: &Options,
    ech: Option<Arc<browntls::ech::EchServerConfig>>,
) -> Result<Arc<browntls::ServerConfig>> {
    let mut config = (*super::server_config(o, ech)?).clone();
    config.alpn_protocols = alpn(o);
    // RFC 9001 §4.6.1: 0-RTT is the sentinel size or nothing.
    config.max_early_data_size = if o.early_data { u32::MAX } else { 0 };
    config.send_half_rtt_data = false;
    config.extended_key_update = o.extended_key_update;
    Ok(Arc::new(config))
}

/// The `listening` event of a server, with its ECH retry configurations.
pub(super) fn listening(
    listener: &TcpListener,
    ech: Option<&browntls::ech::EchServerConfig>,
) -> Result<()> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let mut fields = vec![
        ("event", "listening".into()),
        ("addr", addr.to_string().into()),
    ];
    if let Some(ech) = ech {
        fields.push(("ech_config_list", hex(ech.ech_config_list()).into()));
    }
    emit(&fields);
    Ok(())
}

pub(super) fn server(o: &Options) -> Result<()> {
    let ech = o.ech_server()?;
    let config = server_config(o, ech.clone())?;
    let listen = required(o.listen.as_ref(), "--listen")?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
    listening(&listener, ech.as_deref())?;

    let mut failed = None;
    for index in 0..o.accept {
        let (sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        set_timeouts(&sock)?;
        if let Err(e) = serve(o, &config, peer_wire(sock, o), index, None) {
            failed = Some(format!("connection {index}: {e}"));
        }
    }
    failed.map_or(Ok(()), |e| {
        Err(format!("at least one connection failed: {e}"))
    })
}

/// Completes server connection `index` on `sock` and reports it; a
/// client-facing server passes the Initial CRYPTO bytes it already read
/// from the client (`received`). An error has been reported already.
pub(super) fn serve(
    o: &Options,
    config: &Arc<browntls::ServerConfig>,
    wire: Wire,
    index: usize,
    received: Option<&[u8]>,
) -> Result<()> {
    let version = if o.quic_v2 {
        quic::Version::V2
    } else {
        quic::Version::V1
    };
    if o.quic_multipath && !config.supports_quic_multipath() {
        return report_error(index, "server configuration lacks multipath support".into());
    }
    let server_params = multipath::parameters(o.quic_v2, false, o.quic_multipath);
    let client_params = multipath::parameters(o.quic_v2, true, o.quic_multipath);
    let mut conn = match quic::ServerConnection::new(config.clone(), version, server_params) {
        Ok(conn) => conn,
        Err(e) => return report_error(index, e.to_string()),
    };
    conn.set_resumption_data(RESUMPTION_DATA);
    let check = Arc::new(Mutex::new(None));
    if o.early_data {
        let seen = check.clone();
        let refuse = o.refuse_early_data;
        conn.set_zero_rtt_check(move |attempt| {
            let ok = attempt.resumption_data() == RESUMPTION_DATA
                && attempt.transport_parameters() == client_params;
            if let Ok(mut seen) = seen.lock() {
                *seen = Some(ok);
            }
            // Reported as checked; refused all the same.
            ok && !refuse
        });
    }
    let mut driver = Driver::new(conn.into(), wire, o.quic_multipath);
    let result = match received {
        Some(received) => driver.crypto(INITIAL, received),
        None => Ok(()),
    }
    .and_then(|()| driver.run(false, o.extended_key_update));
    let fields = match &result {
        Ok(()) => Some(driver.report("server", index)),
        Err(_) => None,
    };
    driver.finish();
    let error = match (result, fields) {
        (Ok(()), Some(Ok(mut fields))) => {
            let checked = check.lock().ok().and_then(|c| *c);
            let checked = checked.map_or("not-run", |ok| if ok { "passed" } else { "failed" });
            fields.push(("zero_rtt_check", checked.into()));
            emit(&fields);
            None
        }
        (Ok(()), report) => Some(report.and_then(Result::err).unwrap_or_default()),
        (Err(failure), _) => {
            if let Some(fields) = failure.closed_event("server", index) {
                emit(&fields);
            }
            // The client refused our ECH rejection, as it does before
            // retrying (RFC 9849 §6.1.6).
            match failure {
                Failure::Peer(code) if code == ech_required_code() => None,
                failure => Some(failure.to_string()),
            }
        }
    };
    error.map_or(Ok(()), |e| report_error(index, e))
}

/// Reports the failure of server connection `index`.
fn report_error(index: usize, message: String) -> Result<()> {
    emit(&[
        ("event", "error".into()),
        ("index", Value::Num(index)),
        ("message", message.clone().into()),
    ]);
    Err(message)
}
