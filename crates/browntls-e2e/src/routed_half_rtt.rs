//! Focused routing regression: route a fresh unbuffered TLS 1.3 server
//! before its handshake, with 0.5-RTT output enabled or disabled.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use browntls::ktls::UnbufferedParts;
use browntls::ktls::routing::{self, Place, RoutedUnbuffered, WriteMeter};
use browntls::server::UnbufferedServerConnection;
use browntls::unbuffered::{
    ConnectionState, EncodeError, EncryptError, InsufficientSizeError, UnbufferedStatus,
};

use crate::output::{Value, emit, negotiated};
use crate::{MAX_LINE, Options, Result, listen, server_config, set_timeouts};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// The application-owned state of an unbuffered connection after routing.
struct Driver {
    connection: UnbufferedServerConnection,
    socket: TcpStream,
    parts: UnbufferedParts,
}

enum Step {
    Again,
    Writable,
}

impl Driver {
    fn write_out(&mut self) -> Result<()> {
        self.socket
            .write_all(&self.parts.outgoing_tls)
            .map_err(|error| format!("write TLS: {error}"))?;
        self.parts.outgoing_tls.clear();
        Ok(())
    }

    fn read_in(&mut self) -> Result<()> {
        let mut chunk = [0_u8; 8192];
        let count = self
            .socket
            .read(&mut chunk)
            .map_err(|error| format!("read TLS: {error}"))?;
        if count == 0 {
            return Err("peer closed before sending a request".into());
        }
        self.parts.incoming_tls.extend_from_slice(&chunk[..count]);
        Ok(())
    }

    fn step(&mut self) -> Result<Step> {
        self.write_out()?;
        let UnbufferedStatus { discard, state } = self
            .connection
            .process_tls_records(&mut self.parts.incoming_tls);
        let next = match state.map_err(|error| format!("TLS: {error}"))? {
            ConnectionState::ReadTraffic(record) => {
                if self.parts.plaintext.len() + record.payload().len() > MAX_LINE + 2 {
                    return Err("line too long".into());
                }
                self.parts.plaintext.extend_from_slice(record.payload());
                Step::Again
            }
            ConnectionState::ReadEarlyData(_) => {
                return Err("unexpected early data".into());
            }
            ConnectionState::EncodeTlsData(mut encoder) => {
                encode(&mut self.parts.outgoing_tls, |room| encoder.encode(room))?;
                Step::Again
            }
            ConnectionState::TransmitTlsData(transmit) => {
                write_out(&mut self.socket, &mut self.parts.outgoing_tls)?;
                self.socket
                    .flush()
                    .map_err(|error| format!("flush TLS: {error}"))?;
                transmit.done();
                Step::Again
            }
            ConnectionState::BlockedHandshake => {
                return Err("handshake became incomplete after routing".into());
            }
            ConnectionState::WriteTraffic(_) => Step::Writable,
            ConnectionState::PendingRevocation => {
                return Err("unexpected pending revocation query".into());
            }
            ConnectionState::PendingClientCertificateUrl => {
                return Err("unexpected pending certificate URL query".into());
            }
            ConnectionState::PeerClosed | ConnectionState::Closed => {
                return Err("peer closed before sending a complete request".into());
            }
            _ => return Err("unexpected unbuffered connection state".into()),
        };
        self.parts.incoming_tls.drain(..discard);
        Ok(next)
    }

    fn read_line(&mut self) -> Result<String> {
        if !self.parts.early_data.is_empty() {
            return Err("unexpected early data after routing".into());
        }
        loop {
            if let Some(end) = self.parts.plaintext.iter().position(|byte| *byte == b'\n') {
                if end > MAX_LINE {
                    return Err("line too long".into());
                }
                let mut line: Vec<u8> = self.parts.plaintext.drain(..=end).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return String::from_utf8(line).map_err(|_| "line is not UTF-8".into());
            }
            if self.parts.plaintext.len() > MAX_LINE {
                return Err("line too long".into());
            }
            match self.step()? {
                Step::Again => {}
                Step::Writable => self.read_in()?,
            }
        }
    }

    fn send(&mut self, plaintext: &[u8], meter: WriteMeter) -> Result<()> {
        loop {
            self.write_out()?;
            let UnbufferedStatus { state, .. } = self.connection.process_tls_records(&mut []);
            match state.map_err(|error| format!("TLS: {error}"))? {
                ConnectionState::WriteTraffic(mut writer) => {
                    let timing = meter.start(plaintext.len());
                    let mut record = vec![0_u8; plaintext.len() + 1024];
                    let count = match writer.encrypt(plaintext, &mut record) {
                        Ok(count) => count,
                        Err(EncryptError::InsufficientSize(InsufficientSizeError {
                            required_size,
                        })) => {
                            record.resize(required_size, 0);
                            writer
                                .encrypt(plaintext, &mut record)
                                .map_err(|error| format!("encrypt reply: {error:?}"))?
                        }
                        Err(error) => return Err(format!("encrypt reply: {error:?}")),
                    };
                    self.socket
                        .write_all(&record[..count])
                        .and_then(|()| self.socket.flush())
                        .map_err(|error| format!("write reply: {error}"))?;
                    if let Some(timing) = timing {
                        timing.done(plaintext.len());
                    }
                    return Ok(());
                }
                ConnectionState::EncodeTlsData(mut encoder) => {
                    encode(&mut self.parts.outgoing_tls, |room| encoder.encode(room))?;
                }
                ConnectionState::TransmitTlsData(transmit) => {
                    write_out(&mut self.socket, &mut self.parts.outgoing_tls)?;
                    self.socket
                        .flush()
                        .map_err(|error| format!("flush TLS: {error}"))?;
                    transmit.done();
                }
                _ => return Err("connection could not protect the reply".into()),
            }
        }
    }

    fn close(mut self) {
        loop {
            let UnbufferedStatus { state, .. } = self.connection.process_tls_records(&mut []);
            match state {
                Ok(ConnectionState::WriteTraffic(mut writer)) => {
                    let mut record = vec![0_u8; 256];
                    let count = match writer.queue_close_notify(&mut record) {
                        Ok(count) => count,
                        Err(EncryptError::InsufficientSize(InsufficientSizeError {
                            required_size,
                        })) => {
                            record.resize(required_size, 0);
                            match writer.queue_close_notify(&mut record) {
                                Ok(count) => count,
                                Err(_) => break,
                            }
                        }
                        Err(_) => break,
                    };
                    let _ = self.socket.write_all(&record[..count]);
                    let _ = self.socket.flush();
                    break;
                }
                Ok(ConnectionState::EncodeTlsData(mut encoder)) => {
                    if encode(&mut self.parts.outgoing_tls, |room| encoder.encode(room)).is_err() {
                        break;
                    }
                }
                Ok(ConnectionState::TransmitTlsData(transmit)) => {
                    if write_out(&mut self.socket, &mut self.parts.outgoing_tls).is_err() {
                        break;
                    }
                    let _ = self.socket.flush();
                    transmit.done();
                }
                _ => break,
            }
        }
        let _ = self.socket.shutdown(Shutdown::Write);
        let _ = self.socket.set_read_timeout(Some(DRAIN_TIMEOUT));
        let mut sink = [0_u8; 4096];
        while matches!(self.socket.read(&mut sink), Ok(count) if count > 0) {}
    }
}

fn write_out(socket: &mut TcpStream, outgoing_tls: &mut Vec<u8>) -> Result<()> {
    socket
        .write_all(outgoing_tls)
        .map_err(|error| format!("write TLS: {error}"))?;
    outgoing_tls.clear();
    Ok(())
}

fn encode(
    output: &mut Vec<u8>,
    mut encode_record: impl FnMut(&mut [u8]) -> std::result::Result<usize, EncodeError>,
) -> Result<()> {
    let start = output.len();
    output.resize(start + 5, 0);
    let count = match encode_record(&mut output[start..]) {
        Ok(count) => count,
        Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
            output.resize(start + required_size, 0);
            encode_record(&mut output[start..]).map_err(|error| format!("encode TLS: {error:?}"))?
        }
        Err(error) => return Err(format!("encode TLS: {error:?}")),
    };
    output.truncate(start + count);
    Ok(())
}

/// Runs one connection through `RoutedUnbuffered::new` before its handshake.
pub(super) fn server(options: &Options, send_half_rtt_data: bool) -> Result<()> {
    let versions = options.versions();
    if versions.len() != 1 || versions[0].version != browntls::version::TLS13.version {
        return Err("the routed half-RTT server needs TLS 1.3 alone".into());
    }
    if options.accept != 1 {
        return Err("the routed half-RTT server accepts exactly one connection".into());
    }
    if options.early_data {
        return Err("the routed half-RTT server does not accept early data".into());
    }

    let mut config = server_config(options, None)?;
    let config_mut =
        Arc::get_mut(&mut config).ok_or("server configuration is unexpectedly shared")?;
    config_mut.send_half_rtt_data = send_half_rtt_data;
    config_mut.enable_secret_extraction = false;

    routing::deactivate();
    if routing::is_active() {
        return Err("kernel routing remained active".into());
    }

    let listener = listen(options)?;
    let (socket, _) = listener
        .accept()
        .map_err(|error| format!("accept: {error}"))?;
    set_timeouts(&socket)?;
    let connection = UnbufferedServerConnection::new(config).map_err(|error| error.to_string())?;
    let routed = RoutedUnbuffered::new(connection, socket, UnbufferedParts::default())
        .map_err(|error| format!("route unbuffered connection: {error}"))?;
    if routed.place() != Place::Userspace {
        return Err("inactive routing placed the connection in the kernel".into());
    }
    let RoutedUnbuffered::Userspace(userspace) = routed else {
        return Err("inactive routing did not return the userspace connection".into());
    };
    if userspace.connection().is_handshaking() {
        return Err("routing returned before the handshake completed".into());
    }
    if userspace.kernel_refusal().is_some() {
        return Err("inactive routing unexpectedly probed the kernel".into());
    }

    let meter = userspace.write_meter();
    let (connection, socket, parts) = userspace.into_parts();
    let mut driver = Driver {
        connection,
        socket,
        parts,
    };
    let request = driver.read_line()?;
    let reply: String = request.chars().rev().collect();
    driver.send(format!("{reply}\n").as_bytes(), meter)?;

    let mut fields = vec![
        ("event", "connection".into()),
        ("role", "server".into()),
        ("index", Value::Num(0)),
        ("io", "routed-unbuffered".into()),
        ("place", "Userspace".into()),
        ("routing_active", Value::Bool(routing::is_active())),
        ("secret_extraction", Value::Bool(false)),
        ("send_half_rtt_data", Value::Bool(send_half_rtt_data)),
        (
            "handshake_complete",
            Value::Bool(!driver.connection.is_handshaking()),
        ),
    ];
    fields.extend(negotiated(&driver.connection));
    fields.extend([
        (
            "server_name",
            driver
                .connection
                .server_name()
                .unwrap_or("none")
                .to_owned()
                .into(),
        ),
        ("received", request.into()),
        ("sent", reply.into()),
    ]);
    emit(&fields);
    driver.close();
    Ok(())
}
