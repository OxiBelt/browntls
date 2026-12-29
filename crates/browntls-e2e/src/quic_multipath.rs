//! Tokio QUIC-TLS packet protection probe for two Kubernetes UDP Services.
//!
//! A TCP control stream carries ordered, level-tagged CRYPTO bytes and
//! handshake confirmation. Each UDP socket represents one test path.
//! The test supplies fixed transport parameters, headers and key phases.
//! It does not implement a QUIC transport.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use browntls::crypto::native;
use browntls::pki_types::pem::PemObject;
use browntls::pki_types::{PrivateKeyDer, ServerName};
use browntls::quic::{Install, Level, OneRttPacketKeys, PathMode, Version};
use browntls::tokio::quic::{Acceptor, Connector, CryptoIo, Session};
use browntls::{ClientConfig, Error, ServerConfig, version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::options::{certs, roots};
use super::output::{Value, emit};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// RFC 10069 §2.1, initial_max_path_id = 1 in both directions.
const PARAMETERS: &[u8] = &[0x3e, 1, 1];
const ALPN: &[u8] = b"browntls-quic-probe";
const REQUEST: &[u8] = b"multipath request";
const REPLY: &[u8] = b"multipath response";

#[derive(Default)]
struct FrameWriter {
    header_sent: usize,
    remaining: usize,
}

impl FrameWriter {
    fn poll_frame(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
        level: Level,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.remaining == 0 {
            self.remaining = data.len().min(255);
            self.header_sent = 0;
        }
        // Pending is allowed while framing, before any CRYPTO bytes
        // have been accepted. Report each payload prefix immediately.
        let header = [level_id(level), self.remaining as u8];
        while self.header_sent < header.len() {
            let n = ready!(Pin::new(&mut *stream).poll_write(cx, &header[self.header_sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.header_sent += n;
        }
        let n = ready!(Pin::new(stream).poll_write(cx, &data[..self.remaining]))?;
        self.remaining -= n;
        Poll::Ready(Ok(n))
    }
}

struct Control {
    stream: TcpStream,
    header: [u8; 2],
    read: usize,
    writer: FrameWriter,
    keys: Option<Install>,
}

impl Control {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            header: [0; 2],
            read: 0,
            writer: FrameWriter::default(),
            keys: None,
        }
    }
}

fn level_id(level: Level) -> u8 {
    match level {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::OneRtt => 2,
    }
}

impl CryptoIo for Control {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        while self.read < 2 {
            let mut buf = ReadBuf::new(&mut self.header[self.read..]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Ok(0));
            }
            self.read += buf.filled().len();
        }
        if self.header[0] != level_id(level) || self.header[1] == 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        let count = out.len().min(usize::from(self.header[1]));
        let mut buf = ReadBuf::new(&mut out[..count]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
        let n = buf.filled().len();
        self.header[1] -= n as u8;
        if self.header[1] == 0 {
            self.read = 0;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer.poll_frame(&mut self.stream, cx, level, data)
    }

    fn selected_version(&self) -> Version {
        Version::V1
    }

    fn poll_validate_parameters(
        &mut self,
        _: &mut Context<'_>,
        params: &[u8],
    ) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(params == PARAMETERS))
    }

    fn poll_ready_keys(&mut self, _: &mut Context<'_>, _: &Install) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn install_keys(&mut self, keys: Install) {
        if matches!(keys, Install::OneRtt { .. }) {
            self.keys = Some(keys);
        }
    }
}

// The probe agrees on this unprotected short header for each datagram.
// One-byte destination CID per path, one-byte packet number. The packet
// number advances on each path at the single coordinated key update.
fn header(path: u32, phase: u8) -> [u8; 3] {
    [0x40 | (phase << 2), path as u8 + 1, phase]
}

fn seal(keys: &OneRttPacketKeys<'_>, path: u32, phase: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut body = payload.to_vec();
    let tag =
        keys.encrypt_in_place_for_path(path, phase.into(), &header(path, phase), &mut body)?;
    body.extend_from_slice(tag.as_ref());
    Ok(body)
}

fn verify(
    keys: &OneRttPacketKeys<'_>,
    path: u32,
    phase: u8,
    packet: &mut [u8],
    expected: &[u8],
) -> Result<()> {
    let aad = header(path, phase);
    // Change only the path argument. Keep the authenticated header intact.
    let mut copy = packet.to_vec();
    let wrong = keys.decrypt_in_place_for_path(path ^ 1, phase.into(), &aad, &mut copy);
    if !matches!(wrong, Err(Error::DecryptError)) {
        return Err("expected wrong-path authentication failure".into());
    }
    if keys.decrypt_in_place_for_path(path, phase.into(), &aad, packet)? != expected {
        return Err("unexpected probe payload".into());
    }
    Ok(())
}

async fn exchange(
    keys: OneRttPacketKeys<'_>,
    routes: &[UdpSocket; 2],
    client: bool,
    phase: u8,
) -> Result<()> {
    for (index, socket) in routes.iter().enumerate() {
        let path = index as u32;
        let mut packet = [0; 256];
        if client {
            socket.send(&seal(&keys, path, phase, REQUEST)?).await?;
            let n = socket.recv(&mut packet).await?;
            verify(&keys, path, phase, &mut packet[..n], REPLY)?;
        } else {
            let (n, peer) = socket.recv_from(&mut packet).await?;
            verify(&keys, path, phase, &mut packet[..n], REQUEST)?;
            socket
                .send_to(&seal(&keys, path, phase, REPLY)?, peer)
                .await?;
        }
        emit(&[
            ("event", "path_checked".into()),
            ("path", Value::Num(index)),
            ("phase", Value::Num(usize::from(phase))),
            ("wrong_path_rejected", Value::Bool(true)),
        ]);
    }
    Ok(())
}

async fn exercise(
    mut session: Session<Control>,
    routes: [UdpSocket; 2],
    client: bool,
) -> Result<()> {
    session.handshake().await?;
    if session.selected_suite_supports_multipath() != Some(true)
        || session.connection().fresh_quic_transport_parameters() != Some(PARAMETERS)
        || session.connection().alpn_protocol() != Some(ALPN)
    {
        return Err("unexpected multipath handshake".into());
    }
    // Tickets are disabled. A single control byte from the server
    // confirms it processed the client Finished before UDP traffic.
    let io = session.io_mut();
    if client {
        if io.stream.read_u8().await? != 1 {
            return Err("missing server confirmation".into());
        }
    } else {
        io.stream.write_u8(1).await?;
    }
    let install = io.keys.take().ok_or("missing 1-RTT keys")?;
    let first = install
        .one_rtt_packet_keys(PathMode::Multipath)
        .ok_or("wrong level")?;
    exchange(first, &routes, client, 0).await?;
    let Install::OneRtt {
        next: Some(mut next),
        ..
    } = install
    else {
        return Err("missing key update secrets".into());
    };
    let updated = next.next_packet_keys();
    exchange(
        updated.one_rtt_packet_keys(PathMode::Multipath),
        &routes,
        client,
        1,
    )
    .await?;
    emit(&[
        ("event", "probe_complete".into()),
        ("role", if client { "client" } else { "server" }.into()),
    ]);
    Ok(())
}

async fn probe(args: &[String]) -> Result<()> {
    let provider = Arc::new(native::default_provider());
    match args {
        [role, cert, key] if role == "server" => {
            let key =
                PrivateKeyDer::from_pem_file(key).map_err(|err| format!("server key: {err:?}"))?;
            let mut config = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(certs(cert)?, key)?;
            config.alpn_protocols = vec![ALPN.to_vec()];
            config.send_tls13_tickets = 0;
            let server = Acceptor::new(Arc::new(config));
            if !server.supports_quic_multipath() {
                return Err("server lacks multipath support".into());
            }
            let listener = TcpListener::bind("0.0.0.0:4433").await?;
            let routes = [
                UdpSocket::bind("0.0.0.0:4434").await?,
                UdpSocket::bind("0.0.0.0:4435").await?,
            ];
            emit(&[("event", "listening".into())]);
            let (stream, _) = listener.accept().await?;
            let session = server.accept(Version::V1, PARAMETERS.to_vec(), Control::new(stream))?;
            exercise(session, routes, false).await
        }
        [role, ca, name, control, path0, path1] if role == "client" => {
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&version::TLS13])?
                .with_root_certificates(roots(ca)?)
                .with_no_client_auth();
            config.alpn_protocols = vec![ALPN.to_vec()];
            let client = Connector::new(Arc::new(config));
            if !client.supports_quic_multipath() {
                return Err("client lacks multipath support".into());
            }
            let stream = TcpStream::connect(control.parse::<SocketAddr>()?).await?;
            let routes = [
                UdpSocket::bind("0.0.0.0:0").await?,
                UdpSocket::bind("0.0.0.0:0").await?,
            ];
            routes[0].connect(path0.parse::<SocketAddr>()?).await?;
            routes[1].connect(path1.parse::<SocketAddr>()?).await?;
            let session = client.connect(
                ServerName::try_from(name.to_owned())?,
                Version::V1,
                PARAMETERS.to_vec(),
                Control::new(stream),
            )?;
            exercise(session, routes, true).await
        }
        _ => Err("expected server CERT KEY or client CA NAME CONTROL PATH0 PATH1".into()),
    }
}

pub(super) fn run(args: &[String]) -> super::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(90), probe(args))
            .await
            .map_err(|_| "QUIC route probe timeout".to_string())?
            .map_err(|e| e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    #[test]
    fn partial_payload_is_committed_before_pending() {
        let mut writer = FrameWriter::default();
        let (mut tx, mut rx) = tokio::io::duplex(3);
        let mut cx = Context::from_waker(Waker::noop());
        let mut bytes = [0; 3];
        for (payload, count, expected) in [
            (&b"abcd"[..], 1, &[0, 4, b'a'][..]),
            (&b"bcd"[..], 3, &b"bcd"[..]),
        ] {
            let written = writer.poll_frame(&mut tx, &mut cx, Level::Initial, payload);
            assert!(matches!(written, Poll::Ready(Ok(n)) if n == count));
            if payload.len() == 4 {
                assert!(
                    writer
                        .poll_frame(&mut tx, &mut cx, Level::Initial, b"bcd")
                        .is_pending()
                );
            }
            let mut buf = ReadBuf::new(&mut bytes);
            assert!(matches!(
                Pin::new(&mut rx).poll_read(&mut cx, &mut buf),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(buf.filled(), expected);
        }
    }
}
