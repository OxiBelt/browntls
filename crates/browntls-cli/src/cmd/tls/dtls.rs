//! DTLS (RFC 9147 for 1.3, RFC 6347 for 1.2) for `connect --dtls` and
//! `serve --dtls`, over `browntls::tokio::dtls`: the same configurations
//! as TLS, with each read of standard input sent as one datagram and each
//! datagram received written out whole.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use browntls::crypto::native::ticketer::AeadTicketProducer;
use browntls::dtls::Versions;
use browntls::pki_types::ServerName;
use browntls::ticketer::TicketRotator;
use browntls::tokio::dtls::{Recv, ServerEvent, UdpClient, UdpServer};
use browntls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::serve::{Reply, ech_note, summary};
use super::session::{Exporter, SessionOutcome};
use super::{CLOSE_TIMEOUT, handshake_error};
use crate::error::{Error, Result};

/// The largest datagram read from or written to standard input and output.
const MAX_DATAGRAM: usize = 65_535;

/// Data sent per datagram when the connection sets no limit.
const DEFAULT_CHUNK: usize = 1_000;

/// The DTLS versions of the TLS versions chosen (DTLS 1.3 by default).
pub(super) fn versions(tls12: bool, tls13: bool) -> Versions {
    match (tls12, tls13) {
        (true, true) => Versions::V1_2And1_3,
        (true, false) => Versions::V1_2,
        _ => Versions::V1_3,
    }
}

/// Connects a DTLS client to `host:port` and completes its handshake within
/// `limit`.
pub(super) async fn connect(
    host: &str,
    port: u16,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    versions: Versions,
    limit: Duration,
) -> Result<UdpClient> {
    let handshake = async {
        let addr = tokio::net::lookup_host((host, port))
            .await
            .ok()
            .and_then(|mut addrs| addrs.next())
            .ok_or_else(|| Error::new(format!("cannot resolve {host}")))?;
        let local: SocketAddr = if addr.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let socket = UdpSocket::bind(local).await?;
        socket
            .connect(addr)
            .await
            .map_err(|e| Error::new(format!("cannot reach {addr}: {e}")))?;
        let mut client = UdpClient::new_with_versions(config, name, socket, versions)
            .map_err(|e| Error::new(format!("cannot start DTLS: {e}")))?;
        client
            .complete_handshake()
            .await
            .map_err(|e| handshake_error(&e))?;
        Ok(client)
    };
    tokio::time::timeout(limit, handshake)
        .await
        .map_err(|_| Error::new(format!("no handshake within {} s", limit.as_secs())))?
}

/// Derives keying material and sends a KeyUpdate on the client, as asked.
pub(super) async fn client_outcome(
    client: &mut UdpClient,
    exporter: Option<&Exporter>,
    key_update: bool,
) -> Result<SessionOutcome> {
    let mut outcome = SessionOutcome::default();
    if key_update {
        client
            .refresh_traffic_keys()
            .await
            .map_err(|e| Error::new(format!("cannot send a KeyUpdate: {e}")))?;
        outcome.key_update_sent = true;
    }
    if let Some(exporter) = exporter {
        let (length, label, context) = exporter.parts();
        outcome.exported = Some(
            client
                .connection()
                .export_keying_material(vec![0u8; length], label, context)
                .map_err(|e| Error::new(format!("cannot export keying material: {e}")))?,
        );
    }
    Ok(outcome)
}

/// Sends standard input as datagrams and writes the server's datagrams to
/// standard output, until the server closes or, after the end of standard
/// input, has been quiet for `linger`.
pub(super) async fn pump_client(mut client: UdpClient, linger: Duration) -> Result<()> {
    let chunk = client
        .connection()
        .max_application_data()
        .unwrap_or(DEFAULT_CHUNK)
        .clamp(1, MAX_DATAGRAM);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut input = vec![0u8; chunk];
    let mut output = vec![0u8; MAX_DATAGRAM];
    let mut closed = false;
    while !closed {
        tokio::select! {
            read = stdin.read(&mut input) => {
                let n = read?;
                if n == 0 {
                    break;
                }
                client.send(&input[..n]).await.map_err(|e| {
                    Error::new(format!("cannot send: {e}"))
                })?;
            }
            received = client.recv(&mut output) => {
                closed = write_received(received, &output, &mut stdout).await?;
            }
        }
    }
    // Standard input ended: wait for the server's last datagrams.
    while !closed {
        match tokio::time::timeout(linger, client.recv(&mut output)).await {
            Ok(received) => closed = write_received(received, &output, &mut stdout).await?,
            Err(_) => break,
        }
    }
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, client.close()).await;
    Ok(())
}

/// Writes a received datagram to `stdout`; returns whether the server
/// closed instead.
async fn write_received(
    received: std::io::Result<Recv>,
    output: &[u8],
    stdout: &mut tokio::io::Stdout,
) -> Result<bool> {
    match received.map_err(|e| Error::new(format!("connection failed: {e}")))? {
        Recv::Data(n) => {
            stdout.write_all(&output[..n]).await?;
            stdout.flush().await?;
            Ok(false)
        }
        Recv::Closed => Ok(true),
    }
}

/// What `serve --dtls` does with each session.
pub(super) struct DtlsServer {
    pub(super) listen: SocketAddr,
    pub(super) versions: Versions,
    pub(super) reply: Reply,
    pub(super) once: bool,
    pub(super) max_sessions: usize,
    pub(super) handshake_timeout: Duration,
    pub(super) idle_timeout: Duration,
    pub(super) exporter: Option<Exporter>,
    pub(super) key_update: bool,
    pub(super) ech: bool,
}

/// How often idle associations are looked for.
const TICK: Duration = Duration::from_secs(1);

impl DtlsServer {
    /// Serves DTLS on the listening address with `config` (which gets a
    /// cookie key for the HelloRetryRequest address check), one event at
    /// a time for every association.
    pub(super) async fn run(self, mut config: ServerConfig) -> Result<()> {
        if self.reply == Reply::Http {
            return Err(Error::new("--reply http needs TLS, not --dtls"));
        }
        let cookies = TicketRotator::new(3600, || Ok(Box::new(AeadTicketProducer::new()?)))
            .map_err(|e| Error::new(format!("cannot make a cookie key: {e}")))?;
        config.hello_retry_cookies = Some(Arc::new(cookies));
        let socket = UdpSocket::bind(self.listen)
            .await
            .map_err(|e| Error::new(format!("cannot listen on {}: {e}", self.listen)))?;
        let local = socket.local_addr()?;
        let mut server = UdpServer::new_with_versions(Arc::new(config), socket, self.versions)
            .map_err(|e| Error::new(format!("cannot start DTLS: {e}")))?;
        server.set_max_peers(if self.once { 1 } else { self.max_sessions });
        server.set_handshake_timeout(self.handshake_timeout);
        eprintln!("listening on {local} (DTLS)");
        let mut last_seen: HashMap<SocketAddr, Instant> = HashMap::new();
        let mut stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut input = vec![0u8; DEFAULT_CHUNK];
        // The client of `--reply stdio` (with `--once`), once connected.
        let mut stdio_peer: Option<SocketAddr> = None;
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let event = tokio::select! {
                event = server.next_event() => {
                    event.map_err(|e| Error::new(format!("DTLS server failed: {e}")))?
                }
                _ = tick.tick() => {
                    self.close_idle(&mut server, &mut last_seen).await?;
                    continue;
                }
                read = stdin.read(&mut input), if stdio_peer.is_some() => {
                    let peer = stdio_peer.unwrap_or(local);
                    let n = read?;
                    if n == 0 {
                        // The end of standard input closes the session.
                        let _ = server.close(peer).await;
                        return Ok(());
                    }
                    server
                        .send_to(&input[..n], peer)
                        .await
                        .map_err(|e| Error::new(format!("{peer}: cannot send: {e}")))?;
                    continue;
                }
            };
            match event {
                ServerEvent::Connected(peer) => {
                    if let Err(e) = self.connected(&mut server, peer).await {
                        eprintln!("{peer}: {e}");
                        let _ = server.close(peer).await;
                        if self.once {
                            return Err(e);
                        }
                        continue;
                    }
                    last_seen.insert(peer, Instant::now());
                    if self.reply == Reply::Stdio {
                        stdio_peer = Some(peer);
                    }
                }
                ServerEvent::Received(peer, data) => {
                    last_seen.insert(peer, Instant::now());
                    if self.reply == Reply::Stdio {
                        stdout.write_all(&data).await?;
                        stdout.flush().await?;
                    } else if let Err(e) = server.send_to(&data, peer).await {
                        eprintln!("{peer}: cannot send: {e}");
                    }
                }
                ServerEvent::Closed(peer) => {
                    last_seen.remove(&peer);
                    let _ = server.close(peer).await;
                    if self.once {
                        return Ok(());
                    }
                }
                ServerEvent::Failed(peer, e) => {
                    last_seen.remove(&peer);
                    eprintln!("{peer}: connection failed: {e}");
                    if self.once {
                        return Err(failure(e));
                    }
                }
                ServerEvent::PeerAddressChanged(peer, now) => {
                    eprintln!("{peer}: now at {now}");
                }
                _ => {}
            }
        }
    }

    /// Closes the echo associations idle for longer than the idle timeout.
    async fn close_idle(
        &self,
        server: &mut UdpServer,
        last_seen: &mut HashMap<SocketAddr, Instant>,
    ) -> Result<()> {
        if self.reply != Reply::Echo {
            return Ok(());
        }
        let idle: Vec<SocketAddr> = last_seen
            .iter()
            .filter(|(_, seen)| seen.elapsed() > self.idle_timeout)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in idle {
            last_seen.remove(&peer);
            eprintln!("{peer}: connection idle for too long");
            let _ = server.close(peer).await;
            if self.once {
                return Err(Error::new("connection idle for too long"));
            }
        }
        Ok(())
    }

    /// Sends the KeyUpdate, derives the keying material and logs the
    /// session of a newly connected peer.
    async fn connected(&self, server: &mut UdpServer, peer: SocketAddr) -> Result<()> {
        let mut outcome = SessionOutcome::default();
        if self.key_update {
            server
                .refresh_traffic_keys(peer)
                .await
                .map_err(|e| Error::new(format!("cannot send a KeyUpdate: {e}")))?;
            outcome.key_update_sent = true;
        }
        let conn = server
            .connection(peer)
            .ok_or_else(|| Error::new("the session ended at once"))?;
        if let Some(exporter) = &self.exporter {
            let (length, label, context) = exporter.parts();
            outcome.exported = Some(
                conn.export_keying_material(vec![0u8; length], label, context)
                    .map_err(|e| Error::new(format!("cannot export keying material: {e}")))?,
            );
        }
        let mut line = format!("{peer}: {}", summary(conn));
        if self.ech {
            line.push_str(&ech_note(conn.ech_status(), conn.server_name()));
        }
        eprintln!("{line}{}", outcome.summary());
        Ok(())
    }
}

/// The error of a failed association: a refused certificate or key is a
/// negative check (status 1).
fn failure(e: browntls::Error) -> Error {
    match e {
        browntls::Error::InvalidCertificate(_) => Error::negative(format!("handshake failed: {e}")),
        e => Error::new(format!("connection failed: {e}")),
    }
}
