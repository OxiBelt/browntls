//! Opt-in authenticated DTLS relay retirement latency probe.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use browntls::crypto::hash::HashAlgorithm;
use browntls::crypto::native::ticketer::AeadTicketProducer;
use browntls::dtls::{self, UdpClient};
use browntls::ech::split::dtls::{BackendRelay, BackendTunnelServerConfig};
use browntls::pki_types::{DnsName, ServerName};
use browntls::psk::ExternalPsk;
use browntls::ticketer::TicketRotator;
use browntls::{ClientConfig, RootCertStore};

use crate::Result;
use crate::output::{Value, emit};

const ATTACKERS: usize = 64;
const ALPN: &[u8] = b"browntls-ech-dtls-tunnel/1";
const NAME: &str = "relay.test";
const IDENTITY: &[u8] = b"relay-starvation-test";
const TIMEOUT: Duration = Duration::from_secs(8);

// The container process owns every thread and socket. A failed check exits
// that process; successful runs also join the relay and echo helper.
pub(crate) fn run(args: &[String]) -> Result<()> {
    let mode = match args {
        [mode] if mode == "blocking" || mode == "tokio" => mode.as_str(),
        _ => return Err("expected blocking or tokio".into()),
    };
    probe(mode).map_err(|error| format!("relay probe: {error}"))
}

fn probe(mode: &str) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let provider = Arc::new(browntls::crypto::native::default_provider());
    let mut key = vec![0; 32];
    provider.secure_random.fill(&mut key)?;
    let name = DnsName::try_from(NAME.to_owned())?;
    let cookies = Arc::new(TicketRotator::new(3600, || {
        Ok(Box::new(AeadTicketProducer::new()?))
    })?);
    let server = BackendTunnelServerConfig::with_psks(
        provider.clone(),
        name.clone(),
        vec![(IDENTITY.to_vec(), key.clone())],
        cookies,
    )?;
    let echo = UdpSocket::bind("127.0.0.1:0")?;
    echo.set_read_timeout(Some(Duration::from_millis(20)))?;
    let target = echo.local_addr()?;
    let outer = UdpSocket::bind("127.0.0.1:0")?;
    let address = outer.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let echo_stop = stop.clone();
    let echo_thread = thread::spawn(move || -> std::io::Result<()> {
        let mut buffer = [0; 1500];
        while !echo_stop.load(Ordering::Acquire) {
            match echo.recv_from(&mut buffer) {
                Ok((len, peer)) => {
                    echo.send_to(&buffer[..len], peer)?;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    });
    let relay_stop = stop.clone();
    let is_tokio = mode == "tokio";
    let relay = thread::spawn(move || -> std::io::Result<()> {
        if is_tokio {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async move {
                outer.set_nonblocking(true)?;
                let outer = tokio::net::UdpSocket::from_std(outer)?;
                let relay =
                    browntls::tokio::ech_split::dtls::BackendRelay::new(&server, outer, target)?;
                relay
                    .run(async move {
                        while !relay_stop.load(Ordering::Acquire) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
            })
        } else {
            BackendRelay::new(&server, outer, target)?.run(&relay_stop)
        }
    });
    let config = |secret: Vec<u8>| -> std::result::Result<Arc<ClientConfig>, browntls::Error> {
        let psk = ExternalPsk::new(IDENTITY.to_vec(), secret, HashAlgorithm::SHA256)?
            .with_server_name(name.clone())
            .with_alpn_protocol(ALPN.to_vec());
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_tls13_only()?
            .with_root_certificates(Arc::new(RootCertStore::empty()))
            .with_no_client_auth();
        config.external_psks = vec![Arc::new(psk)];
        config.require_external_psk = true;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.resumption = browntls::client::Resumption::disabled();
        Ok(Arc::new(config))
    };
    let mut wrong_key = key.clone();
    wrong_key[0] ^= 1;
    let mut wrong = client(config(wrong_key)?, address)?;
    let outcome = match wrong.complete_handshake() {
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => "tls_rejection",
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => "handshake_timeout",
        Err(_) => return Err("wrong-PSK control failed with an unexpected socket error".into()),
        Ok(()) => return Err("wrong PSK was accepted".into()),
    };
    emit(&[
        ("event", "wrong_psk_rejected".into()),
        ("mode", mode.into()),
        ("outcome", outcome.into()),
    ]);
    let config = config(key)?;
    let mut victim = client(config.clone(), address)?;
    authenticate(&mut victim)?;
    let mut attackers = Vec::with_capacity(ATTACKERS);
    for index in 0..ATTACKERS {
        let mut attacker = client(config.clone(), address)?;
        authenticate(&mut attacker)?;
        exchange(&mut attacker, index as u64, b"warm")?;
        attackers.push(attacker);
    }
    let baseline = exchange(&mut victim, 100, b"baseline")?;
    // Seal first so the burst contains only UDP sends, with no scheduling
    // waits between peers. The records authenticate but framing rejects [0].
    let mut records = Vec::with_capacity(ATTACKERS);
    for attacker in &mut attackers {
        let mut wire = Vec::new();
        attacker.connection_mut().send(&[0], &mut wire)?;
        records.push(wire);
    }
    for (attacker, wire) in attackers.iter().zip(&records) {
        attacker.socket().send(wire)?;
    }
    let burst = exchange(&mut victim, 101, b"burst")?;
    thread::sleep(Duration::from_millis(150));
    let recovery = exchange(&mut victim, 102, b"recovery")?;
    let live = !relay.is_finished();
    emit(&[
        ("event", "probe_complete".into()),
        ("mode", mode.into()),
        ("attackers", Value::Num(ATTACKERS)),
        ("authenticated_sessions", Value::Num(ATTACKERS + 1)),
        ("malformed_records_sent", Value::Num(records.len())),
        ("baseline_us", Value::Num(baseline.as_micros() as usize)),
        ("burst_us", Value::Num(burst.as_micros() as usize)),
        ("recovery_us", Value::Num(recovery.as_micros() as usize)),
        ("relay_live", Value::Bool(live)),
    ]);
    stop.store(true, Ordering::Release);
    relay.join().map_err(|_| "relay panicked")??;
    echo_thread.join().map_err(|_| "echo helper panicked")??;
    if baseline > Duration::from_millis(100)
        || burst > Duration::from_millis(500)
        || recovery > Duration::from_millis(100)
        || !live
    {
        return Err("latency or liveness contract failed; see raw metrics".into());
    }
    Ok(())
}

fn client(config: Arc<ClientConfig>, address: SocketAddr) -> std::io::Result<UdpClient> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect(address)?;
    let conn = dtls::ClientConnection::new(
        config,
        ServerName::try_from(NAME).map_err(std::io::Error::other)?,
    )
    .map_err(std::io::Error::other)?;
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(TIMEOUT));
    Ok(client)
}

fn authenticate(client: &mut UdpClient) -> std::io::Result<()> {
    client.complete_handshake()?;
    if client.connection().alpn_protocol() != Some(ALPN)
        || client.connection().protocol_version() != Some(browntls::ProtocolVersion::DTLSv1_3)
    {
        return Err(std::io::Error::other("tunnel negotiation mismatch"));
    }
    Ok(())
}

fn exchange(client: &mut UdpClient, id: u64, payload: &[u8]) -> std::io::Result<Duration> {
    let mut frame = vec![1];
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(payload);
    let start = Instant::now();
    client.send(&frame)?;
    let mut reply = [0; 1500];
    let len = client.recv(&mut reply)?;
    if len != 13 + payload.len()
        || reply[0] != 1
        || reply[9..11] != (payload.len() as u16).to_be_bytes()
        || reply[11..13] != [0, 0]
        || &reply[13..len] != payload
    {
        return Err(std::io::Error::other("framed echo mismatch"));
    }
    Ok(start.elapsed())
}
