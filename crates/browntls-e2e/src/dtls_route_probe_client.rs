//! Isolated, opt-in DTLS split routed-CID race probe.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use browntls::ClientConfig;
use browntls::crypto::native::ticketer::AeadTicketProducer;
use browntls::dtls::{self, ServerEvent, UdpClient, UdpServer};
use browntls::ech::EchStatus;
use browntls::pki_types::ServerName;
use browntls::server::NoServerSessionStorage;
use browntls::ticketer::TicketRotator;

use crate::output::emit;
use crate::{Options, Result, Value, read_file, required, roots};

const TIMEOUT: Duration = Duration::from_secs(25);
const POLL: Duration = Duration::from_millis(50);

pub(crate) fn run(args: &[String]) -> Result<()> {
    let (role, rest) = args.split_first().ok_or("expected server or client")?;
    match role.as_str() {
        "server" => server(&Options::parse(rest, "dtls-server")?),
        "client" => {
            let mut control = None;
            let mut forged_cid = None;
            let mut expect_final = None;
            let mut filtered = Vec::new();
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--control" => {
                        control = Some(it.next().ok_or("--control requires an address")?.clone())
                    }
                    "--forged-cid" => {
                        forged_cid = Some(it.next().ok_or("--forged-cid requires a mode")?.clone())
                    }
                    "--expect-final" => {
                        expect_final =
                            Some(it.next().ok_or("--expect-final requires a mode")?.clone())
                    }
                    _ => filtered.push(arg.clone()),
                }
            }
            client(
                &Options::parse(&filtered, "dtls-client")?,
                control.as_deref().ok_or("--control is required")?,
                forged_cid.as_deref().ok_or("--forged-cid is required")?,
                expect_final
                    .as_deref()
                    .ok_or("--expect-final is required")?,
            )
        }
        _ => Err("expected server or client".into()),
    }
}

fn resolve(address: &str) -> Result<SocketAddr> {
    address
        .to_socket_addrs()
        .map_err(|error| error.to_string())?
        .next()
        .ok_or_else(|| format!("no address for {address}"))
}

fn server(options: &Options) -> Result<()> {
    if !options.ech_backend || options.async_io || options.key_log {
        return Err(
            "probe server requires --ech-backend and blocking I/O without key logging".into(),
        );
    }
    let key_file = required(
        options.dtls_cid_routing_key.as_ref(),
        "--dtls-cid-routing-key",
    )?;
    let listen = required(options.listen.as_ref(), "--listen")?;
    let mut config = crate::server_config(options, None)?;
    let owned = Arc::get_mut(&mut config).ok_or("expected owned server config")?;
    owned.ech_backend = true;
    owned.hello_retry_cookies = Some(Arc::new(
        TicketRotator::new(6 * 60 * 60, || Ok(Box::new(AeadTicketProducer::new()?)))
            .map_err(|error| error.to_string())?,
    ));
    owned.send_tls13_tickets = 0;
    owned.session_storage = Arc::new(NoServerSessionStorage {});
    let socket = UdpSocket::bind(listen).map_err(|error| error.to_string())?;
    let policy = dtls::ConnectionIdPolicy::new(dtls::ConnectionIdRoutingKey::CID_LEN, true)
        .map_err(|error| error.to_string())?;
    let settings = dtls::Settings::default()
        .with_versions(dtls::Versions::V1_3)
        .with_return_routability_checks(policy);
    let mut server = UdpServer::new_with_settings(config, socket, settings)
        .map_err(|error| error.to_string())?;
    let provider = options.provider();
    let key = dtls::ConnectionIdRoutingKey::new(&read_file(key_file)?, &provider)
        .map_err(|error| error.to_string())?;
    server
        .set_connection_id_routing(key)
        .map_err(|error| error.to_string())?;
    emit(&[
        ("event", "listening".into()),
        ("role", "probe-server".into()),
    ]);
    loop {
        match server.next_event().map_err(|error| error.to_string())? {
            ServerEvent::Received(peer, data) => {
                if data.len() > 1200 {
                    return Err("oversized probe request".into());
                }
                let reply: Vec<u8> = data.iter().rev().copied().collect();
                server
                    .send_to(&reply, peer)
                    .map_err(|error| error.to_string())?;
                emit(&[("event", "reply".into()), ("peer", peer.to_string().into())]);
            }
            ServerEvent::Failed(_, error) => return Err(error.to_string()),
            _ => {}
        }
    }
}

fn control(address: &str, command: &str) -> Result<String> {
    let mut stream =
        TcpStream::connect(address).map_err(|error| format!("control connect: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|error| error.to_string())?;
    stream
        .write_all(command.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .map_err(|error| error.to_string())?;
    if reply.starts_with("invalid") {
        return Err(format!("control rejected {command}"));
    }
    Ok(reply)
}

fn connected(peer: SocketAddr) -> Result<UdpSocket> {
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|error| error.to_string())?;
    socket.connect(peer).map_err(|error| error.to_string())?;
    Ok(socket)
}

fn exchange(client: &mut UdpClient, message: &[u8]) -> Result<()> {
    exchange_with_timeout(client, message, TIMEOUT)
}

fn exchange_with_timeout(client: &mut UdpClient, message: &[u8], timeout: Duration) -> Result<()> {
    let expected: Vec<u8> = message.iter().rev().copied().collect();
    let deadline = Instant::now() + timeout;
    client.set_read_timeout(Some(Duration::from_millis(250)));
    let mut reply = [0u8; 1200];
    loop {
        client.send(message).map_err(|error| error.to_string())?;
        match client.recv(&mut reply) {
            Ok(len) if reply[..len] == expected => return Ok(()),
            Ok(0) => return Err("server closed probe connection".into()),
            Ok(_) => return Err("unexpected probe reply".into()),
            Err(error)
                if error.kind() == std::io::ErrorKind::TimedOut && Instant::now() < deadline => {}
            Err(error) => return Err(format!("probe reply: {error}")),
        }
    }
}

fn new_client(
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    peer: SocketAddr,
) -> Result<UdpClient> {
    let policy = dtls::ConnectionIdPolicy::new(8, true).map_err(|error| error.to_string())?;
    let settings = dtls::Settings::default()
        .with_versions(dtls::Versions::V1_3)
        .with_return_routability_checks(policy);
    let conn = dtls::ClientConnection::new_with_settings(config, name, settings)
        .map_err(|error| error.to_string())?;
    let mut client = UdpClient::from_connection(conn, connected(peer)?);
    client.set_read_timeout(Some(TIMEOUT));
    client
        .complete_handshake()
        .map_err(|error| format!("handshake: {error}"))?;
    if client.connection().ech_status() != EchStatus::Accepted
        || !client.connection().return_routability_checks_negotiated()
        || client.connection().outbound_connection_id().is_none()
        || client.connection().local_connection_ids().next().is_none()
    {
        return Err("ECH, RRC and bidirectional CIDs are required".into());
    }
    Ok(client)
}

fn wait_paused(control_address: &str, peer: SocketAddr) -> Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if control(control_address, "status")? == format!("paused {peer}\n") {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("front did not pause migrated datagram".into());
        }
        std::thread::sleep(POLL);
    }
}

fn counters(control_address: &str) -> Result<(usize, usize)> {
    let reply = control(control_address, "counters")?;
    let parts: Vec<_> = reply.split_ascii_whitespace().collect();
    match parts.as_slice() {
        ["opened", opened, "rejected", rejected] => Ok((
            opened.parse().map_err(|_| "invalid opened counter")?,
            rejected.parse().map_err(|_| "invalid rejected counter")?,
        )),
        _ => Err("invalid front counters reply".into()),
    }
}

fn wait_opened(control_address: &str, count: usize) -> Result<(usize, usize)> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let observed = counters(control_address)?;
        if observed.0 >= count {
            return Ok(observed);
        }
        if Instant::now() >= deadline {
            return Err(format!("front did not open path {count}"));
        }
        std::thread::sleep(POLL);
    }
}

fn client(
    options: &Options,
    control_address: &str,
    forged_cid: &str,
    expect_final: &str,
) -> Result<()> {
    if !matches!(forged_cid, "old-a" | "mutated") || !matches!(expect_final, "blocked" | "success")
    {
        return Err(
            "expected --forged-cid old-a|mutated and --expect-final blocked|success".into(),
        );
    }
    if options.key_log || options.async_io || options.ech_config_list.is_none() {
        return Err(
            "probe client requires --ech-config-list and blocking I/O without key logging".into(),
        );
    }
    let peer = resolve(required(options.connect.as_ref(), "--connect")?)?;
    let name =
        ServerName::try_from(required(options.server_name.as_ref(), "--server-name")?.to_owned())
            .map_err(|error| error.to_string())?;
    let ca = required(options.ca.as_ref(), "--ca")?;
    let builder = ClientConfig::builder_with_provider(options.provider())
        .with_protocol_versions(&[&browntls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots(ca)?);
    let mut config = builder.with_no_client_auth();
    config.ech_mode = options.ech_client(None)?;
    let config = Arc::new(config);

    let mut a = new_client(config.clone(), name.clone(), peer)?;
    let mut b = new_client(config, name, peer)?;
    let a_address = a.socket().local_addr().map_err(|error| error.to_string())?;
    let a_cid = a
        .connection()
        .outbound_connection_id()
        .ok_or("missing A CID")?
        .to_vec();
    exchange(&mut a, b"probe-a")?;
    // Each replacement uses a fresh server receiving CID. Also give the
    // server spare client receiving CIDs for its path-validation records.
    b.connection_mut()
        .request_connection_ids(2)
        .map_err(|error| format!("request B CIDs: {error}"))?;
    let issued = b
        .connection_mut()
        .issue_connection_ids(2, dtls::ConnectionIdUsage::Spare)
        .map_err(|error| format!("issue B CIDs: {error}"))?;
    if issued != 2 {
        return Err("server path validation needs two spare B CIDs".into());
    }
    exchange(&mut b, b"probe-b")?;
    let cid_deadline = Instant::now() + TIMEOUT;
    while b.connection().spare_outbound_connection_ids() < 2 {
        if Instant::now() >= cid_deadline {
            return Err("server did not issue two spare B receiving CIDs".into());
        }
        exchange(&mut b, b"probe-b")?;
    }
    emit(&[
        ("event", "sessions_ready".into()),
        ("a_addr", a_address.to_string().into()),
        ("a_cid_len", Value::Num(a_cid.len())),
        ("ech", "Accepted".into()),
        (
            "b_spares",
            Value::Num(b.connection().spare_outbound_connection_ids()),
        ),
    ]);

    // Keep A's authenticated association in memory while releasing its UDP port.
    let (_a_connection, a_socket, _a_clock) = a.into_parts_with_clock();
    drop(a_socket);
    let rebound = UdpSocket::bind(a_address).map_err(|error| format!("reuse A port: {error}"))?;
    rebound.connect(peer).map_err(|error| error.to_string())?;
    control(control_address, &format!("arm {a_address}"))?;
    let old_b = b
        .replace_socket(rebound)
        .map_err(|error| error.to_string())?;
    drop(old_b);
    b.send(b"probe-b-first-migration")
        .map_err(|error| error.to_string())?;
    wait_paused(control_address, a_address)?;
    emit(&[
        ("event", "b_paused_at_a_port".into()),
        ("addr", a_address.to_string().into()),
    ]);

    // A parser-valid CID-bearing header with an unauthenticated body. It
    // cannot alter either TLS connection; it only exercises route lookup.
    let mut forged = vec![0x3d];
    let mut cid = a_cid.clone();
    if forged_cid == "mutated" {
        cid[0] ^= 1;
    }
    forged.extend_from_slice(&cid);
    forged.extend_from_slice(&[0, 0, 0, 1, 0]);
    let c = connected(peer)?;
    let c_address = c.local_addr().map_err(|error| error.to_string())?;
    c.send(&forged).map_err(|error| error.to_string())?;
    emit(&[
        ("event", "forged_sent".into()),
        ("c_addr", c_address.to_string().into()),
        ("cid_matches_old", Value::Bool(cid == a_cid)),
        ("cid_mode", forged_cid.to_owned().into()),
    ]);
    let cancel = control(control_address, &format!("cancel {a_address}"))?;
    if cancel != "canceled\n" {
        return Err(format!("front did not cancel A: {cancel:?}"));
    }
    emit(&[("event", "a_canceled".into())]);
    control(control_address, "release")?;
    let (first_opened, _) = wait_opened(control_address, 1)?;
    emit(&[
        ("event", "first_path_opened".into()),
        ("opened", Value::Num(first_opened)),
    ]);
    exchange_with_timeout(&mut b, b"probe-b-first-migration", Duration::from_secs(3))?;
    if forged_cid == "old-a" && expect_final == "blocked" {
        let (opened, _) = wait_opened(control_address, 2)?;
        emit(&[
            ("event", "forged_path_opened".into()),
            ("opened", Value::Num(opened)),
        ]);
    } else {
        std::thread::sleep(Duration::from_millis(250));
        if counters(control_address)?.0 != 1 {
            return Err("forged CID unexpectedly opened a path".into());
        }
    }
    std::thread::sleep(Duration::from_millis(1250));
    let next = connected(peer)?;
    let next_address = next.local_addr().map_err(|error| error.to_string())?;
    let old = b.replace_socket(next).map_err(|error| error.to_string())?;
    drop(old);
    let final_message = b"probe-b-second-migration";
    let expected_reply: Vec<u8> = final_message.iter().rev().copied().collect();
    b.set_read_timeout(Some(Duration::from_millis(200)));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buf = [0u8; 1200];
    let mut final_reachable = false;
    let mut final_attempts = 0;
    while Instant::now() < deadline {
        b.send(final_message).map_err(|error| error.to_string())?;
        final_attempts += 1;
        match b.recv(&mut buf) {
            Ok(len) if buf[..len] == expected_reply => {
                final_reachable = true;
                break;
            }
            Ok(0) => return Err("server closed during final migration".into()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(format!("final migration: {error}")),
        }
    }
    let (opened, rejected) = counters(control_address)?;
    emit(&[
        ("event", "probe_complete".into()),
        ("final_reachable", Value::Bool(final_reachable)),
        ("final_attempts", Value::Num(final_attempts)),
        ("expected", expect_final.to_owned().into()),
        ("opened", Value::Num(opened)),
        ("rejected", Value::Num(rejected)),
        ("b_rebound_addr", a_address.to_string().into()),
        ("b_final_addr", next_address.to_string().into()),
    ]);
    if final_reachable != (expect_final == "success") {
        return Err("final migration did not match expectation".into());
    }
    if opened != 2 || (expect_final == "blocked" && rejected == 0) {
        return Err("front path counters did not match migration outcome".into());
    }
    Ok(())
}
