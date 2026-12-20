//! Test-tooling commands for the authenticated DTLS ECH split topology.

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
#[cfg(browntls_route_probe)]
use std::sync::{Mutex, OnceLock};

use browntls::crypto::native::ticketer::AeadTicketProducer;
use browntls::dtls;
use browntls::ech::split::dtls::{
    BackendRelay, BackendRoute, BackendTunnelClientConfig, BackendTunnelServerConfig,
    DtlsClientFacingAcceptor,
};
use browntls::pki_types::pem::PemObject;
use browntls::pki_types::{DnsName, PrivateKeyDer};
use browntls::server::NoServerSessionStorage;
use browntls::ticketer::TicketRotator;

use crate::output::emit;
use crate::{Options, Result, certs, read_file, required, roots};

#[cfg(browntls_route_probe)]
fn probe_relays() -> &'static Mutex<HashMap<SocketAddr, tokio::task::AbortHandle>> {
    static RELAYS: OnceLock<Mutex<HashMap<SocketAddr, tokio::task::AbortHandle>>> = OnceLock::new();
    RELAYS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Checks the command-specific surface before any credentials are loaded.
pub(crate) fn validate_options(options: &Options, command: &str) -> Result<()> {
    let psk_parts = usize::from(options.tunnel_psk_file.is_some())
        + usize::from(options.tunnel_psk_identity.is_some());
    let cert_parts =
        usize::from(options.tunnel_cert.is_some()) + usize::from(options.tunnel_key.is_some());
    let (listen, connect) = (options.listen.is_some(), options.connect.is_some());
    if !listen {
        return Err("--listen is required".into());
    }
    if options.async_io && options.unbuffered_io {
        return Err("--async cannot be combined with --unbuffered".into());
    }
    if options.early_data || options.dtls12_resumption.is_some() {
        return Err("DTLS ECH split test tools disable early data and resumption".into());
    }
    if options.key_log {
        return Err("DTLS ECH split test tools disable key logging".into());
    }
    if options.key_update || options.dtls_rebind.is_some() {
        return Err("DTLS ECH split test tools do not accept key update or rebind options".into());
    }
    if options.dtls_cid && (command != "dtls-client-facing" || !options.async_io) {
        return Err("--dtls-cid needs dtls-client-facing --async".into());
    }
    if options.dtls_cid_routing_key.is_some()
        && (command != "dtls-client-facing" || !options.dtls_cid)
    {
        return Err("--dtls-cid-routing-key needs dtls-client-facing --dtls-cid".into());
    }
    let psk = psk_parts == 2 && cert_parts == 0;
    let mutual = psk_parts == 0 && cert_parts == 2;
    if !(psk || mutual) {
        return Err(
            "choose exactly one tunnel auth mode: PSK file and identity, or tunnel certificate and key".into(),
        );
    }
    if options.tunnel_server_name.is_none() {
        return Err("--tunnel-server-name is required".into());
    }
    match command {
        "dtls-client-facing" => {
            if connect || options.tunnel_client_ca.is_some() {
                return Err(
                    "dtls-client-facing does not accept --connect or --tunnel-client-ca".into(),
                );
            }
            if mutual != options.tunnel_ca.is_some() {
                return Err(
                    "mTLS front authentication requires --tunnel-ca; PSK mode forbids it".into(),
                );
            }
            if options.backends.is_empty() {
                return Err(
                    "dtls-client-facing requires at least one --backend NAME=RELAY_ADDR".into(),
                );
            }
            required(options.ech_config.as_ref(), "--ech-config")?;
            required(options.ech_key.as_ref(), "--ech-key")?;
            if options.cert.is_none() || options.key.is_none() {
                return Err("--cert and --key are required for shared-mode local clients".into());
            }
        }
        "dtls-backend-relay" => {
            if !connect || !options.backends.is_empty() || options.tunnel_ca.is_some() {
                return Err("dtls-backend-relay requires --connect and accepts neither --backend nor --tunnel-ca".into());
            }
            if mutual != options.tunnel_client_ca.is_some() {
                return Err(
                    "mTLS relay authentication requires --tunnel-client-ca; PSK mode forbids it"
                        .into(),
                );
            }
        }
        _ => return Err("unknown DTLS split command".into()),
    }
    if options.tunnel_cert.is_some() != options.tunnel_key.is_some() {
        return Err("--tunnel-cert and --tunnel-key go together".into());
    }
    Ok(())
}

pub(crate) fn client_facing(options: &Options) -> Result<()> {
    let ech = options
        .ech_server()?
        .ok_or("--ech-config and --ech-key are required")?;
    let mut local_config = crate::server_config(options, Some(ech.clone()))?;
    let local =
        Arc::get_mut(&mut local_config).ok_or("expected an owned shared-mode configuration")?;
    let cookies = cookie_sealer()?;
    local.hello_retry_cookies = Some(cookies);
    local.max_early_data_size = 0;
    local.send_tls13_tickets = 0;
    local.session_storage = Arc::new(NoServerSessionStorage {});
    local.ech_backend = false;
    let local = Arc::new(local.clone());
    let mut acceptor = DtlsClientFacingAcceptor::new(ech);
    if let Some(file) = &options.dtls_cid_routing_key {
        let provider = options.provider();
        let key = dtls::ConnectionIdRoutingKey::new(&read_file(file)?, &provider)
            .map_err(|error| error.to_string())?;
        acceptor = acceptor.with_connection_id_routing(key);
    }
    let routes = Arc::new(load_routes(options)?);
    if options.async_io {
        #[cfg(browntls_route_probe)]
        if options.dtls_cid {
            start_route_probe_control()?;
        }
        tokio_front(options, acceptor, local, routes)
    } else {
        blocking_front(options, acceptor, local, routes)
    }
}

/// Probe control is reachable only on the run-owned Docker or Kubernetes
/// network. It is present only in a test build and never publishes a host port.
#[cfg(browntls_route_probe)]
fn start_route_probe_control() -> Result<()> {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("0.0.0.0:4448")
        .map_err(|error| format!("route probe control: {error}"))?;
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut connection) = connection else {
                break;
            };
            let _ = connection.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = connection.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            let mut request = [0u8; 96];
            let Ok(length) = connection.read(&mut request) else {
                continue;
            };
            let command = std::str::from_utf8(&request[..length]).unwrap_or("").trim();
            let reply = route_probe_command(command);
            let _ = connection.write_all(reply.as_bytes());
        }
    });
    Ok(())
}

#[cfg(browntls_route_probe)]
fn route_probe_command(command: &str) -> String {
    use browntls::tokio::ech_split::dtls::route_probe;

    if let Some(address) = command.strip_prefix("arm ") {
        return match address.parse::<SocketAddr>() {
            Ok(address) => {
                route_probe::arm(address);
                "armed\n".into()
            }
            Err(_) => "invalid address\n".into(),
        };
    }
    if let Some(address) = command.strip_prefix("cancel ") {
        return match address.parse::<SocketAddr>() {
            Ok(address) => {
                let handle = probe_relays()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&address);
                let Some(handle) = handle else {
                    return "missing relay\n".into();
                };
                handle.abort();
                for _ in 0..100 {
                    if handle.is_finished() {
                        return "canceled\n".into();
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                "cancel timed out\n".into()
            }
            Err(_) => "invalid address\n".into(),
        };
    }
    match command {
        "counters" => {
            let (opened, rejected) = route_probe::path_counts();
            format!("opened {opened} rejected {rejected}\n")
        }
        "status" => route_probe::status()
            .map_or_else(|| "idle\n".into(), |address| format!("paused {address}\n")),
        "release" => {
            route_probe::release();
            "released\n".into()
        }
        _ => "invalid command\n".into(),
    }
}

#[cfg(browntls_route_probe)]
pub(crate) fn route_probe_control(args: &[String]) -> Result<()> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let command = match args {
        [verb] if verb == "status" || verb == "release" || verb == "counters" => verb.clone(),
        [verb, address] if verb == "arm" || verb == "cancel" => format!("{verb} {address}"),
        _ => {
            return Err(
                "usage: dtls-route-probe-control arm ADDR|cancel ADDR|status|release".into(),
            );
        }
    };
    let mut stream = TcpStream::connect("127.0.0.1:4448")
        .map_err(|error| format!("route probe control: {error}"))?;
    stream
        .write_all(command.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .map_err(|error| error.to_string())?;
    print!("{reply}");
    if reply.starts_with("invalid") {
        return Err("route probe control rejected command".into());
    }
    Ok(())
}

fn blocking_front(
    options: &Options,
    acceptor: DtlsClientFacingAcceptor,
    local: Arc<browntls::ServerConfig>,
    routes: Arc<HashMap<String, BackendRoute>>,
) -> Result<()> {
    let address = required(options.listen.as_ref(), "--listen")?;
    let socket = UdpSocket::bind(address).map_err(|error| format!("bind {address}: {error}"))?;
    let bound = socket.local_addr().map_err(|error| error.to_string())?;
    let mut server = dtls::UdpServer::new(local, socket).map_err(|error| error.to_string())?;
    let select = route_selector(routes);
    server
        .set_ech_split(acceptor, Box::new(select))
        .map_err(|error| error.to_string())?;
    emit(&[
        ("event", "listening".into()),
        ("addr", bound.to_string().into()),
    ]);
    loop {
        match server.next_event().map_err(|error| error.to_string())? {
            dtls::ServerEvent::Forwarded(peer, name) => emit(&[
                ("event", "forward".into()),
                ("peer", peer.to_string().into()),
                ("name", name.unwrap_or_else(|| "none".into()).into()),
            ]),
            dtls::ServerEvent::ForwardValidated(peer) => emit(&[
                ("event", "validated".into()),
                ("peer", peer.to_string().into()),
            ]),
            dtls::ServerEvent::ForwardEnded(peer, error) => emit(&[
                ("event", "end".into()),
                ("peer", peer.to_string().into()),
                (
                    "error",
                    error
                        .map_or_else(|| "none".into(), |e| e.to_string())
                        .into(),
                ),
            ]),
            dtls::ServerEvent::Received(peer, data) => {
                let reply = reverse(&data);
                server
                    .send_to(&reply, peer)
                    .map_err(|error| error.to_string())?;
                server.close(peer);
            }
            dtls::ServerEvent::Connected(_) | dtls::ServerEvent::Closed(_) => {}
            dtls::ServerEvent::Failed(_, error) => {
                emit(&[("event", "end".into()), ("error", error.to_string().into())])
            }
            _ => {}
        }
    }
}

fn load_routes(options: &Options) -> Result<HashMap<String, BackendRoute>> {
    let name = dns_name(required(
        options.tunnel_server_name.as_ref(),
        "--tunnel-server-name",
    )?)?;
    let tunnel = Arc::new(client_tunnel_config(options, name)?);
    let mut routes = HashMap::new();
    for (inner_name, address) in &options.backends {
        if inner_name.is_empty() || routes.contains_key(inner_name) {
            return Err("backend names must be nonempty and unique".into());
        }
        let address = resolve_one(address)?;
        routes.insert(
            inner_name.clone(),
            BackendRoute::new(address, tunnel.clone()),
        );
    }
    Ok(routes)
}

fn route_selector(
    routes: Arc<HashMap<String, BackendRoute>>,
) -> impl FnMut(Option<&str>) -> Option<BackendRoute> + Send + 'static {
    move |name| {
        routes
            .get(name?)
            .map(|route| BackendRoute::new(route.address, route.tunnel.clone()))
    }
}

fn client_tunnel_config(
    options: &Options,
    name: DnsName<'static>,
) -> Result<BackendTunnelClientConfig> {
    let provider = Arc::new(browntls::crypto::native::default_provider());
    if let (Some(file), Some(identity)) = (&options.tunnel_psk_file, &options.tunnel_psk_identity) {
        return BackendTunnelClientConfig::with_psk(
            provider,
            name,
            identity.as_bytes().to_vec(),
            read_file(file)?,
        )
        .map_err(|error| error.to_string());
    }
    let ca = required(options.tunnel_ca.as_ref(), "--tunnel-ca")?;
    let cert = required(options.tunnel_cert.as_ref(), "--tunnel-cert")?;
    let key = required(options.tunnel_key.as_ref(), "--tunnel-key")?;
    let client_key =
        PrivateKeyDer::from_pem_file(key).map_err(|error| format!("{key}: {error:?}"))?;
    BackendTunnelClientConfig::with_mutual_certificate(
        provider,
        name,
        (*roots(ca)?).clone(),
        certs(cert)?,
        client_key,
    )
    .map_err(|error| error.to_string())
}

pub(crate) fn backend_relay(options: &Options) -> Result<()> {
    let listen = required(options.listen.as_ref(), "--listen")?;
    let target = resolve_one(required(options.connect.as_ref(), "--connect")?)?;
    let name = dns_name(required(
        options.tunnel_server_name.as_ref(),
        "--tunnel-server-name",
    )?)?;
    let provider = Arc::new(browntls::crypto::native::default_provider());
    let cookies = cookie_sealer()?;
    let config = if let (Some(file), Some(identity)) =
        (&options.tunnel_psk_file, &options.tunnel_psk_identity)
    {
        BackendTunnelServerConfig::with_psks(
            provider,
            name,
            vec![(identity.as_bytes().to_vec(), read_file(file)?)],
            cookies,
        )
    } else {
        let ca = required(options.tunnel_client_ca.as_ref(), "--tunnel-client-ca")?;
        let cert = required(options.tunnel_cert.as_ref(), "--tunnel-cert")?;
        let key = required(options.tunnel_key.as_ref(), "--tunnel-key")?;
        let key = PrivateKeyDer::from_pem_file(key).map_err(|error| format!("{key}: {error:?}"))?;
        BackendTunnelServerConfig::with_mutual_certificate(
            provider,
            name,
            (*roots(ca)?).clone(),
            certs(cert)?,
            key,
            cookies,
        )
    }
    .map_err(|error| error.to_string())?;
    if options.async_io {
        tokio_relay(&config, listen, target)
    } else {
        let socket = UdpSocket::bind(listen).map_err(|error| format!("bind {listen}: {error}"))?;
        let bound = socket.local_addr().map_err(|error| error.to_string())?;
        let mut relay =
            BackendRelay::new(&config, socket, target).map_err(|error| error.to_string())?;
        emit(&[
            ("event", "listening".into()),
            ("addr", bound.to_string().into()),
        ]);
        relay
            .run(&AtomicBool::new(false))
            .map_err(|error| error.to_string())
    }
}

fn cookie_sealer() -> Result<Arc<dyn browntls::server::ProducesTickets>> {
    Ok(Arc::new(
        TicketRotator::new(6 * 60 * 60, || Ok(Box::new(AeadTicketProducer::new()?)))
            .map_err(|error| error.to_string())?,
    ))
}

fn resolve_one(address: &str) -> Result<SocketAddr> {
    address
        .to_socket_addrs()
        .map_err(|error| format!("resolve {address}: {error}"))?
        .next()
        .ok_or_else(|| format!("no address resolved for {address}"))
}

fn dns_name(value: &str) -> Result<DnsName<'static>> {
    DnsName::try_from(value.to_owned()).map_err(|error| format!("tunnel DNS name: {error}"))
}

fn reverse(data: &[u8]) -> Vec<u8> {
    data.iter().rev().copied().collect()
}

fn tokio_front(
    options: &Options,
    acceptor: DtlsClientFacingAcceptor,
    local: Arc<browntls::ServerConfig>,
    routes: Arc<HashMap<String, BackendRoute>>,
) -> Result<()> {
    use browntls::ech::split::SplitLimits;
    use browntls::tokio::ech_split::dtls::{ClientFacingListener, Decided, QueueLimits};
    use tokio::net::UdpSocket as TokioUdpSocket;

    let address = required(options.listen.as_ref(), "--listen")?;
    let mut builder = if options.dtls_cid {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let runtime = builder
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| format!("runtime: {error}"))?;
    runtime.block_on(async {
        let socket = TokioUdpSocket::bind(address)
            .await
            .map_err(|error| format!("bind {address}: {error}"))?;
        let bound = socket.local_addr().map_err(|error| error.to_string())?;
        let std_socket = socket.into_std().map_err(|error| error.to_string())?;
        std_socket
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let socket = TokioUdpSocket::from_std(std_socket).map_err(|error| error.to_string())?;
        let settings = if options.dtls_cid {
            let policy =
                dtls::ConnectionIdPolicy::new(8, true).map_err(|error| error.to_string())?;
            dtls::Settings::default().with_connection_ids(policy)
        } else {
            dtls::Settings::default()
        };
        let (mut listener, driver) = ClientFacingListener::new(
            acceptor,
            local,
            socket,
            settings,
            SplitLimits::default(),
            QueueLimits::default(),
        )
        .map_err(|error| error.to_string())?;
        emit(&[
            ("event", "listening".into()),
            ("addr", bound.to_string().into()),
        ]);
        let routes = routes.clone();
        let serve = async move {
            loop {
                match listener.accept().await? {
                    Decided::Forward(forward) => {
                        let peer = forward.peer_addr();
                        let name = forward.server_name().unwrap_or("none").to_owned();
                        emit(&[
                            ("event", "forward".into()),
                            ("peer", peer.to_string().into()),
                            ("name", name.clone().into()),
                        ]);
                        let Some(route) = routes.get(&name) else {
                            emit(&[
                                ("event", "end".into()),
                                ("peer", peer.to_string().into()),
                                ("error", "no backend route".into()),
                            ]);
                            continue;
                        };
                        let backend = TokioUdpSocket::bind(if route.address.is_ipv4() {
                            "0.0.0.0:0"
                        } else {
                            "[::]:0"
                        })
                        .await?;
                        backend.connect(route.address).await?;
                        let tunnel = route.tunnel.clone();
                        let task = tokio::spawn(async move {
                            let result = forward.relay(backend, tunnel).await;
                            emit(&[
                                ("event", "end".into()),
                                ("peer", peer.to_string().into()),
                                (
                                    "error",
                                    result
                                        .err()
                                        .map_or_else(|| "none".into(), |error| error.to_string())
                                        .into(),
                                ),
                            ]);
                        });
                        #[cfg(browntls_route_probe)]
                        probe_relays()
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(peer, task.abort_handle());
                        #[cfg(not(browntls_route_probe))]
                        drop(task);
                    }
                    Decided::Local(local) => {
                        tokio::spawn(async move {
                            let peer = local.peer_addr();
                            let mut driver = local.into_driver();
                            if let Err(error) = serve_local(&mut driver).await {
                                emit(&[
                                    ("event", "end".into()),
                                    ("peer", peer.to_string().into()),
                                    ("error", error.to_string().into()),
                                ]);
                            }
                        });
                    }
                    _ => {}
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        };
        tokio::select! {
            result = driver.run() => result,
            result = serve => result,
        }
        .map_err(|error| error.to_string())
    })
}

async fn serve_local(
    driver: &mut browntls::tokio::dtls::low_level::ServerDriver<
        browntls::tokio::ech_split::dtls::DatagramPipe,
    >,
) -> std::io::Result<()> {
    use browntls::tokio::dtls::Recv;
    driver.complete_handshake().await?;
    let mut buffer = vec![0; 65_535];
    match driver.recv_into(&mut buffer).await? {
        Recv::Data(length) => {
            let reply = reverse(&buffer[..length]);
            driver.send(&reply).await?;
            driver.close().await
        }
        Recv::Closed => Ok(()),
    }
}

fn tokio_relay(config: &BackendTunnelServerConfig, listen: &str, target: SocketAddr) -> Result<()> {
    use browntls::tokio::ech_split::dtls::BackendRelay as TokioBackendRelay;
    use tokio::net::UdpSocket as TokioUdpSocket;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| format!("runtime: {error}"))?;
    runtime.block_on(async {
        let socket = TokioUdpSocket::bind(listen)
            .await
            .map_err(|error| format!("bind {listen}: {error}"))?;
        let bound = socket.local_addr().map_err(|error| error.to_string())?;
        emit(&[
            ("event", "listening".into()),
            ("addr", bound.to_string().into()),
        ]);
        let relay =
            TokioBackendRelay::new(config, socket, target).map_err(|error| error.to_string())?;
        relay
            .run(std::future::pending::<()>())
            .await
            .map_err(|error| error.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn parses_front_psk_and_mutual_certificate_modes() {
        let psk = Options::parse(
            &args(&[
                "--listen",
                "0.0.0.0:4444",
                "--ech-config",
                "ech-config",
                "--ech-key",
                "ech-key",
                "--cert",
                "shared-cert",
                "--key",
                "shared-key",
                "--backend",
                "hidden.example=127.0.0.1:5555",
                "--tunnel-server-name",
                "relay.example",
                "--tunnel-psk-file",
                "psk",
                "--tunnel-psk-identity",
                "front",
                "--async",
            ]),
            "dtls-client-facing",
        )
        .unwrap();
        assert!(psk.async_io);
        assert_eq!(psk.backends.len(), 1);

        let mutual = Options::parse(
            &args(&[
                "--listen",
                "0.0.0.0:4444",
                "--ech-config",
                "ech-config",
                "--ech-key",
                "ech-key",
                "--cert",
                "shared-cert",
                "--key",
                "shared-key",
                "--backend",
                "hidden.example=127.0.0.1:5555",
                "--tunnel-server-name",
                "relay.example",
                "--tunnel-cert",
                "client-cert",
                "--tunnel-key",
                "client-key",
                "--tunnel-ca",
                "relay-ca",
            ]),
            "dtls-client-facing",
        )
        .unwrap();
        assert!(mutual.tunnel_ca.is_some());
    }

    #[test]
    fn parses_relay_auth_modes_and_rejects_incomplete_auth() {
        let psk = Options::parse(
            &args(&[
                "--listen",
                "0.0.0.0:5555",
                "--connect",
                "127.0.0.1:6666",
                "--tunnel-server-name",
                "relay.example",
                "--tunnel-psk-file",
                "psk",
                "--tunnel-psk-identity",
                "front",
                "--async",
            ]),
            "dtls-backend-relay",
        )
        .unwrap();
        assert!(psk.async_io);

        assert!(
            Options::parse(
                &args(&[
                    "--listen",
                    "0.0.0.0:5555",
                    "--connect",
                    "127.0.0.1:6666",
                    "--tunnel-server-name",
                    "relay.example",
                    "--tunnel-cert",
                    "server-cert",
                    "--tunnel-key",
                    "server-key",
                    "--tunnel-client-ca",
                    "client-ca",
                ]),
                "dtls-backend-relay",
            )
            .is_ok()
        );

        assert!(
            Options::parse(
                &args(&[
                    "--listen",
                    "0.0.0.0:5555",
                    "--connect",
                    "127.0.0.1:6666",
                    "--tunnel-server-name",
                    "relay.example",
                    "--tunnel-psk-file",
                    "psk",
                ]),
                "dtls-backend-relay",
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_early_data_and_mixed_tunnel_authentication() {
        let base = [
            "--listen",
            "127.0.0.1:5555",
            "--connect",
            "127.0.0.1:6666",
            "--tunnel-server-name",
            "relay.example",
            "--tunnel-psk-file",
            "psk",
            "--tunnel-psk-identity",
            "front",
        ];
        let mut with_early_data = base.to_vec();
        with_early_data.push("--early-data");
        assert!(Options::parse(&args(&with_early_data), "dtls-backend-relay").is_err());

        let mut with_key_log = base.to_vec();
        with_key_log.push("--key-log");
        assert!(Options::parse(&args(&with_key_log), "dtls-backend-relay").is_err());

        let mut mixed = base.to_vec();
        mixed.extend(["--tunnel-cert", "cert", "--tunnel-key", "key"]);
        assert!(Options::parse(&args(&mixed), "dtls-backend-relay").is_err());
    }

    #[test]
    fn cid_requires_async_client_facing_command() {
        let front = [
            "--listen",
            "127.0.0.1:4433",
            "--backend",
            "inner.test=127.0.0.1:4444",
            "--tunnel-server-name",
            "tunnel.test",
            "--tunnel-psk-file",
            "psk",
            "--tunnel-psk-identity",
            "front",
            "--ech-config",
            "ech-config",
            "--ech-key",
            "ech-key",
            "--cert",
            "cert",
            "--key",
            "key",
            "--dtls-cid",
        ];
        assert!(Options::parse(&args(&front), "dtls-client-facing").is_err());
        let mut async_front = front.to_vec();
        async_front.push("--async");
        assert!(Options::parse(&args(&async_front), "dtls-client-facing").is_ok());
        async_front.extend(["--dtls-cid-routing-key", "route.key"]);
        assert_eq!(
            Options::parse(&args(&async_front), "dtls-client-facing")
                .unwrap()
                .dtls_cid_routing_key
                .as_deref(),
            Some("route.key")
        );
        let relay = [
            "--listen",
            "127.0.0.1:4444",
            "--connect",
            "127.0.0.1:4433",
            "--tunnel-server-name",
            "tunnel.test",
            "--tunnel-psk-file",
            "psk",
            "--tunnel-psk-identity",
            "front",
            "--dtls-cid",
            "--async",
        ];
        assert!(Options::parse(&args(&relay), "dtls-backend-relay").is_err());
    }
}
