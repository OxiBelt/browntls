//! Test-tooling commands for the authenticated DTLS ECH split topology.

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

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
    if options.key_update || options.dtls_cid || options.dtls_rebind.is_some() {
        return Err("DTLS ECH split test tools do not accept key update or path options".into());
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
    let acceptor = DtlsClientFacingAcceptor::new(ech);
    let routes = Arc::new(load_routes(options)?);
    if options.async_io {
        tokio_front(options, acceptor, local, routes)
    } else {
        blocking_front(options, acceptor, local, routes)
    }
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
    let runtime = tokio::runtime::Builder::new_current_thread()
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
        let (mut listener, driver) = ClientFacingListener::new(
            acceptor,
            local,
            socket,
            dtls::Settings::default(),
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
                        tokio::spawn(async move {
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
}
