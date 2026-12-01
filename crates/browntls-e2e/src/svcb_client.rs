use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls::pki_types::DnsName;
use browntls::svcb::{
    Alpn, DnsEch, DnsWireName, Lookup, Policy, Progress, Resolution, Scheme, Transport,
};
use browntls::{ClientConfig, version};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const MESSAGE: &[u8] = b"phase8";
const REPLY: &[u8] = b"8esahp";
const DTLS_PROTOCOLS: &[Alpn<'_>] = &[Alpn {
    id: b"dtls",
    transport: Transport::Dtls,
}];

pub(crate) fn run(args: &[String]) -> crate::Result<()> {
    run_inner(args).map_err(|error| error.to_string())
}

fn run_inner(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let [transport, origin, target, port, ca, rdata, rest @ ..] = args else {
        return Err("usage: svcb-client tls|dtls ORIGIN TARGET PORT CA RDATA [ech]".into());
    };
    let transport = match transport.as_str() {
        "tls" => Transport::Tls,
        "dtls" => Transport::Dtls,
        _ => return Err("unknown SVCB transport".into()),
    };
    let ech = match rest {
        [] => false,
        [mode] if mode == "ech" && transport == Transport::Tls => true,
        _ => return Err("unexpected SVCB option".into()),
    };
    let port = port.parse()?;
    let origin = DnsName::try_from_ascii(origin)?.to_owned();
    let target_name = DnsName::try_from_ascii(target)?;
    let target_wire = hostname_wire(&target_name);
    let target_dns = DnsWireName::from_wire(&target_wire)?;
    let accept_destination =
        |name: DnsWireName<'_>, candidate_port: u16, candidate_transport: Transport| {
            name == target_dns && candidate_port == port && candidate_transport == transport
        };
    let mut policy = Policy::new(&accept_destination);
    if ech {
        policy.ech =
            DnsEch::PreserveConfigured(browntls::crypto::native::hpke::ALL_SUPPORTED_SUITES);
    }
    let mut config =
        ClientConfig::builder_with_provider(browntls::crypto::native::default_provider().into())
            .with_protocol_versions(&[&version::TLS13])?
            .with_root_certificates(crate::roots(ca)?)
            .with_no_client_auth();
    config.alpn_protocols = vec![if transport == Transport::Tls {
        b"h2".to_vec()
    } else {
        b"dtls".to_vec()
    }];
    let config = Arc::new(config);
    let query_wire = hostname_wire(&origin);
    let mut resolution = if transport == Transport::Tls {
        Resolution::https(config.clone(), origin, 443, None, policy)?
    } else {
        Resolution::svcb(
            config.clone(),
            origin,
            port,
            None,
            DnsWireName::from_wire(&query_wire)?,
            Scheme {
                protocols: DTLS_PROTOCOLS,
                defaults: &[],
                mandatory_keys: &[2, 3],
            },
            policy,
        )?
    };

    let question = resolution.query().ok_or("no DNS question")?;
    let name = question.name.as_wire().to_vec();
    let question = browntls::svcb::Query {
        name: DnsWireName::from_wire(&name)?,
        record_type: question.record_type,
    };
    let raw = std::fs::read(rdata)?;
    let Progress::Complete(plan) = resolution.advance(
        question,
        Lookup::Answer {
            owner: question.name,
            records: &[&raw],
        },
    )?
    else {
        return Err("expected a terminal ServiceMode response".into());
    };
    let [attempt] = plan.alternatives.as_slice() else {
        return Err("expected exactly one authorized ServiceMode endpoint".into());
    };
    let endpoint = (target.trim_end_matches('.'), attempt.endpoint().port);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(15), async {
                let mut reply = [0; REPLY.len()];
                if transport == Transport::Tls {
                    let socket = TcpStream::connect(endpoint).await?;
                    let mut connection = browntls::tokio::TlsConnector::from(config)
                        .connect_prepared(attempt, socket)
                        .await?;
                    if ech
                        && connection.get_ref().1.ech_status() != browntls::ech::EchStatus::Accepted
                    {
                        return Err(io::Error::other("DNS ECH offer was not accepted"));
                    }
                    connection.write_all(MESSAGE).await?;
                    connection.write_all(b"\n").await?;
                    connection.flush().await?;
                    connection.read_exact(&mut reply).await?;
                } else {
                    let socket = UdpSocket::bind("0.0.0.0:0").await?;
                    socket.connect(endpoint).await?;
                    let mut connection = browntls::tokio::dtls::UdpClient::new_prepared(
                        attempt,
                        socket,
                        Default::default(),
                    )?;
                    connection.send(MESSAGE).await?;
                    connection.recv(&mut reply).await?;
                }
                if reply != REPLY {
                    return Err(io::Error::other("invalid Phase 8 peer reply"));
                }
                Ok::<_, io::Error>(())
            })
            .await?
            .map_err(|error| format!("{error:?}"))?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })?;
    println!("phase8 reply");
    Ok(())
}

fn hostname_wire(name: &DnsName<'_>) -> Vec<u8> {
    let mut result = Vec::new();
    for label in name.as_ref().trim_end_matches('.').split('.') {
        result.push(label.len() as u8);
        result.extend_from_slice(label.as_bytes());
    }
    result.push(0);
    result
}
