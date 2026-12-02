//! Prepared DNS service binding attempts through the Tokio TLS adapters.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::server::ServerSessionMemoryCache;
use browntls_core::svcb::{
    ConnectionPlan, DnsWireName, EndpointKind, Lookup, Policy, Progress, RecordType, Resolution,
    Transport,
};
use browntls_core::{ClientConfig, HandshakeKind, ServerConfig, version};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::{Pki, localhost};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(10);

fn wire_name(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name.split('.') {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

fn prepared(config: Arc<ClientConfig>, origin: &str) -> browntls_core::svcb::PreparedAttempt {
    let plan = plan(config, origin, false);
    assert_eq!(plan.alternatives.len(), 1);
    plan.alternatives.into_iter().next().unwrap()
}

/// Resolves `origin` to one ServiceMode record for target.example:443 with
/// ALPN h2, with authority fallback when `allow_fallback` is set.
fn plan(config: Arc<ClientConfig>, origin: &str, allow_fallback: bool) -> ConnectionPlan {
    let target_wire = wire_name("target.example");
    let origin_wire = wire_name(origin);
    let target = DnsWireName::from_wire(&target_wire).unwrap();
    let authority = DnsWireName::from_wire(&origin_wire).unwrap();
    let allow = |name: DnsWireName<'_>, port, transport| {
        (name == target || name == authority) && port == 443 && transport == Transport::Tls
    };
    let mut policy = Policy::new(&allow);
    policy.allow_fallback = allow_fallback;
    let mut resolution = Resolution::https(
        config,
        browntls_core::pki_types::DnsName::try_from(origin.to_owned()).unwrap(),
        443,
        None,
        policy,
    )
    .unwrap();
    let query = resolution.query().unwrap();
    assert_eq!(query.record_type, RecordType::Https);
    let qname = query.name.as_wire().to_vec();
    let query = browntls_core::svcb::Query {
        name: DnsWireName::from_wire(&qname).unwrap(),
        record_type: RecordType::Https,
    };

    // ServiceMode priority 1, target.example, ALPN h2.
    let mut rdata = vec![0, 1];
    rdata.extend_from_slice(&target_wire);
    rdata.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
    let records = [rdata.as_slice()];
    let Progress::Complete(plan) = resolution
        .advance(
            query,
            Lookup::Answer {
                owner: query.name,
                records: &records,
            },
        )
        .unwrap()
    else {
        panic!("expected completed service binding plan");
    };
    assert_eq!(plan.authority.len(), usize::from(allow_fallback));
    plan
}

fn configs(pki: &Pki) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut client = pki.client_config(&version::TLS13);
    let mut server = pki.server_config(&version::TLS13);
    client.alpn_protocols = vec![b"h2".to_vec()];
    server.alpn_protocols = vec![b"h2".to_vec()];
    (Arc::new(client), Arc::new(server))
}

#[tokio::test]
async fn buffered_prepared_handshake_keeps_origin_identity() {
    let pki = Pki::new();
    let (client_config, server_config) = configs(&pki);
    let attempt = prepared(client_config.clone(), "localhost");
    assert_eq!(attempt.origin().as_ref(), "localhost");
    assert_eq!(
        attempt.endpoint().name().as_wire(),
        wire_name("target.example")
    );

    timeout(DEADLINE, async {
        let (client_io, server_io) = duplex(16 * 1024);
        let connector = TlsConnector::from(client_config);
        let acceptor = TlsAcceptor::from(server_config);
        let (client, server) = tokio::try_join!(
            connector.connect_prepared(&attempt, client_io),
            acceptor.accept(server_io),
        )
        .unwrap();
        assert_eq!(server.get_ref().1.server_name(), Some("localhost"));
        drop((client, server));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unbuffered_prepared_handshake_keeps_origin_identity() {
    let pki = Pki::new();
    let (client_config, server_config) = configs(&pki);
    let attempt = prepared(client_config.clone(), "localhost");

    timeout(DEADLINE, async {
        let (client_io, server_io) = duplex(16 * 1024);
        let connector = unbuffered::TlsConnector::from(client_config);
        let acceptor = unbuffered::TlsAcceptor::from(server_config);
        let (client, server) = tokio::try_join!(
            connector.connect_prepared(&attempt, client_io),
            acceptor.accept(server_io),
        )
        .unwrap();
        assert_eq!(server.get_ref().1.server_name(), Some("localhost"));
        drop((client, server));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prepared_attempt_rejects_wrong_origin_with_trusted_certificate() {
    let pki = Pki::new();
    let (client_config, server_config) = configs(&pki);
    let attempt = prepared(client_config.clone(), "wrong.example");

    timeout(DEADLINE, async {
        let (client_io, server_io) = duplex(16 * 1024);
        let connector = TlsConnector::from(client_config);
        let acceptor = TlsAcceptor::from(server_config);
        let (client, server) = tokio::join!(
            connector.connect_prepared(&attempt, client_io),
            acceptor.accept(server_io),
        );
        assert!(
            client.is_err(),
            "trusted but wrong-name certificate was accepted"
        );
        drop(server);
    })
    .await
    .unwrap();
}

/// The attempt carries the `Resolution`'s configuration (TLS 1.3 only here);
/// the connector's own configuration (TLS 1.2 and 1.3) is not consulted.
#[cfg(feature = "tls12")]
#[tokio::test]
async fn prepared_attempt_uses_the_resolution_configuration() {
    use browntls_core::ProtocolVersion;

    let pki = Pki::new();
    let (tls13_only, _) = configs(&pki);
    let attempt = prepared(tls13_only, "localhost");
    let mut both = ClientConfig::builder_with_provider(common::provider())
        .with_protocol_versions(&[&version::TLS12, &version::TLS13])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    both.alpn_protocols = vec![b"h2".to_vec()];
    let both = Arc::new(both);
    let server = |version| {
        let mut config = pki.server_config(version);
        config.alpn_protocols = vec![b"h2".to_vec()];
        TlsAcceptor::from(Arc::new(config))
    };

    timeout(DEADLINE, async {
        // The connector's own configuration negotiates TLS 1.2.
        let connector = TlsConnector::from(both.clone());
        let (client_io, server_io) = duplex(16 * 1024);
        let (client, _server) = tokio::try_join!(
            connector.connect(localhost(), client_io),
            server(&version::TLS12).accept(server_io),
        )
        .unwrap();
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(ProtocolVersion::TLSv1_2)
        );

        // The prepared attempt offers TLS 1.3 only, so a TLS 1.2 server
        // refuses it, through either connector.
        let (client_io, server_io) = duplex(16 * 1024);
        let (client, _) = tokio::join!(
            connector.connect_prepared(&attempt, client_io),
            server(&version::TLS12).accept(server_io),
        );
        assert!(client.is_err(), "the connector's TLS 1.2 was offered");
        let (client_io, server_io) = duplex(16 * 1024);
        let (client, _) = tokio::join!(
            unbuffered::TlsConnector::from(both.clone()).connect_prepared(&attempt, client_io),
            server(&version::TLS12).accept(server_io),
        );
        assert!(client.is_err(), "the connector's TLS 1.2 was offered");

        let server_both = ServerConfig::builder_with_provider(common::provider())
            .with_protocol_versions(&[&version::TLS12, &version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(pki.server_chain.clone(), pki.server_key())
            .unwrap();
        let (client_io, server_io) = duplex(16 * 1024);
        let (client, _server) = tokio::try_join!(
            connector.connect_prepared(&attempt, client_io),
            TlsAcceptor::from(Arc::new(server_both)).accept(server_io),
        )
        .unwrap();
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
    })
    .await
    .unwrap();
}

/// A discovered attempt neither resumes nor sends 0-RTT, even with a
/// 0-RTT-capable ticket stored and early data enabled on the caller's
/// configuration and connector. The authority fallback attempt keeps the
/// caller's session policy: it resumes and its 0-RTT data is accepted.
#[tokio::test]
async fn discovered_attempt_sends_no_early_data_but_authority_fallback_does() {
    let pki = Pki::new();
    let (client_config, _) = configs(&pki);
    let mut client_config = (*client_config).clone();
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);
    let connector = TlsConnector::from(client_config.clone()).early_data(true);
    let cache = ServerSessionMemoryCache::new(8);
    let acceptor = || {
        let mut config = pki.server_config(&version::TLS13);
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.max_early_data_size = 1024;
        config.session_storage = cache.clone();
        TlsAcceptor::from(Arc::new(config))
    };
    let plan = plan(client_config, "localhost", true);
    assert_eq!(plan.authority[0].endpoint().kind, EndpointKind::Authority);

    timeout(DEADLINE, async {
        // Prime the shared session store with a ticket allowing 0-RTT.
        let (client_io, server_io) = duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connector.connect(localhost(), client_io),
            acceptor().accept(server_io),
        );
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        server.write_all(b"t").await.unwrap();
        server.shutdown().await.unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        assert!(client.get_ref().1.tls13_tickets_received() > 0);

        for (attempt, resumed) in [(&plan.alternatives[0], false), (&plan.authority[0], true)] {
            let (client_io, server_io) = duplex(64 * 1024);
            let client_side = async {
                let mut client = connector
                    .connect_prepared(attempt, client_io)
                    .await
                    .unwrap();
                client.write_all(b"request").await.unwrap();
                let mut reply = [0; 5];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(client.get_ref().1.is_early_data_accepted(), resumed);
                let kind = if resumed {
                    HandshakeKind::Resumed
                } else {
                    HandshakeKind::Full
                };
                assert_eq!(client.get_ref().1.handshake_kind(), Some(kind));
                client.shutdown().await.unwrap();
                client
            };
            let server_side = async {
                let mut server = acceptor().accept(server_io).await.unwrap();
                let mut early = Vec::new();
                if let Some(mut data) = server.get_mut().1.early_data() {
                    std::io::Read::read_to_end(&mut data, &mut early).unwrap();
                }
                server.write_all(b"reply").await.unwrap();
                server.flush().await.unwrap();
                let mut rest = Vec::new();
                server.read_to_end(&mut rest).await.unwrap();
                if resumed {
                    assert_eq!(
                        (early.as_slice(), rest.as_slice()),
                        (&b"request"[..], &b""[..])
                    );
                } else {
                    assert_eq!(
                        (early.as_slice(), rest.as_slice()),
                        (&b""[..], &b"request"[..])
                    );
                }
            };
            tokio::join!(client_side, server_side);
        }
    })
    .await
    .unwrap();
}
