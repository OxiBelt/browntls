//! Prepared DNS service binding attempts through the Tokio TLS adapters.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::svcb::{
    DnsWireName, Lookup, Policy, Progress, RecordType, Resolution, Transport,
};
use browntls_core::{ClientConfig, ServerConfig, version};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::Pki;
use tokio::io::duplex;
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
    let target_wire = wire_name("target.example");
    let target = DnsWireName::from_wire(&target_wire).unwrap();
    let allow = |name: DnsWireName<'_>, port, transport| {
        name == target && port == 443 && transport == Transport::Tls
    };
    let mut resolution = Resolution::https(
        config,
        browntls_core::pki_types::DnsName::try_from(origin.to_owned()).unwrap(),
        443,
        None,
        Policy::new(&allow),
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
    assert_eq!(plan.alternatives.len(), 1);
    plan.alternatives.into_iter().next().unwrap()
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
