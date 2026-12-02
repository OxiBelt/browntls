//! Real kernel TLS handoff after the prepared Tokio handshake.
#![cfg(all(
    target_os = "linux",
    feature = "tokio",
    any(feature = "native", feature = "rustcrypto")
))]
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::ProtocolVersion;
use browntls_core::pki_types::DnsName;
use browntls_core::svcb::{DnsWireName, Lookup, Policy, Progress, Query, Resolution};
use browntls_ktls::AsyncKtlsStream;
use browntls_tokio::{TlsAcceptor, TlsConnector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test]
async fn prepared_tokio_tls_hands_off_to_kernel() {
    if !common::kernel_tls() {
        return;
    }
    let pki = common::Pki::new();
    let suite = common::offloadable_suites()
        .into_iter()
        .find(|suite| suite.version().version == ProtocolVersion::TLSv1_3)
        .unwrap();
    let mut config = pki.client_config(suite);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let origin = DnsWireName::from_wire(b"\x09localhost\0").unwrap();
    let mut resolution = Resolution::https(
        config.clone(),
        DnsName::try_from("localhost").unwrap(),
        443,
        None,
        Policy::new(&|_, _, _| true),
    )
    .unwrap();
    let query = Query {
        name: origin,
        record_type: resolution.query().unwrap().record_type,
    };
    let Progress::Complete(plan) = resolution
        .advance(
            query,
            Lookup::Answer {
                owner: origin,
                records: &[b"\0\x01\x04edge\x07example\0"],
            },
        )
        .unwrap()
    else {
        panic!("expected service endpoint");
    };

    let (client, server) = common::tcp_pair();
    client.set_nonblocking(true).unwrap();
    server.set_nonblocking(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let connector = TlsConnector::from(config);
        let acceptor = TlsAcceptor::from(Arc::new(pki.server_config(suite)));
        let (client, mut server) = tokio::try_join!(
            connector.connect_prepared(&plan.alternatives[0], TcpStream::from_std(client).unwrap()),
            acceptor.accept(TcpStream::from_std(server).unwrap()),
        )
        .unwrap();
        let mut client = AsyncKtlsStream::from_client(client).await.unwrap();
        let client_side = async {
            client.write_all(b"phase8").await.unwrap();
            let mut reply = [0; 6];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply8");
        };
        let server_side = async {
            let mut request = [0; 6];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"phase8");
            server.write_all(b"reply8").await.unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(client_side, server_side);
    })
    .await
    .unwrap();
}
