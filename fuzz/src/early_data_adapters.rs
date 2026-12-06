//! Public Tokio early-data controls over bounded, in-process transports.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::hash::HashAlgorithm;
use browntls_core::pki_types::UnixTime;
use browntls_core::psk::{
    ExternalPsk, ExternalPskReplayDecision, ExternalPskReplayKey, ExternalPskReplayPolicy,
};
use browntls_core::{CipherSuite, ClientConfig, RootCertStore, ServerConfig, version};
use browntls_tokio::{
    EarlyDataOutcome, RejectedEarlyDataPolicy, TlsAcceptor, TlsConnector, unbuffered,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use crate::tls_conn::setup::server_name;

#[test]
fn early_data_reporting_for_both_tokio_adapters() {
    crate::init();
    let psk = Arc::new(
        ExternalPsk::new(b"seed".to_vec(), vec![0x87; 32], HashAlgorithm::SHA256)
            .expect("PSK")
            .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
            .with_early_data(1024),
    );
    let mut client = ClientConfig::builder_with_protocol_versions(&[&version::TLS13])
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    client.enable_early_data = true;
    client.require_external_psk = true;
    client.external_psks.push(psk.clone());
    let mut server = ServerConfig::builder_with_protocol_versions(&[&version::TLS13])
        .with_no_client_auth()
        .with_external_psks_only(Arc::new(vec![psk]));
    server.send_tls13_tickets = 0;
    let client = Arc::new(client);
    let server = Arc::new(server);
    let policy = RejectedEarlyDataPolicy::ResendIfSameAlpn {
        max_bytes: NonZeroUsize::new(32).expect("nonzero"),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");

    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            macro_rules! sockets {
                () => {{
                    let (local, remote) = duplex(512);
                    let server = server.clone();
                    let peer = tokio::spawn(async move {
                        let mut stream = TlsAcceptor::from(server)
                            .accept(remote)
                            .await
                            .expect("accept");
                        assert!(stream.get_mut().1.early_data().is_none());
                        assert_eq!(stream.read_u8().await.expect("ordinary data"), b'x');
                    });
                    (local, peer)
                }};
            }
            macro_rules! exercise {
                ($connector:expr) => {{
                    let connector = $connector
                        .early_data(true)
                        .rejected_early_data_policy(policy);
                    let (local, peer) = sockets!();
                    let mut stream = connector
                        .connect(server_name(), local)
                        .await
                        .expect("client");
                    stream.write_all(b"early").await.expect("early write");
                    assert_eq!(stream.early_data_outcome(), EarlyDataOutcome::Pending);
                    let rejected = EarlyDataOutcome::Rejected {
                        early_bytes: 5,
                        resent_bytes: 0,
                        unresent_bytes: 5,
                    };
                    assert_eq!(stream.finish_early_data().await.expect("finish"), rejected);
                    assert_eq!(stream.acknowledge_rejected_early_data(), Some(5));
                    stream.write_all(b"x").await.expect("ordinary write");
                    stream.flush().await.expect("flush");
                    peer.await.expect("peer");

                    let (local, peer) = sockets!();
                    let mut stream = connector
                        .connect(server_name(), local)
                        .await
                        .expect("client");
                    stream.write_all(b"early").await.expect("early write");
                    let (mut read, mut write) = stream.into_split();
                    assert_eq!(write.finish_early_data().await.expect("finish"), rejected);
                    assert_eq!(read.early_data_outcome().await.expect("outcome"), rejected);
                    assert_eq!(write.early_data_outcome().await.expect("outcome"), rejected);
                    assert_eq!(
                        write
                            .acknowledge_rejected_early_data()
                            .await
                            .expect("acknowledge"),
                        Some(5),
                    );
                    write.write_all(b"x").await.expect("ordinary write");
                    write.flush().await.expect("flush");
                    peer.await.expect("peer");
                }};
            }
            exercise!(TlsConnector::from(client.clone()));
            exercise!(unbuffered::TlsConnector::from(client.clone()));

            // An unbuffered client's write half sends a KeyUpdate ahead of
            // its data.
            let (local, peer) = sockets!();
            let stream = unbuffered::TlsConnector::from(client)
                .connect(server_name(), local)
                .await
                .expect("client");
            let (_read, mut write) = stream.into_split();
            write.refresh_traffic_keys().await.expect("key update");
            write.write_all(b"x").await.expect("ordinary write");
            write.flush().await.expect("flush");
            peer.await.expect("peer");
        })
        .await
        .expect("early-data checks made progress");
    });
}

/// Every external-PSK 0-RTT attempt is a first use: each connection of the
/// check below has a fresh binder.
#[derive(Debug)]
struct EveryUseIsFirst;

impl ExternalPskReplayPolicy for EveryUseIsFirst {
    fn check_and_mark(
        &self,
        _key: &ExternalPskReplayKey,
        _expires_at: UnixTime,
    ) -> ExternalPskReplayDecision {
        ExternalPskReplayDecision::FirstUse
    }
}

/// An unbuffered server stream split in its early phase: the read half
/// reads the early data, the write half answers it as 0.5-RTT data and
/// sends a KeyUpdate, and the halves reunite.
#[test]
fn unbuffered_server_halves_in_the_early_phase() {
    crate::init();
    let cutoff = UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() + 300));
    let psk = || {
        ExternalPsk::new(b"split".to_vec(), vec![0x55; 32], HashAlgorithm::SHA256)
            .expect("PSK")
            .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
            .with_early_data(1024)
    };
    let mut client = ClientConfig::builder_with_protocol_versions(&[&version::TLS13])
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    client.enable_early_data = true;
    client.require_external_psk = true;
    client.external_psks.push(Arc::new(psk()));
    let mut server = ServerConfig::builder_with_protocol_versions(&[&version::TLS13])
        .with_no_client_auth()
        .with_external_psks_only(Arc::new(vec![Arc::new(
            psk().with_early_data_expiry(cutoff),
        )]));
    server.send_tls13_tickets = 0;
    server.send_half_rtt_data = true;
    server.external_psk_replay_policy = Some(Arc::new(EveryUseIsFirst));
    let client = Arc::new(client);
    let server = Arc::new(server);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");

    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (local, remote) = duplex(4096);
            let peer = tokio::spawn(async move {
                let stream = unbuffered::TlsAcceptor::from(server)
                    .early_data(true)
                    .accept(remote)
                    .await
                    .expect("accept");
                let (mut read, mut write) = stream.into_split();
                let mut early = read
                    .early_data_reader()
                    .await
                    .expect("turn")
                    .expect("early data accepted");
                let _ = format!("{early:?}");
                let mut got = [0; 5];
                early.read_exact(&mut got).await.expect("early data");
                assert_eq!(&got, b"early");
                write.write_all(b"reply").await.expect("0.5-RTT write");
                write.refresh_traffic_keys().await.expect("key update");
                assert_eq!(read.read_u8().await.expect("ordinary data"), b'x');
                let mut rest = Vec::new();
                let mut early = read
                    .early_data_reader()
                    .await
                    .expect("turn")
                    .expect("early data accepted");
                early
                    .read_to_end(&mut rest)
                    .await
                    .expect("end of early data");
                assert!(rest.is_empty());
                drop(read.reunite(write).expect("halves of one stream"));
            });
            let mut stream = unbuffered::TlsConnector::from(client)
                .early_data(true)
                .connect(server_name(), local)
                .await
                .expect("client");
            stream.write_all(b"early").await.expect("early write");
            assert_eq!(
                stream.finish_early_data().await.expect("finish"),
                EarlyDataOutcome::Accepted { early_bytes: 5 }
            );
            let mut reply = [0; 5];
            stream.read_exact(&mut reply).await.expect("reply");
            assert_eq!(&reply, b"reply");
            stream.write_all(b"x").await.expect("ordinary write");
            stream.flush().await.expect("flush");
            peer.await.expect("peer");
        })
        .await
        .expect("the split server made progress");
    });
}

/// A buffered server stream split in its early phase: the read half
/// reads the early data, the write half answers it as 0.5-RTT data and
/// sends a KeyUpdate, and the halves reunite.
#[test]
fn buffered_server_halves_in_the_early_phase() {
    crate::init();
    let cutoff = UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() + 300));
    let psk = || {
        ExternalPsk::new(
            b"split-buffered".to_vec(),
            vec![0x55; 32],
            HashAlgorithm::SHA256,
        )
        .expect("PSK")
        .with_cipher_suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
        .with_early_data(1024)
    };
    let mut client = ClientConfig::builder_with_protocol_versions(&[&version::TLS13])
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    client.enable_early_data = true;
    client.require_external_psk = true;
    client.external_psks.push(Arc::new(psk()));
    let mut server = ServerConfig::builder_with_protocol_versions(&[&version::TLS13])
        .with_no_client_auth()
        .with_external_psks_only(Arc::new(vec![Arc::new(
            psk().with_early_data_expiry(cutoff),
        )]));
    server.send_tls13_tickets = 0;
    server.send_half_rtt_data = true;
    server.external_psk_replay_policy = Some(Arc::new(EveryUseIsFirst));
    let client = Arc::new(client);
    let server = Arc::new(server);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");

    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (local, remote) = duplex(4096);
            let peer = tokio::spawn(async move {
                let stream = TlsAcceptor::from(server)
                    .early_data(true)
                    .accept(remote)
                    .await
                    .expect("accept");
                let (mut read, mut write) = stream.into_split();
                let mut early = read
                    .early_data()
                    .await
                    .expect("turn")
                    .expect("early data accepted");
                let _ = format!("{early:?}");
                let mut got = [0; 5];
                early.read_exact(&mut got).await.expect("early data");
                assert_eq!(&got, b"early");
                write.write_all(b"reply").await.expect("0.5-RTT write");
                write.refresh_traffic_keys().await.expect("key update");
                assert_eq!(read.read_u8().await.expect("ordinary data"), b'x');
                let mut rest = Vec::new();
                let mut early = read
                    .early_data()
                    .await
                    .expect("turn")
                    .expect("early data accepted");
                early
                    .read_to_end(&mut rest)
                    .await
                    .expect("end of early data");
                assert!(rest.is_empty());
                drop(read.reunite(write).expect("halves of one stream"));
            });
            let mut stream = unbuffered::TlsConnector::from(client)
                .early_data(true)
                .connect(server_name(), local)
                .await
                .expect("client");
            stream.write_all(b"early").await.expect("early write");
            assert_eq!(
                stream.finish_early_data().await.expect("finish"),
                EarlyDataOutcome::Accepted { early_bytes: 5 }
            );
            let mut reply = [0; 5];
            stream.read_exact(&mut reply).await.expect("reply");
            assert_eq!(&reply, b"reply");
            stream.write_all(b"x").await.expect("ordinary write");
            stream.flush().await.expect("flush");
            peer.await.expect("peer");
        })
        .await
        .expect("the split server made progress");
    });
}
