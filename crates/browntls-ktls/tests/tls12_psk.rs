//! Handovers of TLS 1.2 PSK connections (RFC 4279, RFC 5489, RFC 6655, RFC
//! 7905, RFC 8442) to the running kernel over loopback TCP: AES-GCM,
//! AES-128-CCM (16-byte tag) and ChaCha20-Poly1305 records, both ends
//! offloaded and a kernel client against a userspace server whose recorded
//! explicit nonces never repeat (ChaCha20-Poly1305 records carry none).
//!
//! Skipped without the `tls` module unless `BROWNTLS_KTLS_REQUIRED=1`.

#![cfg(all(
    target_os = "linux",
    feature = "tls12",
    any(feature = "native", feature = "rustcrypto")
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::sync::Arc;
use std::thread;

use browntls_core::psk::Tls12Psk;
use browntls_core::{
    ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned,
    SupportedCipherSuite, version,
};
use browntls_ktls::KtlsStream;
use common::*;

const LEN: usize = 100_000;
const IDENTITY: &[u8] = b"kernel-psk";

/// The PSK suites the kernel takes: AES-GCM, AES-128-CCM and
/// ChaCha20-Poly1305, not CCM_8, AES-256-CCM or CBC.
fn psk_suites() -> Vec<SupportedCipherSuite> {
    #[cfg(feature = "native")]
    let suites = browntls_core::crypto::native::TLS12_PSK_CIPHER_SUITES;
    #[cfg(not(feature = "native"))]
    let suites = browntls_core::crypto::rustcrypto::TLS12_PSK_CIPHER_SUITES;
    suites
        .iter()
        .copied()
        .filter(|suite| {
            let name = format!("{:?}", suite.suite());
            !name.contains("CBC") && !name.contains("CCM_8") && !name.contains("AES_256_CCM")
        })
        .collect()
}

fn key() -> Arc<Tls12Psk> {
    Arc::new(Tls12Psk::new(IDENTITY.to_vec(), vec![0x6b; 32]).unwrap())
}

fn configs(pki: &Pki, suite: SupportedCipherSuite) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut provider = provider();
    provider.cipher_suites = vec![suite];
    let provider = Arc::new(provider);
    // The client offers the PSK suite alone; the roots it trusts are not
    // consulted.
    let mut client = pki.client_config(suite);
    client.tls12_psks = vec![key()];
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_tls12_psks_only(Arc::new(vec![key()]));
    server.enable_secret_extraction = true;
    (Arc::new(client), Arc::new(server))
}

#[test]
fn both_ends_offloaded_for_every_psk_suite() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let suites = psk_suites();
    // AES-GCM and ChaCha20-Poly1305 in both providers.
    assert!(suites.len() >= 6, "{suites:?}");
    for suite in suites {
        let (client_config, server_config) = configs(&pki, suite);
        let (client_tcp, server_tcp) = tcp_pair();
        let up = pattern(LEN, 7);
        let down = pattern(LEN, 8);
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let conn = ServerConnection::new(server_config.clone()).unwrap();
                let mut tls = KtlsStream::new(conn, server_tcp).unwrap();
                assert_eq!(read_n(&mut tls, LEN).unwrap(), up, "{suite:?}");
                tls.write_all(&down).unwrap();
                let mut rest = Vec::new();
                tls.read_to_end(&mut rest).unwrap();
                assert!(rest.is_empty());
                tls.send_close_notify().unwrap();
            });
            let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
            let mut tls = KtlsStream::new(conn, client_tcp).unwrap();
            tls.write_all(&up).unwrap();
            assert_eq!(read_n(&mut tls, LEN).unwrap(), down, "{suite:?}");
            tls.send_close_notify().unwrap();
            let mut rest = Vec::new();
            tls.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
            server.join().unwrap();
        });
    }
}

/// The userspace server checks every record the kernel sealed, and the
/// explicit nonces of both directions never repeat across the handover.
#[test]
fn kernel_client_with_userspace_psk_server() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in psk_suites() {
        let (client_config, server_config) = configs(&pki, suite);
        let (client_tcp, server_tcp, wire, relay) = relay();
        let up = pattern(LEN, 9);
        let down = pattern(LEN, 10);
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let conn = ServerConnection::new(server_config.clone()).unwrap();
                let mut tls = StreamOwned::new(conn, server_tcp);
                assert_eq!(read_n(&mut tls, LEN).unwrap(), up, "{suite:?}");
                tls.write_all(&down).unwrap();
                tls.conn.send_close_notify();
                tls.flush().unwrap();
                let mut rest = Vec::new();
                tls.read_to_end(&mut rest).unwrap();
                assert!(rest.is_empty());
                tls.sock.shutdown(Shutdown::Both).unwrap();
            });
            let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
            let mut tls = KtlsStream::new(conn, client_tcp).unwrap();
            tls.write_all(&up).unwrap();
            let mut got = Vec::new();
            tls.read_to_end(&mut got).unwrap();
            assert_eq!(got, down, "{suite:?}");
            tls.send_close_notify().unwrap();
            drop(tls);
            server.join().unwrap();
        });
        relay.join();
        if format!("{:?}", suite.suite()).contains("CHACHA20") {
            // RFC 7905 §2: no explicit nonce on the wire.
            continue;
        }
        let wire = wire.lock().unwrap();
        for bytes in [&wire.client_to_server, &wire.server_to_client] {
            let nonces = tls12_explicit_nonces(bytes);
            assert!(nonces.len() > LEN / 16384, "{suite:?}");
            let unique: HashSet<_> = nonces.iter().collect();
            assert_eq!(unique.len(), nonces.len(), "{suite:?} reused a nonce");
        }
    }
}
