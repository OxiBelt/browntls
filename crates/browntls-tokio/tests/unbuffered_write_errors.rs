//! Accepted plaintext and a deferred ordinary transport write error.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/write_errors.rs"]
mod support;

use std::time::Duration;

use std::sync::Arc;

use browntls_core::SupportedProtocolVersion;
use browntls_tokio::unbuffered::{TlsAcceptor, TlsConnector};
use common::{Pki, localhost, versions};
use support::{Followup, InterruptedTransport, WriteCase};
use tokio::io::{AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(15);

async fn connection_case(
    pki: &Pki,
    version: &'static SupportedProtocolVersion,
    server_writes: bool,
    case: WriteCase,
    followup: Followup,
) {
    let connector = TlsConnector::from(Arc::new(pki.client_config(version)));
    let acceptor = TlsAcceptor::from(Arc::new(pki.server_config(version)));
    let (client_io, server_io) = duplex(64 * 1024);
    let (client_io, client_error) = InterruptedTransport::new(client_io);
    let (server_io, server_error) = InterruptedTransport::new(server_io);
    let (client, server) = tokio::join!(
        connector.connect(localhost(), client_io),
        acceptor.accept(server_io),
    );
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    client.flush().await.unwrap();
    server.flush().await.unwrap();
    if server_writes {
        support::exercise(&mut server, &mut client, &server_error, case, followup).await;
    } else {
        support::exercise(&mut client, &mut server, &client_error, case, followup).await;
    }
}

async fn run(case: WriteCase) {
    let pki = Pki::new();
    for version in versions() {
        for server_writes in [false, true] {
            for &followup in case.followups() {
                timeout(
                    LIMIT,
                    connection_case(&pki, version, server_writes, case, followup),
                )
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{version:?} server_writes={server_writes} {case:?} {followup:?} timed out"
                    )
                });
            }
        }
    }
}

#[tokio::test]
async fn scalar_write_preserves_acceptance_and_defers_transport_error() {
    run(WriteCase::Scalar).await;
}

#[tokio::test]
async fn vectored_write_preserves_acceptance_and_defers_transport_error() {
    run(WriteCase::Vectored).await;
}

#[tokio::test]
async fn write_all_defers_transport_error_without_repeating_plaintext() {
    run(WriteCase::WriteAll).await;
}
