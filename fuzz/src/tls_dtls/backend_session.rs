//! What the blocking and Tokio ECH split programs share to drive one
//! protected back-end relay session directly (`BackendRelaySession`): a
//! mutual-certificate tunnel (`with_mutual_certificate` on both sides),
//! authenticated in memory, and the split-wide reassembly budget
//! (`TunnelReassemblyBudget`, `TunnelReassemblyLease`).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use browntls_core::RootCertStore;
use browntls_core::ech::split::dtls::{
    BackendTunnel, BackendTunnelAccepted, BackendTunnelClientConfig, BackendTunnelServerConfig,
    TunnelReassemblyBudget,
};
use browntls_core::pki_types::DnsName;
use browntls_core::server::ProducesTickets;

use crate::connection::Identity;

/// The relay's name, which its certificate carries.
const RELAY_NAME: &str = "relay.example";
/// The client-facing server's view of the relay's address, which the
/// relay's cookie binds.
const PEER: &[u8] = b"127.0.0.1:4433";
/// Handshake steps at most: a cookie exchange and the full handshake take
/// a handful.
const MAX_STEPS: usize = 32;

/// The tunnel configurations: each side verifies the other's certificate.
/// Generated once per process.
fn mutual_configs() -> &'static (BackendTunnelClientConfig, BackendTunnelServerConfig) {
    static CONFIGS: OnceLock<(BackendTunnelClientConfig, BackendTunnelServerConfig)> =
        OnceLock::new();
    CONFIGS.get_or_init(|| {
        let relay = Identity::generate(RELAY_NAME, rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let front = Identity::generate("front.example", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
        let roots = |identity: &Identity| {
            let mut roots = RootCertStore::empty();
            roots.add(identity.ca.clone()).expect("root");
            roots
        };
        let provider = Arc::new(crate::native_provider());
        let name = DnsName::try_from(RELAY_NAME)
            .expect("relay name")
            .to_owned();
        let client = BackendTunnelClientConfig::with_mutual_certificate(
            provider.clone(),
            name.clone(),
            roots(&relay),
            front.chain.clone(),
            front.key(),
        )
        .expect("tunnel client config");
        let cookie_sealer: Arc<dyn ProducesTickets> =
            browntls_core::crypto::rustcrypto::Ticketer::new().expect("tunnel cookie sealer");
        let server = BackendTunnelServerConfig::with_mutual_certificate(
            provider,
            name,
            roots(&front),
            relay.chain.clone(),
            relay.key(),
            cookie_sealer,
        )
        .expect("tunnel server config");
        (client, server)
    })
}

/// A client tunnel and the relay's tunnel, authenticated to each other in
/// memory at `now`: the client-facing server's end first.
pub(crate) fn authenticated_pair(now: Duration) -> (BackendTunnel, BackendTunnel) {
    let (client_config, server_config) = mutual_configs();
    let mut client = BackendTunnel::client(client_config).expect("tunnel client");
    let acceptor = server_config.acceptor().expect("tunnel acceptor");
    let mut server: Option<BackendTunnel> = None;
    for _ in 0..MAX_STEPS {
        if client.is_authenticated() && server.as_ref().is_some_and(|s| s.is_authenticated()) {
            break;
        }
        while let Some(mut datagram) = client.take_outer_datagram(now).expect("client output") {
            match server.as_mut() {
                Some(server) => server
                    .read_outer_datagram(&datagram, now)
                    .expect("relay input"),
                None => {
                    let mut reply = Vec::new();
                    let accepted = acceptor
                        .accept(&mut datagram, PEER, &mut reply, now)
                        .expect("relay admission");
                    if !reply.is_empty() {
                        client
                            .read_outer_datagram(&reply, now)
                            .expect("client input");
                    }
                    if let BackendTunnelAccepted::Connection(tunnel) = accepted {
                        server = Some(*tunnel);
                    }
                }
            }
        }
        if let Some(server) = server.as_mut() {
            while let Some(datagram) = server.take_outer_datagram(now).expect("relay output") {
                client
                    .read_outer_datagram(&datagram, now)
                    .expect("client input");
            }
        }
    }
    let server = server.expect("the relay kept no tunnel");
    assert!(client.is_authenticated() && server.is_authenticated());
    (client, server)
}

/// The budget's charge follows its leases: growth reserved ahead of a read,
/// what is settled after it, and nothing once a lease is dropped.
pub(crate) fn budget() {
    let budget = TunnelReassemblyBudget::new();
    let mut lease = budget.lease();
    assert_eq!((budget.used_bytes(), lease.held_bytes()), (0, 0));
    assert!(lease.reserve_growth(0));
    assert!(budget.used_bytes() > 0);
    assert!(lease.settle(100));
    assert_eq!((budget.used_bytes(), lease.held_bytes()), (100, 100));
    drop(lease);
    assert_eq!(budget.used_bytes(), 0);
}
