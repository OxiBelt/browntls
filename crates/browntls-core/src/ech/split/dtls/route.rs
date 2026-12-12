//! A selected authenticated back-end relay destination.

use alloc::sync::Arc;
use core::fmt;
use core::net::SocketAddr;

use super::BackendTunnelClientConfig;

/// The destination and credentials for one DTLS ECH split forward. The
/// address names a protected relay, whose decrypted inner target is fixed
/// loopback; it never names a raw DTLS back-end UDP endpoint.
pub struct BackendRoute {
    /// The protected relay's UDP address.
    pub address: SocketAddr,
    /// The TLS 1.3 credentials and relay identity selected for this route.
    pub tunnel: Arc<BackendTunnelClientConfig>,
}

impl BackendRoute {
    /// Selects `address` under `tunnel`'s authenticated relay identity.
    pub fn new(address: SocketAddr, tunnel: Arc<BackendTunnelClientConfig>) -> Self {
        Self { address, tunnel }
    }
}

impl fmt::Debug for BackendRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendRoute")
            .field("configured", &true)
            .finish_non_exhaustive()
    }
}
