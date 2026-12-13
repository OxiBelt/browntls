//! The accepted ECH offer before it has a protected back-end route.

use alloc::boxed::Box;
use core::fmt;

use super::{
    DtlsClientFacing, tunnel_api::BackendTunnel, tunnel_config::BackendTunnelClientConfig,
};
use crate::error::Error;

/// A decrypted first ECH offer that cannot forward until its caller selects
/// an authenticated back-end tunnel configuration.
pub struct DtlsUnroutedClientFacing {
    pub(super) inner: Box<DtlsClientFacing>,
}

impl DtlsUnroutedClientFacing {
    /// The decrypted inner name used to select a protected back-end route.
    pub fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }

    /// Starts the outer DTLS 1.3 tunnel and queues the already decrypted
    /// first inner ClientHello for transmission after authentication.
    pub fn connect_backend(
        mut self,
        config: &BackendTunnelClientConfig,
    ) -> Result<Box<DtlsClientFacing>, Error> {
        self.inner.tunnel = Some(BackendTunnel::client(config)?);
        self.inner.flush_to_tunnel()?;
        Ok(self.inner)
    }
}

impl fmt::Debug for DtlsUnroutedClientFacing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsUnroutedClientFacing")
            .field("has_server_name", &self.inner.server_name.is_some())
            .finish_non_exhaustive()
    }
}
