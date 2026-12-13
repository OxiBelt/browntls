//! The protected back-end path of a routed DTLS ECH split forward.

use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use super::{BackendTunnel, DtlsClientFacing};
use crate::error::Error;

impl DtlsClientFacing {
    /// Queues inner datagrams in the authenticated tunnel. The tunnel holds
    /// them until its outer DTLS handshake completes; none is sent as 0-RTT.
    pub(super) fn flush_to_tunnel(&mut self) -> Result<(), Error> {
        let Some(tunnel) = &mut self.tunnel else {
            return Err(Error::General(String::from(
                "ECH split: no protected back-end route",
            )));
        };
        while let Some(inner) = self.to_backend.pop() {
            if let Err(error) = tunnel.send_inner_datagram(&inner) {
                return Err(self.end(error));
            }
        }
        Ok(())
    }

    /// Processes one outer DTLS datagram from the connected protected
    /// back-end path. Only fully authenticated inner datagrams enter the
    /// split-mode state machine.
    pub fn read_backend_tunnel(&mut self, datagram: &[u8], now: Duration) -> Result<(), Error> {
        self.check_failed()?;
        let Some(tunnel) = &mut self.tunnel else {
            return Err(self.end(Error::General(String::from(
                "ECH split: no protected back-end route",
            ))));
        };
        if let Err(error) = tunnel.read_outer_datagram(datagram, now) {
            return Err(self.end(error));
        }
        loop {
            let inner = self
                .tunnel
                .as_mut()
                .and_then(|tunnel| tunnel.take_inner_datagram());
            let Some(inner) = inner else {
                break;
            };
            let result = self.read_backend_inner(&inner);
            let flushed = self.flush_to_tunnel();
            result?;
            flushed?;
        }
        Ok(())
    }

    /// The next outer DTLS datagram for the connected back-end path.
    pub fn take_for_backend_tunnel(&mut self, now: Duration) -> Result<Option<Vec<u8>>, Error> {
        self.flush_to_tunnel()?;
        let Some(tunnel) = &mut self.tunnel else {
            return Err(self.end(Error::General(String::from(
                "ECH split: no protected back-end route",
            ))));
        };
        tunnel
            .take_outer_datagram(now)
            .map_err(|error| self.end(error))
    }

    /// The next protected back-end tunnel retransmission or frame deadline.
    pub fn next_backend_timeout(&self) -> Option<Duration> {
        self.tunnel
            .as_ref()
            .and_then(|tunnel| tunnel.next_timeout())
    }

    /// Bytes retained in incomplete inner datagrams received through the
    /// primary protected path. Adapters combine this with further paths to
    /// enforce an aggregate reassembly budget.
    pub fn backend_reassembly_bytes(&self) -> usize {
        self.tunnel
            .as_ref()
            .map_or(0, BackendTunnel::reassembly_bytes)
    }

    /// Services an outer DTLS retransmission or frame-expiry deadline.
    pub fn handle_backend_timeout(&mut self, now: Duration) -> Result<(), Error> {
        self.check_failed()?;
        let Some(tunnel) = &mut self.tunnel else {
            return Err(self.end(Error::General(String::from(
                "ECH split: no protected back-end route",
            ))));
        };
        tunnel.handle_timeout(now).map_err(|error| self.end(error))
    }
}
