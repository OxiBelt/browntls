//! Per-connection limits for handshake output retained for retransmission.

use super::state::{Dtls, Settings};
use crate::common_state::CommonState;
use crate::enums::AlertDescription;
use crate::error::Error;

pub(super) const DEFAULT_RETAINED_HANDSHAKE_BYTES: usize = 1024 * 1024;
pub(super) const MIN_RETAINED_HANDSHAKE_BYTES: usize = 128 * 1024;
pub(super) const MAX_RETAINED_HANDSHAKE_BYTES: usize = 4 * 1024 * 1024;

impl Settings {
    /// Limits the handshake body bytes retained for DTLS retransmission.
    ///
    /// The default is 1 MiB. Values from 128 KiB through 4 MiB are accepted.
    /// At most 64 handshake messages may be retained, independently of this
    /// byte limit. Reaching either limit fails the connection with
    /// [`Error::DtlsHandshakeOutputLimitExceeded`]. A DTLS 1.3 server's
    /// session tickets stop short of both limits instead: it sends at most
    /// 56, and none that would leave less than 8 messages or 8 KiB free,
    /// plus the size of its post-handshake CertificateRequest when the
    /// client offered post-handshake authentication (see
    /// [`crate::ServerConfig::send_tls13_tickets`]). The setting is separate
    /// from [`crate::CommonState::set_buffer_limit`] and applies to DTLS 1.2
    /// and DTLS 1.3 clients and servers.
    pub fn with_max_retained_handshake_bytes(mut self, bytes: usize) -> Result<Self, Error> {
        if !(MIN_RETAINED_HANDSHAKE_BYTES..=MAX_RETAINED_HANDSHAKE_BYTES).contains(&bytes) {
            return Err(Error::BadDtlsHandshakeOutputLimit);
        }
        self.max_retained_handshake_bytes = bytes;
        Ok(self)
    }
}

impl Dtls {
    pub(crate) fn take_output_limit_exceeded(&mut self) -> bool {
        core::mem::take(&mut self.output_limit_exceeded)
    }
}

impl CommonState {
    /// Turns a deferred queue failure into a fatal DTLS connection error.
    pub(crate) fn check_dtls_output_limit(&mut self) -> Result<(), Error> {
        if self
            .dtls
            .as_deref_mut()
            .is_some_and(Dtls::take_output_limit_exceeded)
        {
            return Err(self.send_fatal_alert(
                AlertDescription::InternalError,
                Error::DtlsHandshakeOutputLimitExceeded,
            ));
        }
        Ok(())
    }
}
