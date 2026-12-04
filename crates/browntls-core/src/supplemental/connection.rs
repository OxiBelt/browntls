//! What the connection APIs report about supplemental data.

use super::UpnDomainHint;
use crate::client::ClientConnectionData;
use crate::common_state::CommonState;
use crate::server::ServerConnectionData;

impl ClientConnectionData {
    /// Whether our UPN domain hint went out (RFC 4681).
    pub(crate) fn user_mapping_hint_sent(&self) -> bool {
        #[cfg(feature = "tls12")]
        return self.supplemental.user_mapping.sent;
        #[cfg(not(feature = "tls12"))]
        false
    }
}

impl ServerConnectionData {
    /// The client's UPN domain hint (RFC 4681), once the handshake is
    /// complete and the client authenticated with a certificate.
    pub(crate) fn user_mapping_hint<'a>(
        &'a self,
        common: &CommonState,
    ) -> Option<&'a UpnDomainHint> {
        #[cfg(feature = "tls12")]
        return match common.is_handshaking() || common.peer_certificates.is_none() {
            true => None,
            false => self.supplemental.user_mapping.received.as_ref(),
        };
        #[cfg(not(feature = "tls12"))]
        {
            let _ = common;
            None
        }
    }
}
