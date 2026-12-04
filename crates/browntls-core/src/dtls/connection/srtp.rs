//! What a DTLS connection negotiated of DTLS-SRTP (RFC 5764), and its SRTP
//! keys.

use super::ConnectionCommon;
use crate::dtls::srtp::{EXPORTER_LABEL, SrtpKeyingMaterial, SrtpProtectionProfile};
use crate::error::Error;

impl<Data: crate::conn::SideData> ConnectionCommon<Data> {
    /// The SRTP protection profile the handshake negotiated (RFC 5764
    /// §4.1.1): `None` before the server's answer, when either side did not
    /// enable DTLS-SRTP, or when they had no profile in common.
    pub fn srtp_protection_profile(&self) -> Option<SrtpProtectionProfile> {
        self.dtls().srtp.as_ref().map(|srtp| srtp.profile)
    }

    /// The SRTP master key identifier both sides agreed on (RFC 5764
    /// §4.1.3), which every SRTP packet then carries; `None` without one.
    pub fn srtp_mki(&self) -> Option<&[u8]> {
        self.dtls()
            .srtp
            .as_ref()
            .map(|srtp| srtp.mki.as_slice())
            .filter(|mki| !mki.is_empty())
    }

    /// The SRTP master keys and salts of both directions, from the exporter
    /// with the label `EXTRACTOR-dtls_srtp` and no context (RFC 5764 §4.2;
    /// the TLS 1.3 exporter on DTLS 1.3). Fails before the handshake
    /// completes and when DTLS-SRTP was not negotiated.
    pub fn srtp_keying_material(&self) -> Result<SrtpKeyingMaterial, Error> {
        if self.core.common_state.is_handshaking() {
            return Err(Error::HandshakeNotComplete);
        }
        // Like the CID and RRC calls of a connection that did not
        // negotiate them, an `Error::General`: no typed error fits, and
        // `srtp_protection_profile` tells the case apart.
        let profile = self
            .srtp_protection_profile()
            .ok_or_else(|| Error::General("DTLS-SRTP was not negotiated".into()))?;
        SrtpKeyingMaterial::new(profile, |out| {
            self.core.export_keying_material(out, EXPORTER_LABEL, None)
        })
    }
}
