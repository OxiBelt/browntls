//! RFC 10069 capability checks and directional 1-RTT key access.

use super::{
    Connection, ConnectionCommon, Driver, Install, KeyChange, Keys, PacketKey, PacketKeySet, Suite,
    Tag,
};
use crate::conn::SideData;
use crate::crypto::CryptoProvider;
use crate::{ClientConfig, Error, ProtocolVersion, ServerConfig};

impl Suite {
    /// Whether this algorithm supports multipath 1-RTT packet protection.
    pub fn supports_multipath(&self) -> bool {
        self.quic.supports_multipath()
    }
}

impl CryptoProvider {
    /// True if at least one suite is usable for QUIC and all such suites
    /// support RFC 10069 packet protection. Check before advertising the
    /// extension, when the final suite is still unknown.
    pub fn supports_quic_multipath(&self) -> bool {
        let mut eligible = false;
        for suite in &self.cipher_suites {
            if let Some(suite) = suite.tls13().and_then(|s| s.quic_suite()) {
                if !suite.supports_multipath() {
                    return false;
                }
                eligible = true;
            }
        }
        eligible
    }
}

impl ClientConfig {
    /// Whether TLS 1.3 is enabled and every eligible QUIC suite supports
    /// multipath. See [`CryptoProvider::supports_quic_multipath`].
    pub fn supports_quic_multipath(&self) -> bool {
        self.supports_version(ProtocolVersion::TLSv1_3)
            && self.crypto_provider().supports_quic_multipath()
    }
}

impl ServerConfig {
    /// Whether TLS 1.3 is enabled and every eligible QUIC suite supports
    /// multipath. For dynamic routing, check the configuration chosen for
    /// this connection before supplying the server's transport parameters.
    pub fn supports_quic_multipath(&self) -> bool {
        self.supports_version(ProtocolVersion::TLSv1_3)
            && self.crypto_provider().supports_quic_multipath()
    }
}

impl<Data: SideData> ConnectionCommon<Data> {
    /// The selected suite's capability, or `None` before suite selection.
    /// This says nothing about peer support or handshake completion.
    pub fn selected_suite_supports_multipath(&self) -> Option<bool> {
        self.negotiated_cipher_suite().map(|s| {
            s.tls13()
                .and_then(|s| s.quic_suite())
                .is_some_and(|s| s.supports_multipath())
        })
    }

    /// Peer parameters from this handshake only. Unlike
    /// [`Self::quic_transport_parameters`], excludes remembered 0-RTT data.
    /// They are authenticated only after successful handshake completion.
    /// Never reuse a ticket's initial_max_path_id (RFC 10069 §2.1).
    pub fn fresh_quic_transport_parameters(&self) -> Option<&[u8]> {
        self.quic().fresh_parameters()
    }
}

impl Connection {
    /// See [`ConnectionCommon::selected_suite_supports_multipath`].
    pub fn selected_suite_supports_multipath(&self) -> Option<bool> {
        match self {
            Self::Client(c) => c.selected_suite_supports_multipath(),
            Self::Server(s) => s.selected_suite_supports_multipath(),
        }
    }

    /// See [`ConnectionCommon::fresh_quic_transport_parameters`].
    pub fn fresh_quic_transport_parameters(&self) -> Option<&[u8]> {
        match self {
            Self::Client(c) => c.fresh_quic_transport_parameters(),
            Self::Server(s) => s.fresh_quic_transport_parameters(),
        }
    }
}

impl Driver {
    /// See [`ConnectionCommon::selected_suite_supports_multipath`].
    pub fn selected_suite_supports_multipath(&self) -> Option<bool> {
        self.connection().selected_suite_supports_multipath()
    }
}

/// The carrier's decision for this connection. No transport parameters are
/// parsed or negotiated by this API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PathMode {
    /// Use path zero, including before negotiation completes.
    #[default]
    SinglePath,
    /// Both endpoints advertised the extension, the selected suite supports
    /// it and the transport validated the effective parameters. Use other
    /// paths only after handshake completion and transport authorization.
    Multipath,
}

/// Borrowed packet keys for one 1-RTT generation. The carrier retains
/// ownership of the keys, key phases, header protection and path state.
///
/// Never repeat a (path ID, packet number) pair with the same sending key,
/// even through a different view or the original path-zero API. Count
/// encrypted packets across paths per key, and failed authentications
/// across paths and generations for the connection (RFC 9001 §6.6).
pub struct OneRttPacketKeys<'a> {
    local: &'a dyn PacketKey,
    remote: &'a dyn PacketKey,
    mode: PathMode,
}

impl<'a> OneRttPacketKeys<'a> {
    fn from_keys(keys: &'a Keys, mode: PathMode) -> Self {
        Self {
            local: &*keys.local.packet,
            remote: &*keys.remote.packet,
            mode,
        }
    }

    fn check(&self, path: u32, number: u64) -> Result<(), Error> {
        super::check_packet_number(number)?;
        if self.mode == PathMode::SinglePath && path != 0 {
            return Err(Error::general("multipath QUIC is disabled"));
        }
        Ok(())
    }

    /// Protect an outgoing packet with the local key. See
    /// [`PacketKey::encrypt_in_place_for_path`] for inputs and errors.
    pub fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, Error> {
        self.check(path_id, packet_number)?;
        self.local
            .encrypt_in_place_for_path(path_id, packet_number, header, payload)
    }

    /// Authenticate an incoming packet with the remote key. See
    /// [`PacketKey::decrypt_in_place_for_path`] for inputs and errors.
    pub fn decrypt_in_place_for_path<'b>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'b mut [u8],
    ) -> Result<&'b [u8], Error> {
        self.check(path_id, packet_number)?;
        self.remote
            .decrypt_in_place_for_path(path_id, packet_number, header, payload)
    }
}

impl KeyChange {
    /// Borrow the 1-RTT packet keys. Handshake keys return `None`.
    pub fn one_rtt_packet_keys(&self, mode: PathMode) -> Option<OneRttPacketKeys<'_>> {
        match self {
            Self::OneRtt { keys, .. } => Some(OneRttPacketKeys::from_keys(keys, mode)),
            Self::Handshake { .. } => None,
        }
    }
}

impl Install {
    /// Borrow installed 1-RTT packet keys, including extended updates.
    /// Zero-RTT and Handshake keys return `None`. Wait for the carrier's
    /// installation step before using keys offered for readiness polling.
    pub fn one_rtt_packet_keys(&self, mode: PathMode) -> Option<OneRttPacketKeys<'_>> {
        match self {
            Self::OneRtt { keys, .. } => Some(OneRttPacketKeys::from_keys(keys, mode)),
            #[cfg(feature = "quic-extended-key-update")]
            Self::Extended(update) => Some(update.keys.one_rtt_packet_keys(mode)),
            Self::ZeroRtt(_) | Self::Handshake(_) => None,
        }
    }
}

impl PacketKeySet {
    /// Borrow the updated 1-RTT packet keys. Keep the original header keys.
    pub fn one_rtt_packet_keys(&self, mode: PathMode) -> OneRttPacketKeys<'_> {
        OneRttPacketKeys {
            local: &*self.local,
            remote: &*self.remote,
            mode,
        }
    }
}

impl core::fmt::Debug for OneRttPacketKeys<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OneRttPacketKeys")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}
