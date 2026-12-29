//! The transport's part of the Extended Key Update protocol.
use super::{Connection, ConnectionCommon, Error, SideData};
use crate::quic::{ExtendedKeyUpdate, ExtendedKeyUpdateError, eku::Exchange};

impl<Data: SideData> ConnectionCommon<Data> {
    fn check_eku(&self) -> Result<(), Error> {
        if let Err(e) = &self.core.state {
            return Err(e.clone());
        }
        if self.is_handshaking() {
            return Err(Error::HandshakeNotComplete);
        }
        if !self.is_extended_key_update_negotiated() {
            return Err(ExtendedKeyUpdateError::NotNegotiated.into());
        }
        Ok(())
    }

    fn exchange(&mut self) -> Result<&mut Exchange, Error> {
        self.check_eku()?;
        self.quic_mut()
            .eku
            .as_deref_mut()
            .ok_or(Error::HandshakeNotComplete)
    }

    /// Whether the effective ClientHello and EncryptedExtensions agree on
    /// EKU. Check when receiving 1-RTT keys, even on a server still
    /// waiting for client Finished. If true, discard the ordinary
    /// `KeyChange::OneRtt::next` secrets and never use ordinary updates.
    pub fn is_extended_key_update_negotiated(&self) -> bool {
        self.quic().eku_negotiated
    }

    /// Record handshake confirmation by the QUIC transport (RFC 9001
    /// §4.1.2). Idempotent after a complete EKU-capable TLS handshake.
    /// Receiving an update requires TLS completion, even if the local
    /// transport has yet to confirm the handshake.
    pub fn confirm_handshake(&mut self) -> Result<(), Error> {
        self.exchange()?.confirm_handshake();
        Ok(())
    }

    /// Queue one fresh request for [`Self::write_hs`]. The transport
    /// checks current-phase acknowledgments, update pacing and AEAD limits.
    /// A successful call neither changes keys nor advances the generation.
    pub fn start_extended_key_update(&mut self) -> Result<(), Error> {
        self.exchange()?.start()
    }

    /// Take the next packet keys once. A responder first drains its
    /// response with [`Self::write_hs`]. Send it under the old keys.
    ///
    /// Input pauses at the message producing keys. After taking, call
    /// `read_hs(&[])` to process any buffered suffix, or resubmit the
    /// remaining input from [`Self::read_hs_partial`]. Process these
    /// bytes before confirming the new phase. An initiator switches
    /// its write keys and exporter at this handoff.
    #[must_use]
    pub fn take_extended_key_update(&mut self) -> Option<ExtendedKeyUpdate> {
        self.quic_mut().eku.as_mut()?.take()
    }

    /// Confirm the first authenticated peer packet of this generation,
    /// before submitting its CRYPTO bytes. A responder now switches write
    /// keys and activates its new exporter. Another exchange is possible
    /// once confirmed. Old packet key retirement is transport policy.
    pub fn confirm_extended_key_update(&mut self, generation: u64) -> Result<(), Error> {
        self.exchange()?.confirm(generation)
    }

    /// Export from the current or previous active generation. Generation
    /// zero becomes available on TLS completion. This interface is
    /// independent of [`Self::export_keying_material`], which stays static.
    pub fn export_keying_material_at<T: AsMut<[u8]>>(
        &self,
        generation: u64,
        mut output: T,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<T, Error> {
        self.check_eku()?;
        let out = output.as_mut();
        if out.is_empty() || context.is_some_and(|c| c.len() > usize::from(u16::MAX)) {
            return Err(Error::general("invalid exporter output or context length"));
        }
        self.quic()
            .eku
            .as_ref()
            .ok_or(Error::HandshakeNotComplete)?
            .export(generation, out, label, context)?;
        Ok(output)
    }

    /// Erase the numbered exporter, including the active one if selected.
    /// Returns false for absent, already discarded or pending generations.
    /// This never retires packet keys or affects the static TLS exporter.
    pub fn discard_exporter(&mut self, generation: u64) -> bool {
        self.quic_mut()
            .eku
            .as_mut()
            .is_some_and(|e| e.discard(generation))
    }
}

impl Connection {
    /// See [`ConnectionCommon::is_extended_key_update_negotiated`].
    pub fn is_extended_key_update_negotiated(&self) -> bool {
        match self {
            Self::Client(conn) => conn.is_extended_key_update_negotiated(),
            Self::Server(conn) => conn.is_extended_key_update_negotiated(),
        }
    }

    /// See [`ConnectionCommon::confirm_handshake`].
    pub fn confirm_handshake(&mut self) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.confirm_handshake(),
            Self::Server(conn) => conn.confirm_handshake(),
        }
    }

    /// See [`ConnectionCommon::start_extended_key_update`].
    pub fn start_extended_key_update(&mut self) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.start_extended_key_update(),
            Self::Server(conn) => conn.start_extended_key_update(),
        }
    }

    /// See [`ConnectionCommon::take_extended_key_update`].
    #[must_use]
    pub fn take_extended_key_update(&mut self) -> Option<ExtendedKeyUpdate> {
        match self {
            Self::Client(conn) => conn.take_extended_key_update(),
            Self::Server(conn) => conn.take_extended_key_update(),
        }
    }

    /// See [`ConnectionCommon::confirm_extended_key_update`].
    pub fn confirm_extended_key_update(&mut self, generation: u64) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.confirm_extended_key_update(generation),
            Self::Server(conn) => conn.confirm_extended_key_update(generation),
        }
    }

    /// See [`ConnectionCommon::export_keying_material_at`].
    pub fn export_keying_material_at<T: AsMut<[u8]>>(
        &self,
        generation: u64,
        output: T,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<T, Error> {
        match self {
            Self::Client(conn) => {
                conn.export_keying_material_at(generation, output, label, context)
            }
            Self::Server(conn) => {
                conn.export_keying_material_at(generation, output, label, context)
            }
        }
    }

    /// See [`ConnectionCommon::discard_exporter`].
    pub fn discard_exporter(&mut self, generation: u64) -> bool {
        match self {
            Self::Client(conn) => conn.discard_exporter(generation),
            Self::Server(conn) => conn.discard_exporter(generation),
        }
    }
}
