//! Keying material exporters (RFC 5705, RFC 9846 §7.5), secret
//! extraction, and traffic key updates (RFC 9846 §4.7.3) of a connection.

use super::{ConnectionCore, SideData};
use crate::enums::ProtocolVersion;
use crate::error::Error;
use crate::msgs::enums::KeyUpdateRequest;
use crate::suites::{ExtractedSecrets, PartiallyExtractedSecrets};

impl<Data: SideData> ConnectionCore<Data> {
    pub(crate) fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        if output.is_empty() {
            return Err(Error::general(
                "export_keying_material: output buffer is empty",
            ));
        }
        if context.is_some_and(|c| c.len() > usize::from(u16::MAX)) {
            return Err(Error::general("export_keying_material: context too long"));
        }
        match &self.state {
            Ok(state) => state.export_keying_material(output, label, context),
            Err(err) => Err(err.clone()),
        }
    }

    /// The early exporter (RFC 9846 §7.5); the body of
    /// `export_early_keying_material` on buffered, unbuffered, DTLS and QUIC
    /// connections.
    pub(crate) fn export_early_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        if output.is_empty() {
            return Err(Error::general(
                "export_early_keying_material: output buffer is empty",
            ));
        }
        if context.is_some_and(|c| c.len() > usize::from(u16::MAX)) {
            return Err(Error::general(
                "export_early_keying_material: context too long",
            ));
        }
        // Like the regular exporter, nothing is exported once the
        // connection has failed.
        if let Err(err) = &self.state {
            return Err(err.clone());
        }
        match &self.common_state.early_exporter {
            Some(exporter) => exporter.export_keying_material(output, label, context),
            None => Err(Error::General(
                "early exporter unavailable: 0-RTT was not offered, or was rejected".into(),
            )),
        }
    }

    pub(crate) fn dangerous_extract_secrets(self) -> Result<ExtractedSecrets, Error> {
        self.extracted_secrets()
    }

    /// The current secrets in the form the kernel takes, with the next
    /// sequence numbers.
    pub(crate) fn extracted_secrets(&self) -> Result<ExtractedSecrets, Error> {
        if !self.common_state.enable_secret_extraction {
            return Err(Error::general("Secret extraction is disabled"));
        }
        let st = match &self.state {
            Ok(st) => st,
            Err(err) => return Err(err.clone()),
        };
        let record_layer = &self.common_state.record_layer;
        let PartiallyExtractedSecrets { tx, rx } = st.extract_secrets()?;
        let (tx_seq, rx_seq) = (record_layer.write_seq(), record_layer.read_seq());
        Ok(match self.common_state.negotiated_version {
            // The kernel continues TLS 1.2 explicit nonces from the IV it is
            // given: hand it the next record's (`Nonce::tls12_explicit`).
            Some(ProtocolVersion::TLSv1_2) => ExtractedSecrets {
                tx: (tx_seq, tx.with_tls12_explicit_nonce_at(tx_seq)),
                rx: (rx_seq, rx.with_tls12_explicit_nonce_at(rx_seq)),
            },
            _ => ExtractedSecrets {
                tx: (tx_seq, tx),
                rx: (rx_seq, rx),
            },
        })
    }

    /// The public key refresh: rotates our write key and asks the peer to
    /// rotate theirs, unless an earlier request of ours is still unanswered
    /// (then only our key rotates). Fails once the RFC 9846 §4.7.3 epoch
    /// limit is reached.
    pub(crate) fn refresh_traffic_keys(&mut self) -> Result<(), Error> {
        let st = match &mut self.state {
            Ok(st) => st,
            Err(e) => return Err(e.clone()),
        };
        // RFC 9846 §6.1: nothing follows our close_notify.
        if self.common_state.has_sent_close_notify() {
            return Ok(());
        }
        let Some(request) = self
            .common_state
            .key_update_to_send(KeyUpdateRequest::UpdateRequested)
        else {
            return Err(Error::EncryptError);
        };
        st.send_key_update(&mut self.common_state, request)?;
        self.common_state.refresh_traffic_keys_pending = false;
        self.common_state.flush_plaintext();
        Ok(())
    }

    /// Sends the KeyUpdate that is due, if any: the single response owed to
    /// the peer's `update_requested` (RFC 9846 §4.7.3), or the refresh that
    /// the confidentiality limit asked for (RFC 9846 §5.5). Neither needs the
    /// peer to update its own key.
    ///
    /// At the epoch limit nothing is sent: the peer's flag is ignored as
    /// RFC 9846 §4.7.3 recommends, and a pending refresh turns into closure
    /// when the confidentiality limit is hit.
    ///
    /// Nothing is sent after our close_notify (RFC 9846 §6.1). A refresh
    /// that comes due before our state can send a KeyUpdate (a server's
    /// half-RTT data) stays pending until the handshake completes.
    pub(crate) fn maybe_send_key_update(&mut self) -> Result<(), Error> {
        let common = &mut self.common_state;
        if !common.key_update_owed && !common.refresh_traffic_keys_pending {
            return Ok(());
        }
        if common.has_sent_close_notify() {
            common.key_update_owed = false;
            common.refresh_traffic_keys_pending = false;
            return Ok(());
        }
        let Some(request) = common.key_update_to_send(KeyUpdateRequest::UpdateNotRequested) else {
            common.key_update_owed = false;
            common.refresh_traffic_keys_pending = false;
            return Ok(());
        };
        match &mut self.state {
            Ok(st) => match st.send_key_update(common, request) {
                Ok(()) => {
                    common.refresh_traffic_keys_pending = false;
                    // Plaintext held back for the refresh can go now.
                    common.flush_plaintext();
                    Ok(())
                }
                Err(Error::HandshakeNotComplete) => Ok(()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e.clone()),
        }
    }
}
