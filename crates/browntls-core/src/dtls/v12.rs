//! DTLS 1.2 record adaptation. Cipher operations reuse the selected
//! provider; their explicit sequence input includes the epoch (RFC 6347
//! section 4.1.2 and RFC 7905 section 2).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

use super::cid::AuthenticatedRecord;
use super::replay::ReplayWindow;
use super::state::{Dtls, Incoming, WriteEpoch};
use super::wire::{self, RecordNumber};
use crate::crypto::cipher::{MessageDecrypter, MessageEncrypter};
use crate::enums::{AlertDescription, ContentType, ProtocolVersion};
use crate::error::{Error, InvalidMessage};
use crate::hash_hs::HandshakeHash;
use crate::msgs::enums::AlertLevel;
use crate::msgs::message::{
    InboundOpaqueMessage, MAX_PLAINTEXT_LEN, Message, MessagePayload, OutboundChunks,
    OutboundPlainMessage,
};

/// The largest cipher block of a DTLS 1.2 block cipher suite (AES).
const MAX_BLOCK_LEN: usize = 16;

pub(super) struct State {
    pub(super) enc: Option<Box<dyn MessageEncrypter>>,
    dec: Option<Box<dyn MessageDecrypter>>,
    pub(super) read_active: bool,
    pub(super) ccs_pending: bool,
    pub(super) resuming: bool,
    /// The first sequence number the sending keys may not use.
    pub(super) limit: u64,
    failures: u64,
    window: ReplayWindow,
}

impl Default for State {
    fn default() -> Self {
        Self {
            enc: None,
            dec: None,
            read_active: false,
            ccs_pending: false,
            resuming: false,
            limit: 0,
            failures: 0,
            window: ReplayWindow::new(),
        }
    }
}

/// The unfragmented twelve-byte handshake header and body used by
/// Finished, EMS and CertificateVerify, independent of wire fragmentation.
pub(crate) fn canonical(encoded: &[u8], seq: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded.len() + 8);
    if encoded.len() < 4 {
        return out;
    }
    out.extend_from_slice(&encoded[..4]);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&[0; 3]);
    out.extend_from_slice(&encoded[1..4]);
    out.extend_from_slice(&encoded[4..]);
    out
}

impl crate::common_state::CommonState {
    /// Hash an outgoing TLS 1.2 message with the sequence it will be queued
    /// under. Queueing immediately follows this at each call site.
    pub(crate) fn hash_tls12(&self, transcript: &mut HandshakeHash, m: &Message<'_>) {
        match (&self.dtls, &m.payload) {
            (Some(dtls), MessagePayload::Handshake { encoded, .. }) => {
                transcript.add(&canonical(encoded.bytes(), dtls.out.next_send_seq()));
            }
            (None, _) => {
                transcript.add_message(m);
            }
            _ => {}
        }
    }
}

impl Dtls {
    pub(crate) fn set_v12_resuming(&mut self) {
        self.v12.resuming = true;
    }

    pub(crate) fn prepare_v12(
        &mut self,
        enc: Box<dyn MessageEncrypter>,
        dec: Box<dyn MessageDecrypter>,
        limit: u64,
        mac_then_encrypt: bool,
    ) {
        // RFC 9146 §5.1 and RFC 6347 MAC-then-encrypt are not used: a block
        // cipher needs Encrypt-then-MAC (RFC 7366) over DTLS.
        if mac_then_encrypt
            || (!self.cid.outbound().is_empty() && !enc.supports_dtls12_cid())
            || (self.cid.receive_len() != 0 && !dec.supports_dtls12_cid())
        {
            self.broken = true;
            return;
        }
        self.v12.enc = Some(enc);
        self.v12.dec = Some(dec);
        self.v12.limit = limit.min(wire::MAX_SEQ);
    }

    /// The most content one epoch-1 record carries within `space`. Block
    /// cipher padding makes the record grow in steps of a block, so the
    /// answer lies within a block either side of the room an empty record
    /// leaves; an AEAD record grows with its content alone.
    pub(super) fn v12_record_room(&self, space: usize) -> Option<usize> {
        let overhead = self.record_len(1, 0)?;
        let estimate = space.checked_sub(overhead)?;
        let mut room = estimate
            .saturating_add(MAX_BLOCK_LEN - 1)
            .min(self.outbound_content_limit(1));
        for _ in 0..2 * MAX_BLOCK_LEN {
            if self.record_len(1, room).is_some_and(|len| len <= space) {
                return Some(room);
            }
            room = room.checked_sub(1)?;
        }
        None
    }

    pub(crate) fn activate_v12_write(&mut self) {
        self.write.push(WriteEpoch {
            epoch: 1,
            keys: None,
            next_seq: 0,
        });
    }

    pub(crate) fn activate_v12_read(&mut self) {
        self.v12.ccs_pending = false;
        self.v12.read_active = true;
    }

    pub(crate) fn take_v12_ccs(&mut self) -> bool {
        core::mem::take(&mut self.v12.ccs_pending)
    }

    pub(super) fn seal_v12(
        &mut self,
        out: &mut Vec<u8>,
        typ: ContentType,
        content: &[u8],
    ) -> Result<RecordNumber, Error> {
        let seq = self.write.last().ok_or(Error::EncryptError)?.next_seq;
        let cid = self.cid.outbound();
        if seq >= self.v12.limit || content.len() > MAX_PLAINTEXT_LEN - usize::from(!cid.is_empty())
        {
            return Err(Error::EncryptError);
        }
        // Consume the number even if the provider fails.
        self.write.last_mut().ok_or(Error::EncryptError)?.next_seq += 1;
        let message = OutboundPlainMessage {
            typ,
            version: ProtocolVersion::DTLSv1_2,
            payload: OutboundChunks::Single(content),
        };
        let enc = self.v12.enc.as_mut().ok_or(Error::EncryptError)?;
        let nonce = (1u64 << 48) | seq;
        let record = if cid.is_empty() {
            enc.encrypt(message, nonce)?
        } else {
            enc.encrypt_dtls12_cid(message, nonce, cid, 0)?
        };
        let body = record.payload.as_ref();
        let len = u16::try_from(body.len()).map_err(|_| Error::EncryptError)?;
        if cid.is_empty() {
            wire::put_plaintext_header(out, typ, ProtocolVersion::DTLSv1_2, 1, seq, len);
        } else {
            wire::put_v12_cid_header(out, seq, cid, len);
        }
        out.extend_from_slice(body);
        Ok(RecordNumber { epoch: 1, seq })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn read_v12(
        &mut self,
        typ: ContentType,
        version: ProtocolVersion,
        epoch: u16,
        seq: u64,
        datagram: &mut [u8],
        header: Range<usize>,
        cid: Option<Range<usize>>,
        body: Range<usize>,
        handshaking: bool,
    ) -> Result<Incoming, Error> {
        if epoch == 0 {
            if body.len() > 16_384 {
                return Ok(Incoming::Handled);
            }
            if typ == ContentType::ChangeCipherSpec
                && datagram[body.clone()] == [1]
                && !self.v12.read_active
                && handshaking
            {
                self.v12.ccs_pending = true;
                return Ok(Incoming::ChangeCipherSpec);
            }
            return self.read_plaintext(
                typ,
                RecordNumber { epoch: 0, seq },
                &datagram[body],
                handshaking,
            );
        }
        if epoch != 1
            || version != ProtocolVersion::DTLSv1_2
            || !self.v12.read_active
            || !self.v12.window.is_new(seq)
        {
            return Ok(Incoming::Handled);
        }
        let Some(dec) = &mut self.v12.dec else {
            return Ok(Incoming::Handled);
        };
        let record_end = body.end;
        let base_ptr = datagram.as_ptr() as usize;
        let (prefix, ciphertext) = datagram.split_at_mut(body.start);
        let id = cid.map(|r| &prefix[header.start + r.start..header.start + r.end]);
        let message = InboundOpaqueMessage::new(typ, version, &mut ciphertext[..body.len()]);
        let nonce = (u64::from(epoch) << 48) | seq;
        let opened = if let Some(id) = id {
            dec.decrypt_dtls12_cid(message, nonce, id)
        } else {
            dec.decrypt(message, nonce)
        };
        let plain = match opened {
            Ok(plain) => plain,
            Err(_) => {
                self.v12.failures = self.v12.failures.saturating_add(1);
                // The same conservative ceiling as the DTLS 1.3 adapter
                // for AES-GCM and ChaCha20-Poly1305 (RFC 9147 section 4.5.3).
                if dec.integrity_limit_reached() || self.v12.failures >= (1 << 36) {
                    return Err(Error::DecryptError);
                }
                return Ok(Incoming::Handled);
            }
        };
        // TLS 1.2 AEAD decryptors remove an explicit nonce from the front.
        let start = (plain.payload.as_ptr() as usize)
            .checked_sub(base_ptr)
            .ok_or(InvalidMessage::MessageTooShort)?;
        let len = plain.payload.len();
        let typ = plain.typ;
        if start < body.start
            || start.checked_add(len).is_none_or(|end| end > record_end)
            || len > 16_384
        {
            return Err(InvalidMessage::MessageTooShort.into());
        }
        self.check_inbound_record_size_limit(plain.record_plaintext_len())?;
        self.v12.window.mark(seq);
        self.peer_authenticated = true;
        let number = RecordNumber { epoch: 1, seq };
        self.authenticated_record = Some(AuthenticatedRecord::new(
            header.start..body.end,
            number,
            id.unwrap_or_default().to_vec(),
            self.v12.window.highest() == Some(seq),
        ));
        let content = &datagram[start..start + len];
        match typ {
            ContentType::ReturnRoutabilityCheck if self.rrc_negotiated && !handshaking => {
                if let Some(metadata) = &mut self.authenticated_record {
                    metadata.set_rrc_payload(start..start + len);
                }
                Ok(Incoming::Handled)
            }
            ContentType::Handshake => {
                self.read_handshake_fragments(content, number, true)?;
                Ok(Incoming::Handled)
            }
            ContentType::Alert => match content {
                [level, description] => Ok(Incoming::Alert(
                    AlertLevel::from(*level),
                    AlertDescription::from(*description),
                )),
                _ => Err(InvalidMessage::MessageTooShort.into()),
            },
            ContentType::Heartbeat if self.heartbeat && !handshaking => {
                Ok(Incoming::Heartbeat(start..start + len))
            }
            ContentType::ApplicationData if !handshaking => {
                // Authenticated application data acknowledges the final
                // flight, but whenever the peer's application sends: no
                // round-trip time sample.
                self.out.flight_acknowledged_implicitly(false);
                Ok(Incoming::ApplicationData(start..start + len))
            }
            _ => Ok(Incoming::Handled),
        }
    }
}

/// Repeat the original ClientHello with a legacy cookie, preserving random,
/// extensions and key shares. The initial hello and HVR are not hashed.
pub(crate) fn retry_client_hello(
    common: &mut crate::common_state::CommonState,
    body: &[u8],
) -> Result<crate::hash_hs::HandshakeHashBuffer, Error> {
    use crate::msgs::base::Payload;
    use crate::msgs::codec::Reader;
    use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
    let dtls = common
        .dtls
        .as_mut()
        .filter(|d| d.allows(ProtocolVersion::TLSv1_2))
        .ok_or_else(|| Error::General("unexpected HelloVerifyRequest".into()))?;
    if body.len() < 4
        || !matches!(&body[..2], [0xfe, 0xff] | [0xfe, 0xfd])
        || usize::from(body[2]) != body.len() - 3
    {
        return Err(InvalidMessage::MessageTooShort.into());
    }
    // Byte for byte the first hello, so that what the parser does not keep
    // (GREASE and other unknown extensions) is repeated too.
    let encoded = with_legacy_cookie(&dtls.client_hello, &body[3..])
        .ok_or(InvalidMessage::MessageTooShort)?;
    let parsed =
        HandshakeMessagePayload::read_dtls(&mut Reader::init(&encoded), ProtocolVersion::TLSv1_2)?;
    if !matches!(parsed.0, HandshakePayload::ClientHello(_)) {
        return Err(InvalidMessage::MessageTooShort.into());
    }
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::Handshake {
            parsed,
            encoded: Payload::Borrowed(&encoded),
        },
    };
    let mut buffer = crate::hash_hs::HandshakeHashBuffer::new();
    buffer.set_client_auth_enabled();
    buffer.add_message(&m);
    dtls.queue_handshake(&encoded);
    Ok(buffer)
}

/// The ClientHello `hello` (its four-byte header and body) with `cookie`
/// as its legacy cookie (RFC 6347 §4.2.1) and without the `pre_shared_key`,
/// `psk_key_exchange_modes` and `early_data` extensions: a DTLS 1.2 retry
/// must not carry TLS 1.3 PSK binders made over the first hello, and there
/// is no early data without a PSK (RFC 9846 §4.3.10). Everything else is
/// kept as it was, in order. `None` if `hello` is malformed.
fn with_legacy_cookie(hello: &[u8], cookie: &[u8]) -> Option<Vec<u8>> {
    const PRE_SHARED_KEY: u16 = 0x0029;
    const EARLY_DATA: u16 = 0x002a;
    const PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
    let u16_at = |at: usize| -> Option<usize> {
        Some(usize::from(u16::from_be_bytes([
            *hello.get(at)?,
            *hello.get(at + 1)?,
        ])))
    };
    // Header, version and random, then the session ID.
    let session_id = 4 + 2 + 32;
    let cookie_at = session_id + 1 + usize::from(*hello.get(session_id)?);
    let suites = cookie_at + 1 + usize::from(*hello.get(cookie_at)?);
    let compression = suites + 2 + u16_at(suites)?;
    let extensions = compression + 1 + usize::from(*hello.get(compression)?);
    let end = extensions + 2 + u16_at(extensions)?;
    if end != hello.len() || cookie.len() > usize::from(u8::MAX) {
        return None;
    }
    let mut kept = Vec::with_capacity(end - extensions);
    let mut at = extensions + 2;
    while at < end {
        let next = at + 4 + u16_at(at + 2)?;
        if next > end {
            return None;
        }
        if !matches!(
            u16_at(at)? as u16,
            PRE_SHARED_KEY | EARLY_DATA | PSK_KEY_EXCHANGE_MODES
        ) {
            kept.extend_from_slice(&hello[at..next]);
        }
        at = next;
    }
    let mut out = Vec::with_capacity(hello.len() + cookie.len());
    out.extend_from_slice(&hello[..cookie_at]);
    out.push(cookie.len() as u8);
    out.extend_from_slice(cookie);
    out.extend_from_slice(&hello[suites..extensions]);
    out.extend_from_slice(&u16::try_from(kept.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&kept);
    let len = u32::try_from(out.len() - 4).ok()?;
    out[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn retried_hello_keeps_every_extension_but_the_tls13_psk_ones() {
        // Header, version, random, an empty session ID and cookie, one
        // suite, null compression, then a GREASE extension, psk modes,
        // early_data, supported_versions and pre_shared_key.
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[0, 0, 0, 2, 0x13, 0x01, 1, 0]);
        let exts: &[u8] = &[
            0x1a, 0x1a, 0, 0, // GREASE
            0, 0x2d, 0, 2, 1, 1, // psk_key_exchange_modes
            0, 0x2a, 0, 0, // early_data
            0, 0x2b, 0, 3, 2, 0xfe, 0xfc, // supported_versions
            0, 0x29, 0, 1, 9, // pre_shared_key (truncated stand-in)
        ];
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(exts);
        let mut hello = vec![1, 0, 0, body.len() as u8];
        hello.extend_from_slice(&body);

        let retried = with_legacy_cookie(&hello, &[0xc0, 0x0c]).unwrap();
        let mut expected = vec![0xfe, 0xfd];
        expected.extend_from_slice(&[7; 32]);
        expected.extend_from_slice(&[0, 2, 0xc0, 0x0c, 0, 2, 0x13, 0x01, 1, 0]);
        let kept: &[u8] = &[0x1a, 0x1a, 0, 0, 0, 0x2b, 0, 3, 2, 0xfe, 0xfc];
        expected.extend_from_slice(&(kept.len() as u16).to_be_bytes());
        expected.extend_from_slice(kept);
        let mut message = vec![1, 0, 0, expected.len() as u8];
        message.extend_from_slice(&expected);
        assert_eq!(retried, message);

        // A cookie already there is replaced; anything malformed refused.
        assert_eq!(
            with_legacy_cookie(&retried, &[0xc0, 0x0c]).unwrap(),
            message
        );
        assert_eq!(with_legacy_cookie(&hello[..hello.len() - 1], &[1]), None);
        assert_eq!(with_legacy_cookie(&hello, &[0; 256]), None);
        let mut long = hello.clone();
        long.push(0);
        assert_eq!(with_legacy_cookie(&long, &[1]), None);
    }

    #[test]
    fn transcript_header_is_unfragmented_and_preserves_message_sequence() {
        let encoded = [20, 0, 0, 3, 4, 5, 6];
        assert_eq!(
            canonical(&encoded, 0x1234),
            [20, 0, 0, 3, 0x12, 0x34, 0, 0, 0, 0, 0, 3, 4, 5, 6]
        );
        assert_eq!(
            canonical(&[14, 0, 0, 0], 2),
            [14, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0]
        );
    }
}
