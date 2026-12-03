//! Shared RFC 9146 encoding, bounds and authenticated inner plaintext rules,
//! for AEAD (§5.3) and Encrypt-then-MAC block cipher (§5.2) records.
//! No socket, negotiation, replay or connection state belongs here.

use super::{
    InboundOpaqueMessage, InboundPlainMessage, OutboundChunks, OutboundOpaqueMessage,
    OutboundPlainMessage, seal_record,
};
use crate::enums::{ContentType, ProtocolVersion};
use crate::error::Error;
use crate::msgs::message::MAX_PLAINTEXT_LEN;

const TAG_LEN: usize = 16;
const AAD_PREFIX_LEN: usize = 8 + 1 + 1 + 1 + 2 + 8;
const MAX_CID_LEN: usize = 255;

/// RFC 9146 §5: `seq_num_placeholder || tls12_cid || cid_length ||
/// tls12_cid || version || epoch || sequence_number || cid`, the part
/// shared by the AEAD additional data (§5.3) and the Encrypt-then-MAC input
/// (§5.2), each of which appends its own length. Only `as_ref()`'s exact
/// prefix is used.
pub(crate) struct CidPrefix {
    bytes: [u8; AAD_PREFIX_LEN + MAX_CID_LEN + 2],
    len: usize,
}

impl CidPrefix {
    /// `seq` is `epoch || sequence_number`; the CID holds 1..=255 bytes
    /// (an empty CID means none, and RFC 9146 §5 must not be applied).
    pub(crate) fn new(version: ProtocolVersion, seq: u64, cid: &[u8]) -> Option<Self> {
        if version != ProtocolVersion::DTLSv1_2 || cid.is_empty() || cid.len() > MAX_CID_LEN {
            return None;
        }
        let mut prefix = Self {
            bytes: [0; AAD_PREFIX_LEN + MAX_CID_LEN + 2],
            len: AAD_PREFIX_LEN + cid.len(),
        };
        prefix.bytes[..8].fill(0xff);
        prefix.bytes[8] = ContentType::Tls12Cid.into();
        prefix.bytes[9] = cid.len() as u8;
        prefix.bytes[10] = ContentType::Tls12Cid.into();
        prefix.bytes[11..13].copy_from_slice(&version.to_array());
        prefix.bytes[13..21].copy_from_slice(&seq.to_be_bytes());
        prefix.bytes[21..prefix.len].copy_from_slice(cid);
        Some(prefix)
    }
}

impl AsRef<[u8]> for CidPrefix {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Fixed-capacity AAD (RFC 9146 §5.3): the prefix and
/// `length_of_DTLSInnerPlaintext`.
pub(crate) struct CidAad(CidPrefix);

impl CidAad {
    fn new(version: ProtocolVersion, seq: u64, cid: &[u8], inner_len: usize) -> Option<Self> {
        if !(1..=MAX_PLAINTEXT_LEN).contains(&inner_len) {
            return None;
        }
        let mut aad = CidPrefix::new(version, seq, cid)?;
        let end = aad.len + 2;
        aad.bytes[aad.len..end].copy_from_slice(&(inner_len as u16).to_be_bytes());
        aad.len = end;
        Some(Self(aad))
    }
}

impl AsRef<[u8]> for CidAad {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

fn valid_inner_type(typ: ContentType) -> bool {
    matches!(
        typ,
        ContentType::ChangeCipherSpec
            | ContentType::Alert
            | ContentType::Handshake
            | ContentType::ApplicationData
            | ContentType::Heartbeat
            | ContentType::ReturnRoutabilityCheck
    )
}

/// The content and `DTLSInnerPlaintext` lengths of `msg` with
/// `padding_len` zeros, once its inner type and content are checked. The
/// inner length is not bounded here.
pub(crate) fn cid_inner_len(
    msg: &OutboundPlainMessage<'_>,
    padding_len: usize,
) -> Result<(usize, usize), Error> {
    // Unlike `OutboundChunks::len`, this also rejects reversed ranges.
    let content_len = match &msg.payload {
        OutboundChunks::Single(bytes) => bytes.len(),
        OutboundChunks::Multiple { start, end, .. } => {
            end.checked_sub(*start).ok_or(Error::EncryptError)?
        }
    };
    if !valid_inner_type(msg.typ) || (content_len == 0 && msg.typ != ContentType::ApplicationData) {
        return Err(Error::EncryptError);
    }
    let inner_len = content_len
        .checked_add(1)
        .and_then(|len| len.checked_add(padding_len))
        .ok_or(Error::EncryptError)?;
    Ok((content_len, inner_len))
}

/// Builds only an encrypted body. The record layer owns DTLS framing.
pub(crate) fn seal_cid(
    msg: OutboundPlainMessage<'_>,
    seq: u64,
    cid: &[u8],
    padding_len: usize,
    explicit_len: usize,
    seal: impl FnOnce(&[u8], &mut [u8]) -> Result<(), Error>,
) -> Result<OutboundOpaqueMessage, Error> {
    let (content_len, inner_len) = cid_inner_len(&msg, padding_len)?;
    let aad = CidAad::new(msg.version, seq, cid, inner_len).ok_or(Error::EncryptError)?;
    let body_len = explicit_len + inner_len + TAG_LEN;
    seal_record(
        ContentType::Tls12Cid,
        msg.version,
        &msg.payload,
        explicit_len,
        body_len,
        |body| {
            // seal_record checks that all claimed content bytes exist before
            // extending the body with the type, padding and tag space.
            body[explicit_len + content_len] = msg.typ.into();
            seal(aad.as_ref(), body)
        },
    )
}

/// Checks framing and the encoded inner bound before attempting decryption.
pub(crate) fn open_cid_aad(
    msg: &InboundOpaqueMessage<'_>,
    seq: u64,
    cid: &[u8],
    explicit_len: usize,
) -> Result<(usize, CidAad), Error> {
    if msg.typ != ContentType::Tls12Cid {
        return Err(Error::DecryptError);
    }
    let inner_len = msg
        .payload
        .len()
        .checked_sub(explicit_len + TAG_LEN)
        .ok_or(Error::DecryptError)?;
    let aad = CidAad::new(msg.version, seq, cid, inner_len).ok_or(Error::DecryptError)?;
    Ok((inner_len, aad))
}

/// Called only after a successful tag check and removal of nonce/tag bytes.
pub(crate) fn unpad_cid(
    mut msg: InboundOpaqueMessage<'_>,
) -> Result<InboundPlainMessage<'_>, Error> {
    let inner_len = msg.payload.len();
    let type_pos = msg
        .payload
        .iter()
        .rposition(|byte| *byte != 0)
        .ok_or(Error::DecryptError)?;
    let typ = ContentType::from(msg.payload[type_pos]);
    if !valid_inner_type(typ) || (type_pos == 0 && typ != ContentType::ApplicationData) {
        return Err(Error::DecryptError);
    }
    msg.payload.truncate(type_pos);
    Ok(InboundPlainMessage::with_record_plaintext_len(
        typ,
        msg.version,
        msg.payload.into_inner(),
        inner_len,
    ))
}

#[cfg(test)]
pub(crate) mod tests;
