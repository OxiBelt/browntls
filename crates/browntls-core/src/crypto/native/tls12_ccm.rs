//! AES-CCM record protection for TLS 1.2 and DTLS 1.2 (RFC 6655 §3), as
//! the `PSK` AES-CCM suites of RFC 6655 §4 and the `ECDHE_PSK` AES-CCM
//! suites of RFC 8442 use it.
//!
//! The nonce is that of AES-GCM in TLS 1.2 (RFC 5288 §3): a 4-byte salt from
//! the key block followed by an 8-byte explicit nonce, carried in clear in
//! front of each record; the additional data is RFC 5246's. The tag is 16
//! bytes (AEAD_AES_128_CCM, AEAD_AES_256_CCM) or 8 (AEAD_AES_128_CCM_8,
//! AEAD_AES_256_CCM_8).
//!
//! The decrypter counts the records that fail authentication under its key
//! and stops accepting records at the integrity limit of RFC 9147
//! Appendix B (2^7 for the 8-byte tag), as the TLS 1.3 CCM record
//! protection does (see `ccm`). A TLS 1.2 connection ends at the first
//! failure, but DTLS 1.2 discards records that fail (RFC 6347 §4.1.2.7),
//! so the limit is what bounds forgery attempts there.
//!
//! RFC 9146 connection IDs are supported with the 16-byte tag only. Kernel
//! TLS offload takes AES-128-CCM keys, but no AES-256 key and no 8-byte
//! tag.

use alloc::boxed::Box;
use core::fmt;
use core::marker::PhantomData;

use browntls_crypto::ccm::{Aes128Ccm, Aes128Ccm8, Aes256Ccm, Aes256Ccm8};

use super::ccm::{CONFIDENTIALITY_LIMIT, Variant};
use super::tls12::{GCM_EXPLICIT_NONCE_LEN, GCM_FIXED_IV_LEN, gcm_iv, padded};
use crate::crypto::cipher::dtls12::{open_cid_aad, seal_cid, unpad_cid};
use crate::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, NONCE_LEN, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad, seal_record, seal_record_into,
};
use crate::enums::{ContentType, ProtocolVersion};
use crate::error::Error;
use crate::msgs::message::MAX_PLAINTEXT_LEN;
use crate::suites::ConnectionTrafficSecrets;

/// Records under one AES-CCM key (RFC 9147 Appendix B.1).
pub(crate) const CCM_CONFIDENTIALITY_LIMIT: u64 = CONFIDENTIALITY_LIMIT;

/// The tag length the RFC 9146 record helpers work with.
const CID_TAG_LEN: usize = 16;

/// AES-CCM over a CCM [`Variant`] in TLS 1.2.
pub(crate) struct Tls12Ccm<V>(PhantomData<V>);

pub(crate) static AES_128_CCM: Tls12Ccm<Aes128Ccm> = Tls12Ccm(PhantomData);
pub(crate) static AES_128_CCM_8: Tls12Ccm<Aes128Ccm8> = Tls12Ccm(PhantomData);
/// AES-256-CCM, for the RFC 6655 `PSK` suite and the TLS-PWD suites (RFC
/// 8492 §5).
pub(crate) static AES_256_CCM: Tls12Ccm<Aes256Ccm> = Tls12Ccm(PhantomData);
/// AES-256-CCM-8, for `TLS_PSK_WITH_AES_256_CCM_8` (RFC 6655 §4).
pub(crate) static AES_256_CCM_8: Tls12Ccm<Aes256Ccm8> = Tls12Ccm(PhantomData);

impl<V: Variant> Tls12AeadAlgorithm for Tls12Ccm<V> {
    fn dtls12_cid_support(&self) -> (bool, bool) {
        let cid = V::TAG_LEN == CID_TAG_LEN;
        (cid, cid)
    }

    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        // As for AES-GCM: record `seq` takes the explicit nonce
        // `extra + seq` (see `Nonce::tls12_explicit`).
        match V::new(key.as_ref()) {
            Ok(cipher) => Box::new(Encrypter {
                cipher,
                iv: gcm_iv(iv, extra),
            }),
            Err(_) => <dyn MessageEncrypter>::invalid(),
        }
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        match V::new(key.as_ref()) {
            Ok(cipher) => Box::new(Decrypter {
                cipher,
                fixed: padded(iv),
                failures: 0,
            }),
            Err(_) => <dyn MessageDecrypter>::invalid(),
        }
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            mac_key_len: 0,
            enc_key_len: V::KEY_LEN,
            fixed_iv_len: GCM_FIXED_IV_LEN,
            explicit_nonce_len: GCM_EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        V::KIND
            .map(|kind| kind.secrets(key, gcm_iv(iv, explicit)))
            .ok_or(UnsupportedOperationError)
    }
}

impl<V: Variant> fmt::Debug for Tls12Ccm<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tls12Ccm(tag_len: {})", V::TAG_LEN)
    }
}

/// Seals records under one write key; the expanded key is zeroised on drop
/// by `browntls-crypto`, the IV by [`Iv`].
struct Encrypter<V> {
    cipher: V,
    iv: Iv,
}

impl<V: Variant> Encrypter<V> {
    /// Seals `body`: the explicit nonce, then the text, then the tag. With
    /// `aad` the additional data is given (RFC 9146); otherwise RFC 5246's.
    fn seal(
        &self,
        typ: ContentType,
        version: ProtocolVersion,
        seq: u64,
        aad: Option<&[u8]>,
        body: &mut [u8],
    ) -> Result<(), Error> {
        let nonce = Nonce::tls12_explicit(&self.iv, seq);
        let text_len = body
            .len()
            .checked_sub(GCM_EXPLICIT_NONCE_LEN + V::TAG_LEN)
            .ok_or(Error::EncryptError)?;
        let (explicit, rest) = body
            .split_at_mut_checked(GCM_EXPLICIT_NONCE_LEN)
            .ok_or(Error::EncryptError)?;
        explicit.copy_from_slice(&nonce.0[GCM_FIXED_IV_LEN..]);
        let (text, tag) = rest
            .split_at_mut_checked(text_len)
            .ok_or(Error::EncryptError)?;
        let tls12_aad;
        let aad = match aad {
            Some(aad) => aad,
            None => {
                tls12_aad = make_tls12_aad(seq, typ, version, text_len);
                &tls12_aad[..]
            }
        };
        self.cipher
            .seal(&nonce.0, aad, text, tag)
            .map_err(|_| Error::EncryptError)
    }
}

impl<V: Variant> MessageEncrypter for Encrypter<V> {
    fn supports_dtls12_cid(&self) -> bool {
        V::TAG_LEN == CID_TAG_LEN
    }

    fn encrypt_dtls12_cid(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
        cid: &[u8],
        padding_len: usize,
    ) -> Result<OutboundOpaqueMessage, Error> {
        if V::TAG_LEN != CID_TAG_LEN {
            return Err(Error::EncryptError);
        }
        let (typ, version) = (msg.typ, msg.version);
        seal_cid(
            msg,
            seq,
            cid,
            padding_len,
            GCM_EXPLICIT_NONCE_LEN,
            |aad, body| self.seal(typ, version, seq, Some(aad), body),
        )
    }

    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let body_len = self.encrypted_payload_len(msg.payload.len());
        seal_record(
            msg.typ,
            msg.version,
            &msg.payload,
            GCM_EXPLICIT_NONCE_LEN,
            body_len,
            |body| self.seal(msg.typ, msg.version, seq, None, body),
        )
    }

    fn encrypt_into(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let body_len = self.encrypted_payload_len(msg.payload.len());
        seal_record_into(
            msg.typ,
            msg.version,
            &msg.payload,
            GCM_EXPLICIT_NONCE_LEN,
            body_len,
            out,
            |body| self.seal(msg.typ, msg.version, seq, None, body),
        )
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_EXPLICIT_NONCE_LEN + V::TAG_LEN
    }
}

/// Opens records under one read key, counting authentication failures
/// against the integrity limit.
struct Decrypter<V> {
    cipher: V,
    fixed: [u8; GCM_FIXED_IV_LEN],
    failures: u64,
}

impl<V: Variant> Decrypter<V> {
    /// Opens `payload` (explicit nonce, text, tag) in place with `aad` and
    /// returns the text length.
    fn open(&mut self, payload: &mut [u8], aad: &[u8]) -> Result<usize, Error> {
        // RFC 9147 Appendix B: once the integrity limit is reached, no
        // further forgery attempt under this key is evaluated.
        if self.failures >= V::INTEGRITY_LIMIT {
            return Err(Error::DecryptError);
        }
        let text_len = payload
            .len()
            .checked_sub(GCM_EXPLICIT_NONCE_LEN + V::TAG_LEN)
            .ok_or(Error::DecryptError)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..GCM_FIXED_IV_LEN].copy_from_slice(&self.fixed);
        nonce[GCM_FIXED_IV_LEN..].copy_from_slice(&payload[..GCM_EXPLICIT_NONCE_LEN]);
        let (text, tag) = payload[GCM_EXPLICIT_NONCE_LEN..].split_at_mut(text_len);
        if self.cipher.open(&nonce, aad, text, tag).is_err() {
            self.failures += 1;
            return Err(Error::DecryptError);
        }
        Ok(text_len)
    }
}

impl<V: Variant> MessageDecrypter for Decrypter<V> {
    fn supports_dtls12_cid(&self) -> bool {
        V::TAG_LEN == CID_TAG_LEN
    }

    fn decrypt_dtls12_cid<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
        cid: &[u8],
    ) -> Result<InboundPlainMessage<'a>, Error> {
        if V::TAG_LEN != CID_TAG_LEN {
            return Err(Error::DecryptError);
        }
        let (inner_len, aad) = open_cid_aad(&msg, seq, cid, GCM_EXPLICIT_NONCE_LEN)?;
        self.open(&mut msg.payload[..], aad.as_ref())?;
        msg.payload.consume_prefix(GCM_EXPLICIT_NONCE_LEN);
        msg.payload.truncate(inner_len);
        unpad_cid(msg)
    }

    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let plain_len = msg
            .payload
            .len()
            .checked_sub(GCM_EXPLICIT_NONCE_LEN + V::TAG_LEN)
            .ok_or(Error::DecryptError)?;
        if plain_len > MAX_PLAINTEXT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);
        self.open(&mut msg.payload[..], &aad)?;
        msg.payload.consume_prefix(GCM_EXPLICIT_NONCE_LEN);
        msg.payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }

    fn integrity_limit_reached(&self) -> bool {
        self.failures >= V::INTEGRITY_LIMIT
    }
}

#[cfg(test)]
#[path = "tls12_ccm/tests.rs"]
mod tests;
