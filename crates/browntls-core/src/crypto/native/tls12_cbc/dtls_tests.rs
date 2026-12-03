//! DTLS 1.2 record protection with the CBC suites: the Encrypt-then-MAC
//! MAC over `epoch || sequence_number` (RFC 6347 §4.1.2.1, RFC 7366 §3)
//! and, with a connection ID, the MAC input of RFC 9146 §5.2. Fixtures and
//! MAC inputs are built here with AES-CBC and HMAC directly, not with the
//! record transform under test.

use alloc::vec::Vec;

use browntls_crypto::hash::{Sha1, Sha256, Sha384};
use browntls_crypto::hmac::Hmac;
use browntls_crypto::tls_cbc::CbcBlockCipher as _;

use super::*;
use crate::msgs::message::OutboundChunks;

/// Epoch 1, sequence number 0x0102_0304_0506.
const NUMBER: u64 = 0x0001_0102_0304_0506;
const CID: &[u8] = &[0x41, 0, 0x42];
const DTLS12: [u8; 2] = [0xfe, 0xfd];

fn algs() -> [&'static AesCbcHmac; 4] {
    [
        &AES_128_CBC_SHA1,
        &AES_256_CBC_SHA1,
        &AES_128_CBC_SHA256,
        &AES_256_CBC_SHA384,
    ]
}

fn keys(alg: &AesCbcHmac) -> (Vec<u8>, Vec<u8>) {
    let shape = alg.key_block_shape();
    (
        alloc::vec![3u8; shape.mac_key_len],
        alloc::vec![9u8; shape.enc_key_len],
    )
}

fn pair(alg: &AesCbcHmac) -> (Box<dyn MessageEncrypter>, Box<dyn MessageDecrypter>) {
    let (mac_key, key) = keys(alg);
    let order = Tls12MacOrder::EncryptThenMac;
    (
        alg.encrypter(&mac_key, AeadKey::new(&key), order),
        alg.decrypter(&mac_key, AeadKey::new(&key), order),
    )
}

fn hmac(alg: &AesCbcHmac, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    fn go<H: browntls_crypto::hash::HashFunction>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = Hmac::<H>::new(key);
        for part in parts {
            m.update(part);
        }
        m.finalize().as_ref().to_vec()
    }
    match alg.mac {
        MacAlgorithm::HmacSha1 => go::<Sha1>(key, parts),
        MacAlgorithm::HmacSha256 => go::<Sha256>(key, parts),
        MacAlgorithm::HmacSha384 => go::<Sha384>(key, parts),
    }
}

/// RFC 9146 §5.2, written out field by field: sentinel, tls12_cid,
/// cid_length, tls12_cid, version, epoch, sequence_number, cid.
fn cid_mac_prefix(number: u64, cid: &[u8]) -> Vec<u8> {
    let mut prefix = alloc::vec![0xff; 8];
    prefix.extend_from_slice(&[25, cid.len() as u8, 25]);
    prefix.extend_from_slice(&DTLS12);
    prefix.extend_from_slice(&number.to_be_bytes());
    prefix.extend_from_slice(cid);
    prefix
}

/// RFC 6347 §4.1.2.1 with RFC 7366 §3: epoch, sequence number, type and
/// version.
fn plain_mac_prefix(number: u64, typ: u8) -> Vec<u8> {
    let mut prefix = number.to_be_bytes().to_vec();
    prefix.push(typ);
    prefix.extend_from_slice(&DTLS12);
    prefix
}

/// `IV || CBC(inner || padding) || MAC(prefix || length || IV || CBC)`,
/// with `pad` bytes of padding (including the length byte), all of value
/// `pad_value`.
fn fixture(alg: &AesCbcHmac, prefix: &[u8], inner: &[u8], pad: usize, pad_value: u8) -> Vec<u8> {
    fixture_padded(alg, prefix, inner, &alloc::vec![pad_value; pad])
}

/// [`fixture`] with the given padding bytes.
fn fixture_padded(alg: &AesCbcHmac, prefix: &[u8], inner: &[u8], padding: &[u8]) -> Vec<u8> {
    let (mac_key, key) = keys(alg);
    let iv = [0x5a; BLOCK_LEN];
    let mut text = inner.to_vec();
    text.extend_from_slice(padding);
    assert_eq!(text.len() % BLOCK_LEN, 0);
    AesCbcKey::new(&key).unwrap().cbc_encrypt(&iv, &mut text);
    let mut body = iv.to_vec();
    body.extend_from_slice(&text);
    let len = (body.len() as u16).to_be_bytes();
    let mac = hmac(alg, &mac_key, &[prefix, &len, &body]);
    body.extend_from_slice(&mac);
    body
}

/// Splits a sealed body, checks its MAC against `prefix` and returns the
/// decrypted `inner || padding`.
fn check_sealed(alg: &AesCbcHmac, prefix: &[u8], body: &[u8]) -> Vec<u8> {
    let (mac_key, key) = keys(alg);
    let h = alg.mac.mac_len();
    let (data, mac) = body.split_at(body.len() - h);
    let len = (data.len() as u16).to_be_bytes();
    assert_eq!(mac, &hmac(alg, &mac_key, &[prefix, &len, data])[..]);
    let (iv, text) = data.split_at(BLOCK_LEN);
    let mut text = text.to_vec();
    AesCbcKey::new(&key)
        .unwrap()
        .cbc_decrypt(iv.try_into().unwrap(), &mut text);
    let pad = usize::from(*text.last().unwrap()) + 1;
    assert!(
        text[text.len() - pad..]
            .iter()
            .all(|b| usize::from(*b) == pad - 1)
    );
    text.truncate(text.len() - pad);
    text
}

fn cid_message(body: &mut [u8]) -> InboundOpaqueMessage<'_> {
    InboundOpaqueMessage::new(ContentType::Tls12Cid, ProtocolVersion::DTLSv1_2, body)
}

fn plain(typ: ContentType, content: &[u8]) -> OutboundPlainMessage<'_> {
    OutboundPlainMessage {
        typ,
        version: ProtocolVersion::DTLSv1_2,
        payload: OutboundChunks::Single(content),
    }
}

#[test]
fn dtls_record_mac_covers_epoch_and_sequence_number() {
    for alg in algs() {
        let (mut enc, mut dec) = pair(alg);
        let content = b"dtls 1.2 cbc record";
        let sealed = enc
            .encrypt(plain(ContentType::ApplicationData, content), NUMBER)
            .unwrap();
        assert_eq!(sealed.typ, ContentType::ApplicationData);
        let body = sealed.payload.as_ref().to_vec();
        assert_eq!(body.len(), enc.encrypted_payload_len(content.len()));
        let prefix = plain_mac_prefix(NUMBER, 23);
        assert_eq!(check_sealed(alg, &prefix, &body), content);

        // An independently built record with the most padding opens.
        let pad = 16 - (content.len() % 16) + 15 * 16;
        let mut record = fixture(alg, &prefix, content, pad, (pad - 1) as u8);
        let opened = dec
            .decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::DTLSv1_2,
                    &mut record,
                ),
                NUMBER,
            )
            .unwrap();
        assert_eq!(opened.payload, content);

        // Another epoch, sequence number, type or version fails.
        for (number, typ, version) in [
            (
                NUMBER ^ (1 << 48),
                ContentType::ApplicationData,
                ProtocolVersion::DTLSv1_2,
            ),
            (
                NUMBER + 1,
                ContentType::ApplicationData,
                ProtocolVersion::DTLSv1_2,
            ),
            (NUMBER, ContentType::Handshake, ProtocolVersion::DTLSv1_2),
            (
                NUMBER,
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
            ),
        ] {
            let mut copy = body.clone();
            assert_eq!(
                dec.decrypt(InboundOpaqueMessage::new(typ, version, &mut copy), number)
                    .unwrap_err(),
                Error::DecryptError
            );
        }
    }
}

#[test]
fn cid_record_mac_follows_rfc9146_section_5_2() {
    for alg in algs() {
        let (mut enc, mut dec) = pair(alg);
        assert!(enc.supports_dtls12_cid() && dec.supports_dtls12_cid());
        assert_eq!(alg.dtls12_cid_support(), (true, true));
        let sealed = enc
            .encrypt_dtls12_cid(plain(ContentType::Handshake, b"hello"), NUMBER, CID, 3)
            .unwrap();
        assert_eq!(sealed.typ, ContentType::Tls12Cid);
        let body = sealed.payload.as_ref().to_vec();
        // DTLSInnerPlaintext: content, real type, zeros.
        assert_eq!(enc.encrypted_payload_len(9), body.len());
        let prefix = cid_mac_prefix(NUMBER, CID);
        assert_eq!(check_sealed(alg, &prefix, &body), b"hello\x16\0\0\0");

        let mut copy = body.clone();
        let opened = dec
            .decrypt_dtls12_cid(cid_message(&mut copy), NUMBER, CID)
            .unwrap();
        assert_eq!(opened.typ, ContentType::Handshake);
        assert_eq!(opened.payload, b"hello");
        assert_eq!(opened.record_plaintext_len(), 9);

        // Empty application data and a fixture with a full block of padding.
        let mut record = fixture(alg, &prefix, b"\x17\0", 14 + 16, 29);
        let opened = dec
            .decrypt_dtls12_cid(cid_message(&mut record), NUMBER, CID)
            .unwrap();
        assert_eq!(opened.typ, ContentType::ApplicationData);
        assert!(opened.payload.is_empty());
        assert_eq!(opened.record_plaintext_len(), 2);
    }
}

#[test]
fn cid_records_reject_every_change() {
    for alg in algs() {
        let (_, mut dec) = pair(alg);
        let prefix = cid_mac_prefix(NUMBER, CID);
        let inner = b"content\x17\0\0";
        let body = fixture(alg, &prefix, inner, 6, 5);
        let reject = |dec: &mut Box<dyn MessageDecrypter>, mut bad: Vec<u8>, seq, cid: &[u8]| {
            assert_eq!(
                dec.decrypt_dtls12_cid(cid_message(&mut bad), seq, cid)
                    .unwrap_err(),
                Error::DecryptError
            );
        };
        // Every MAC input field is authenticated.
        for i in 0..prefix.len() {
            let mut altered = prefix.clone();
            altered[i] ^= 1;
            reject(&mut dec, fixture(alg, &altered, inner, 6, 5), NUMBER, CID);
        }
        // The RFC 9146 §5.3 AEAD form (the inner length in place of the
        // ciphertext length) and the non-CID form are not accepted.
        let mut wrong = Vec::new();
        let (mac_key, key) = keys(alg);
        let iv = [1; BLOCK_LEN];
        let mut text = inner.to_vec();
        text.extend_from_slice(&[5; 6]);
        AesCbcKey::new(&key).unwrap().cbc_encrypt(&iv, &mut text);
        wrong.extend_from_slice(&iv);
        wrong.extend_from_slice(&text);
        let inner_len = (inner.len() as u16).to_be_bytes();
        let mac = hmac(alg, &mac_key, &[&prefix, &inner_len, &wrong]);
        wrong.extend_from_slice(&mac);
        reject(&mut dec, wrong, NUMBER, CID);
        reject(
            &mut dec,
            fixture(alg, &plain_mac_prefix(NUMBER, 25), inner, 6, 5),
            NUMBER,
            CID,
        );
        // IV, ciphertext and MAC bytes; truncation and extension.
        for i in 0..body.len() {
            let mut bad = body.clone();
            bad[i] ^= 0x80;
            reject(&mut dec, bad, NUMBER, CID);
        }
        for len in 0..body.len() {
            reject(&mut dec, body[..len].to_vec(), NUMBER, CID);
        }
        let mut extended = body.clone();
        extended.push(0);
        reject(&mut dec, extended, NUMBER, CID);
        // Sequence number, epoch and CID.
        for seq in [NUMBER ^ (1 << 48), NUMBER + 1] {
            reject(&mut dec, body.clone(), seq, CID);
        }
        reject(&mut dec, body.clone(), NUMBER, &CID[..2]);
        reject(&mut dec, body.clone(), NUMBER, &[]);
        // Authenticated but malformed: bad block padding, no content type,
        // an unknown inner type.
        for padding in [[5, 5, 4, 5, 5, 5], [5, 5, 5, 5, 5, 255], [0, 0, 0, 0, 0, 6]] {
            reject(
                &mut dec,
                fixture_padded(alg, &prefix, inner, &padding),
                NUMBER,
                CID,
            );
        }
        reject(&mut dec, fixture(alg, &prefix, &[0; 10], 6, 5), NUMBER, CID);
        reject(
            &mut dec,
            fixture(alg, &prefix, b"content\x19\0\0", 6, 5),
            NUMBER,
            CID,
        );
        // The plaintext type 25 is not opened as a CID record.
        let mut copy = body.clone();
        assert_eq!(
            dec.decrypt_dtls12_cid(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::DTLSv1_2,
                    &mut copy
                ),
                NUMBER,
                CID
            )
            .unwrap_err(),
            Error::DecryptError
        );
        let mut copy = body.clone();
        assert_eq!(
            dec.decrypt_dtls12_cid(cid_message(&mut copy), NUMBER, CID)
                .unwrap()
                .payload,
            b"content"
        );
    }
}

#[test]
fn cid_encryption_bounds() {
    let (mut enc, _) = pair(&AES_128_CBC_SHA256);
    let big = alloc::vec![0u8; MAX_PLAINTEXT_LEN];
    // The DTLSInnerPlaintext, type and padding included, is at most 2^14.
    for (content, padding) in [(&big[..MAX_PLAINTEXT_LEN - 1], 1), (&big[..], 0)] {
        assert_eq!(
            enc.encrypt_dtls12_cid(
                plain(ContentType::ApplicationData, content),
                NUMBER,
                CID,
                padding
            )
            .unwrap_err(),
            Error::EncryptError
        );
    }
    let max = enc
        .encrypt_dtls12_cid(
            plain(ContentType::ApplicationData, &big[..MAX_PLAINTEXT_LEN - 1]),
            NUMBER,
            CID,
            0,
        )
        .unwrap();
    assert_eq!(
        max.payload.len(),
        enc.encrypted_payload_len(MAX_PLAINTEXT_LEN)
    );
    for (typ, content, cid, version) in [
        (
            ContentType::Handshake,
            &b""[..],
            CID,
            ProtocolVersion::DTLSv1_2,
        ),
        (ContentType::Tls12Cid, b"x", CID, ProtocolVersion::DTLSv1_2),
        (
            ContentType::ApplicationData,
            b"x",
            &[][..],
            ProtocolVersion::DTLSv1_2,
        ),
        (
            ContentType::ApplicationData,
            b"x",
            CID,
            ProtocolVersion::TLSv1_2,
        ),
    ] {
        let msg = OutboundPlainMessage {
            typ,
            version,
            payload: OutboundChunks::Single(content),
        };
        assert_eq!(
            enc.encrypt_dtls12_cid(msg, NUMBER, cid, 0).unwrap_err(),
            Error::EncryptError
        );
    }
}

#[test]
fn mac_then_encrypt_has_no_cid_form() {
    for alg in algs() {
        let (mac_key, key) = keys(alg);
        let order = Tls12MacOrder::MacThenEncrypt;
        let mut enc = alg.encrypter(&mac_key, AeadKey::new(&key), order);
        let mut dec = alg.decrypter(&mac_key, AeadKey::new(&key), order);
        assert!(!enc.supports_dtls12_cid() && !dec.supports_dtls12_cid());
        assert_eq!(
            enc.encrypt_dtls12_cid(plain(ContentType::ApplicationData, b"x"), NUMBER, CID, 0)
                .unwrap_err(),
            Error::EncryptError
        );
        let mut body = fixture(alg, &cid_mac_prefix(NUMBER, CID), b"x\x17", 14, 13);
        assert_eq!(
            dec.decrypt_dtls12_cid(cid_message(&mut body), NUMBER, CID)
                .unwrap_err(),
            Error::DecryptError
        );
    }
}
