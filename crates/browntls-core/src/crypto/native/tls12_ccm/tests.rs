use alloc::vec::Vec;

use browntls_crypto::aead::Aead as _;

use super::*;
use crate::msgs::message::OutboundChunks;

const KEY: [u8; 16] = [9; 16];
const SALT: [u8; 4] = [1, 2, 3, 4];
const EXTRA: [u8; 8] = [2; 8];

fn inbound(typ: ContentType, wire: &mut [u8]) -> InboundOpaqueMessage<'_> {
    InboundOpaqueMessage::new(typ, ProtocolVersion::TLSv1_2, &mut wire[5..])
}

fn plain(payload: &[u8]) -> OutboundPlainMessage<'_> {
    OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::TLSv1_2,
        payload: OutboundChunks::Single(payload),
    }
}

fn roundtrip_and_rejections<V: Variant>(alg: &Tls12Ccm<V>) {
    let shape = alg.key_block_shape();
    assert_eq!(
        (
            shape.enc_key_len,
            shape.fixed_iv_len,
            shape.explicit_nonce_len
        ),
        (16, 4, 8)
    );
    let mut enc = alg.encrypter(AeadKey::new(&KEY), &SALT, &EXTRA);
    let mut dec = alg.decrypter(AeadKey::new(&KEY), &SALT);

    let wire = enc.encrypt(plain(b"tls 1.2 payload"), 7).unwrap().encode();
    assert_eq!(wire.len(), 5 + 8 + 15 + V::TAG_LEN);
    // The explicit nonce is `extra + seq`, in clear before the text.
    assert_eq!(&wire[5..13], &[2, 2, 2, 2, 2, 2, 2, 9]);

    for i in 5..wire.len() {
        let mut t = wire.clone();
        t[i] ^= 0x80;
        let mut dec = alg.decrypter(AeadKey::new(&KEY), &SALT);
        assert_eq!(
            dec.decrypt(inbound(ContentType::ApplicationData, &mut t), 7)
                .unwrap_err(),
            Error::DecryptError
        );
    }
    // The content type and the sequence number are authenticated.
    let mut copy = wire.clone();
    assert!(
        dec.decrypt(inbound(ContentType::Handshake, &mut copy), 7)
            .is_err()
    );
    let mut copy = wire.clone();
    assert!(
        dec.decrypt(inbound(ContentType::ApplicationData, &mut copy), 8)
            .is_err()
    );

    let mut dec = alg.decrypter(AeadKey::new(&KEY), &SALT);
    let mut copy = wire.clone();
    let opened = dec
        .decrypt(inbound(ContentType::ApplicationData, &mut copy), 7)
        .unwrap();
    assert_eq!(opened.payload, b"tls 1.2 payload");

    let mut short = alloc::vec![0u8; 5 + 8 + V::TAG_LEN - 1];
    assert_eq!(
        dec.decrypt(inbound(ContentType::ApplicationData, &mut short), 0)
            .unwrap_err(),
        Error::DecryptError
    );
    let mut huge = alloc::vec![0u8; 5 + 8 + MAX_PLAINTEXT_LEN + 1 + V::TAG_LEN];
    assert_eq!(
        dec.decrypt(inbound(ContentType::ApplicationData, &mut huge), 0)
            .unwrap_err(),
        Error::PeerSentOversizedRecord
    );

    // encrypt_into writes the same record.
    let mut out = alloc::vec![0u8; wire.len()];
    let mut enc = alg.encrypter(AeadKey::new(&KEY), &SALT, &EXTRA);
    let n = enc
        .encrypt_into(plain(b"tls 1.2 payload"), 7, &mut out)
        .unwrap();
    assert_eq!(&out[..n], &wire[..]);
}

#[test]
fn ccm_roundtrip_and_rejections() {
    roundtrip_and_rejections(&AES_128_CCM);
}

#[test]
fn ccm_8_roundtrip_and_rejections() {
    roundtrip_and_rejections(&AES_128_CCM_8);
}

/// The record is `explicit || CCM(salt || explicit, aad, text) || tag`
/// with RFC 5246's additional data (RFC 6655 §3).
#[test]
fn record_matches_rfc6655_construction() {
    let mut enc = AES_128_CCM.encrypter(AeadKey::new(&KEY), &SALT, &EXTRA);
    let wire = enc.encrypt(plain(b"hello"), 3).unwrap().encode();

    let mut nonce = [0u8; NONCE_LEN];
    nonce[..4].copy_from_slice(&SALT);
    nonce[4..].copy_from_slice(&[2, 2, 2, 2, 2, 2, 2, 5]);
    let aad = make_tls12_aad(3, ContentType::ApplicationData, ProtocolVersion::TLSv1_2, 5);
    let mut text = *b"hello";
    let tag = <Aes128Ccm as browntls_crypto::aead::Aead>::new(&KEY)
        .unwrap()
        .seal_in_place(&nonce, &aad, &mut text)
        .unwrap();
    let mut expected: Vec<u8> = Vec::new();
    expected.extend_from_slice(&nonce[4..]);
    expected.extend_from_slice(&text);
    expected.extend_from_slice(&tag);
    assert_eq!(&wire[5..], &expected[..]);
}

#[test]
fn integrity_limit_retires_the_key() {
    let mut enc = AES_128_CCM_8.encrypter(AeadKey::new(&KEY), &SALT, &EXTRA);
    let good = enc.encrypt(plain(b"x"), 0).unwrap().encode();
    let mut dec = AES_128_CCM_8.decrypter(AeadKey::new(&KEY), &SALT);
    for _ in 0..<Aes128Ccm8 as Variant>::INTEGRITY_LIMIT {
        assert!(!dec.integrity_limit_reached());
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(
            dec.decrypt(inbound(ContentType::ApplicationData, &mut bad), 0)
                .is_err()
        );
    }
    assert!(dec.integrity_limit_reached());
    // Even a genuine record is refused now.
    let mut copy = good.clone();
    assert!(
        dec.decrypt(inbound(ContentType::ApplicationData, &mut copy), 0)
            .is_err()
    );
}

#[test]
fn connection_ids_with_the_full_tag_only() {
    assert_eq!(AES_128_CCM.dtls12_cid_support(), (true, true));
    assert_eq!(AES_128_CCM_8.dtls12_cid_support(), (false, false));

    let msg = OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::DTLSv1_2,
        payload: OutboundChunks::Single(b"cid payload"),
    };
    let mut enc = AES_128_CCM.encrypter(AeadKey::new(&KEY), &SALT, &EXTRA);
    assert!(enc.supports_dtls12_cid());
    let sealed = enc.encrypt_dtls12_cid(msg, 5, &[7, 7], 3).unwrap();
    assert_eq!(sealed.typ, ContentType::Tls12Cid);
    let mut payload = sealed.payload.as_ref().to_vec();
    let mut dec = AES_128_CCM.decrypter(AeadKey::new(&KEY), &SALT);
    assert!(dec.supports_dtls12_cid());
    let opened = dec
        .decrypt_dtls12_cid(
            InboundOpaqueMessage::new(
                ContentType::Tls12Cid,
                ProtocolVersion::DTLSv1_2,
                &mut payload,
            ),
            5,
            &[7, 7],
        )
        .unwrap();
    assert_eq!(opened.typ, ContentType::ApplicationData);
    assert_eq!(opened.payload, b"cid payload");

    let msg = OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::DTLSv1_2,
        payload: OutboundChunks::Single(b"x"),
    };
    let mut enc = AES_128_CCM_8.encrypter(AeadKey::new(&KEY), &SALT, &EXTRA);
    assert!(!enc.supports_dtls12_cid());
    assert!(enc.encrypt_dtls12_cid(msg, 0, &[1], 0).is_err());
}

#[test]
fn key_extraction_maps_ccm_and_refuses_ccm_8() {
    match AES_128_CCM.extract_keys(AeadKey::new(&KEY), &SALT, &[9; 8]) {
        Ok(ConnectionTrafficSecrets::Aes128Ccm { key, iv }) => {
            assert_eq!(key.as_ref(), KEY);
            assert_eq!(iv.as_ref(), [1, 2, 3, 4, 9, 9, 9, 9, 9, 9, 9, 9]);
        }
        _ => panic!("wrong variant"),
    }
    assert!(
        AES_128_CCM_8
            .extract_keys(AeadKey::new(&KEY), &SALT, &[9; 8])
            .is_err()
    );
}

#[test]
fn wrong_key_length_yields_inert_cipher() {
    let mut enc = AES_128_CCM.encrypter(AeadKey::new(&[0u8; 5]), &SALT, &EXTRA);
    assert!(enc.encrypt(plain(b"x"), 0).is_err());
}
