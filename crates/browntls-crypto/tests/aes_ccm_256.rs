//! The AES-256 TLS instances of AES-CCM, [`Aes256Ccm`] (16-byte tag) and
//! [`Aes256Ccm8`] (8-byte tag, RFC 6655 §6.2), on every AES backend
//! available at run time: the Wycheproof AES-256 vectors with 96-bit nonces,
//! differential runs against the RustCrypto `ccm` crate and the generic
//! [`AesCcm`], and tampering, zeroisation and length checks. `aes_ccm.rs`
//! covers the mode itself and the AES-128 instances.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aes_gcm::aes::Aes256;
use browntls_crypto::Error;
use browntls_crypto::aead::Aead;
use browntls_crypto::aes;
use browntls_crypto::ccm::{Aes256Ccm, Aes256Ccm8, AesCcm};
use ccm::aead::consts::{U8, U12};
use ccm::{AeadInOut, KeyInit};
use serde::Deserialize;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex")
}

fn backends() -> Vec<aes::Backend> {
    aes::Backend::ALL
        .into_iter()
        .filter(|b| b.is_available())
        .collect()
}

#[derive(Deserialize)]
struct WycheproofFile {
    #[serde(rename = "testGroups")]
    test_groups: Vec<WycheproofGroup>,
}

#[derive(Deserialize)]
struct WycheproofGroup {
    #[serde(rename = "ivSize")]
    iv_size: usize,
    #[serde(rename = "keySize")]
    key_size: usize,
    #[serde(rename = "tagSize")]
    tag_size: usize,
    tests: Vec<WycheproofTest>,
}

#[derive(Deserialize)]
struct WycheproofTest {
    #[serde(rename = "tcId")]
    tc_id: u32,
    key: String,
    iv: String,
    aad: String,
    msg: String,
    ct: String,
    tag: String,
    result: String,
}

/// `Aes256Ccm8` with `backend`, or `Aes256Ccm8::new` for `None`.
fn ccm8(key: &[u8; 32], backend: Option<aes::Backend>) -> Aes256Ccm8 {
    match backend {
        Some(backend) => Aes256Ccm8::with_backend(key, backend).unwrap(),
        None => Aes256Ccm8::new(key).unwrap(),
    }
}

/// Every Wycheproof AES-256 vector with a 96-bit nonce and a 64- or
/// 128-bit tag through the typed instances: valid ones seal to the
/// expected ciphertext and tag and open, invalid ones are refused with the
/// buffer zeroed.
#[test]
fn wycheproof_aes_256_ccm_with_96_bit_nonces() {
    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/wycheproof/aes_ccm_test.json"
    ))
    .expect("test vector file present");
    let file: WycheproofFile = serde_json::from_slice(&data).expect("valid JSON");
    let (mut ccm16, mut ccm8_count, mut invalid) = (0, 0, 0);
    for group in &file.test_groups {
        if group.key_size != 256 || group.iv_size != 96 {
            continue;
        }
        for t in &group.tests {
            let valid = match t.result.as_str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("tcId {} unexpected result {other}", t.tc_id),
            };
            let key: [u8; 32] = h(&t.key).try_into().unwrap();
            let nonce: [u8; 12] = h(&t.iv).try_into().unwrap();
            let (aad, pt, ct, tag) = (h(&t.aad), h(&t.msg), h(&t.ct), h(&t.tag));
            for backend in backends() {
                let what = format!("tcId {} {backend:?}", t.tc_id);
                let mut sealed = pt.clone();
                let mut opened = ct.clone();
                let (sealed_tag, opened_result) = match group.tag_size {
                    128 => {
                        // `Aes256Ccm` has no backend choice: the default.
                        let c = Aes256Ccm::new(&key).unwrap();
                        let sealed_tag = c.seal_in_place(&nonce, &aad, &mut sealed).unwrap();
                        let tag: [u8; 16] = tag.as_slice().try_into().unwrap();
                        let r = c.open_in_place(&nonce, &aad, &mut opened, &tag);
                        (sealed_tag.to_vec(), r)
                    }
                    64 => {
                        let c = ccm8(&key, Some(backend));
                        let sealed_tag = c.seal_in_place(&nonce, &aad, &mut sealed).unwrap();
                        let tag: [u8; 8] = tag.as_slice().try_into().unwrap();
                        let r = c.open_in_place(&nonce, &aad, &mut opened, &tag);
                        (sealed_tag.to_vec(), r)
                    }
                    _ => break,
                };
                if valid {
                    assert_eq!(hex::encode(&sealed), t.ct, "{what} ciphertext");
                    assert_eq!(hex::encode(&sealed_tag), t.tag, "{what} tag");
                    assert_eq!(opened_result, Ok(()), "{what} open");
                    assert_eq!(opened, pt, "{what} plaintext");
                } else {
                    assert_eq!(opened_result, Err(Error::DecryptFailed), "{what}");
                    assert!(opened.iter().all(|&b| b == 0), "{what} buffer zeroed");
                }
            }
            match (group.tag_size, valid) {
                (128, true) => ccm16 += 1,
                (64, true) => ccm8_count += 1,
                (128 | 64, false) => invalid += 1,
                _ => {}
            }
        }
    }
    // The AES-256 groups hold 51 valid and 27 invalid vectors with a
    // 128-bit tag and 8 valid ones with a 64-bit tag.
    assert_eq!((ccm16, ccm8_count, invalid), (51, 8, 27));
}

/// Random inputs: `Aes256Ccm8` on every backend matches the RustCrypto
/// `ccm` crate and the generic mode with an 8-byte tag, and each opens the
/// other's output.
#[test]
fn aes_256_ccm_8_matches_rustcrypto_and_the_generic_mode() {
    let mut state = 0x5eed_0256_ccc8_u64;
    let mut bytes = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect()
    };
    for (aad_len, pt_len) in [(0, 0), (13, 1), (13, 16), (13, 17), (0, 600), (31, 1024)] {
        let key: [u8; 32] = bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = bytes(12).try_into().unwrap();
        let aad = bytes(aad_len);
        let pt = bytes(pt_len);
        let what = format!("a={aad_len} p={pt_len}");

        let reference = ccm::Ccm::<Aes256, U8, U12>::new_from_slice(&key).unwrap();
        let mut expected = pt.clone();
        let expected_tag = reference
            .encrypt_inout_detached(&nonce.into(), &aad, expected.as_mut_slice().into())
            .unwrap();

        let mut generic = pt.clone();
        let mut generic_tag = [0u8; 8];
        AesCcm::new(&key)
            .unwrap()
            .seal_in_place(&nonce, &aad, &mut generic, &mut generic_tag)
            .unwrap();
        assert_eq!(
            (&generic, &generic_tag[..]),
            (&expected, &expected_tag[..]),
            "{what}"
        );

        for backend in backends().into_iter().map(Some).chain([None]) {
            let c = ccm8(&key, backend);
            let mut buf = pt.clone();
            let tag = c.seal_in_place(&nonce, &aad, &mut buf).unwrap();
            assert_eq!(buf, expected, "{what} {backend:?}");
            assert_eq!(tag[..], expected_tag[..], "{what} {backend:?}");
            c.open_in_place(&nonce, &aad, &mut buf, &tag).unwrap();
            assert_eq!(buf, pt, "{what} {backend:?}");

            // The reference opens what the instance sealed.
            let mut buf = expected.clone();
            reference
                .decrypt_inout_detached(&nonce.into(), &aad, buf.as_mut_slice().into(), &tag.into())
                .unwrap();
            assert_eq!(buf, pt, "{what} {backend:?}");
        }
    }
}

/// Any change to the ciphertext, tag, additional data or nonce is refused
/// and the buffer zeroed; key and length limits hold.
#[test]
fn aes_256_ccm_8_rejections_and_limits() {
    let key = [0x42; 32];
    let nonce = [7; 12];
    let aad = b"additional data";
    let pt = b"the plaintext of one TLS record".to_vec();
    for backend in backends() {
        let c = ccm8(&key, Some(backend));
        let mut ct = pt.clone();
        let tag = c.seal_in_place(&nonce, aad, &mut ct).unwrap();
        // The 16-byte-tag instance shares the keystream, not the tag.
        let mut ct16 = pt.clone();
        let tag16 = Aes256Ccm::new(&key)
            .unwrap()
            .seal_in_place(&nonce, aad, &mut ct16)
            .unwrap();
        assert_eq!(ct, ct16, "{backend:?}");
        assert_ne!(
            tag16[..8],
            tag,
            "{backend:?}: the tag length is bound into B_0"
        );

        let open = |nonce: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8; 8]| {
            let mut buf = ct.to_vec();
            let r = c.open_in_place(nonce, aad, &mut buf, tag);
            (r, buf)
        };
        let mut bad_ct = ct.clone();
        bad_ct[3] ^= 1;
        let mut bad_tag = tag;
        bad_tag[7] ^= 0x80;
        let mut bad_nonce = nonce;
        bad_nonce[11] ^= 1;
        for (r, buf) in [
            open(&nonce, aad, &bad_ct, &tag),
            open(&nonce, aad, &ct, &bad_tag),
            open(&bad_nonce, aad, &ct, &tag),
            open(&nonce, b"other data", &ct, &tag),
            open(&nonce, aad, &ct[..ct.len() - 1], &tag),
        ] {
            assert_eq!(r, Err(Error::DecryptFailed), "{backend:?}");
            assert!(buf.iter().all(|&b| b == 0), "{backend:?} buffer zeroed");
        }
        let (r, buf) = open(&nonce, aad, &ct, &tag);
        assert_eq!((r, buf), (Ok(()), pt.clone()), "{backend:?}");
    }

    assert_eq!((Aes256Ccm8::KEY_LEN, Aes256Ccm8::TAG_LEN), (32, 8));
    for len in [0usize, 16, 24, 31, 33] {
        assert_eq!(
            Aes256Ccm8::new(&vec![0; len]).err(),
            Some(Error::InvalidKey),
            "{len}"
        );
    }
    // q = 3 (12-byte nonce): P_MAX = 2^24 - 1 (RFC 6655 §6.2).
    let mut big = vec![0u8; 1 << 24];
    let c = Aes256Ccm8::new(&key).unwrap();
    assert_eq!(
        c.seal_in_place(&[0; 12], &[], &mut big),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        c.open_in_place(&[0; 12], &[], &mut big, &[0; 8]),
        Err(Error::InvalidLength)
    );
    for backend in aes::Backend::ALL {
        if !backend.is_available() {
            assert_eq!(
                Aes256Ccm8::with_backend(&key, backend).err(),
                Some(Error::Unsupported)
            );
        }
    }
}
