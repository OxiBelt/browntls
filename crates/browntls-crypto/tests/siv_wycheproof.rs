//! Wycheproof known-answer tests for AES-CMAC and AES-SIV-CMAC
//! ([`browntls_crypto::siv`]), every key size included: AES-CMAC with
//! 128-, 192- and 256-bit keys and AES-SIV-CMAC-256/384/512.

#![allow(clippy::unwrap_used, clippy::panic)]

use browntls_crypto::Error;
use browntls_crypto::siv::{AesSiv, TAG_LEN, aes_cmac};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File<G> {
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MacGroup {
    key_size: usize,
    tag_size: usize,
    tests: Vec<MacTest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MacTest {
    tc_id: u32,
    key: String,
    msg: String,
    tag: String,
    result: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SivGroup {
    key_size: usize,
    tests: Vec<SivTest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SivTest {
    tc_id: u32,
    key: String,
    aad: String,
    msg: String,
    ct: String,
    result: String,
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn wycheproof_aes_cmac() {
    let file: File<MacGroup> =
        serde_json::from_str(include_str!("data/wycheproof/aes_cmac_test.json")).unwrap();
    let mut counts = [0usize; 3];
    for group in file.test_groups {
        assert_eq!(group.tag_size, 8 * TAG_LEN);
        for t in group.tests {
            let key = h(&t.key);
            let (msg, tag) = (h(&t.msg), h(&t.tag));
            match (group.key_size, t.result.as_str()) {
                (128 | 192 | 256, "valid") => {
                    assert_eq!(aes_cmac(&key, &msg).unwrap()[..], tag[..], "tc {}", t.tc_id);
                    counts[0] += 1;
                }
                (128 | 192 | 256, "invalid") => {
                    assert_ne!(aes_cmac(&key, &msg).unwrap()[..], tag[..], "tc {}", t.tc_id);
                    counts[1] += 1;
                }
                (_, "invalid") => {
                    assert_eq!(
                        aes_cmac(&key, &msg),
                        Err(Error::InvalidKey),
                        "tc {}",
                        t.tc_id
                    );
                    counts[2] += 1;
                }
                other => panic!("tc {}: unexpected {other:?}", t.tc_id),
            }
        }
    }
    assert_eq!(counts, [63, 243, 5]);
}

#[test]
fn wycheproof_aes_siv_cmac() {
    let file: File<SivGroup> =
        serde_json::from_str(include_str!("data/wycheproof/aes_siv_cmac_test.json")).unwrap();
    let mut counts = [0usize; 2];
    for group in file.test_groups {
        assert!(matches!(group.key_size, 256 | 384 | 512));
        for t in group.tests {
            let key = h(&t.key);
            assert_eq!(key.len() * 8, group.key_size, "tc {}", t.tc_id);
            let siv = AesSiv::new(&key).unwrap();
            let (aad, msg, ct) = (h(&t.aad), h(&t.msg), h(&t.ct));
            let mut buf = msg.clone();
            let v = siv.seal_in_place(&[&aad], &mut buf).unwrap();
            let sealed: Vec<u8> = v.iter().chain(&buf).copied().collect();
            let opened = (ct.len() >= TAG_LEN).then(|| {
                let (tag, body) = ct.split_at(TAG_LEN);
                let mut body = body.to_vec();
                siv.open_in_place(&[&aad], tag.try_into().unwrap(), &mut body)
                    .map(|()| body)
            });
            match t.result.as_str() {
                "valid" => {
                    assert_eq!(sealed, ct, "tc {}", t.tc_id);
                    assert_eq!(opened, Some(Ok(msg)), "tc {}", t.tc_id);
                    counts[0] += 1;
                }
                "invalid" => {
                    assert_ne!(sealed, ct, "tc {}", t.tc_id);
                    assert!(
                        matches!(opened, None | Some(Err(Error::DecryptFailed))),
                        "tc {}",
                        t.tc_id
                    );
                    counts[1] += 1;
                }
                other => panic!("tc {}: unexpected {other}", t.tc_id),
            }
        }
    }
    assert_eq!(counts, [118, 324]);
}
