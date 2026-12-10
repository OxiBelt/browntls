//! Known-answer tests of the HashSLH-DSA construction in
//! `common/slh_dsa.rs` against NIST ACVP vectors
//! (`tests/data/acvp/`, see `tests/data/README.md`).
//!
//! The RFC 9909 certificate tests sign and verify with the test helper
//! itself, so they would still pass if the helper built the FIPS 205
//! Algorithm 23 message `0x01 || len(ctx) || ctx || OID(SHA-256) ||
//! SHA-256(M)` wrongly on both sides. These vectors pin it from outside:
//! an SLH-DSA-SHA2-128f signature with a SHA2-256 pre-hash and a non-empty
//! context (`sigVer` tcId 25), and a deterministic one (`sigGen` tcId 14)
//! that the helper must reproduce octet for octet.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/ml_dsa.rs"]
mod ml_dsa;
#[path = "common/slh_dsa.rs"]
mod slh_dsa;
#[path = "common/x509_builder.rs"]
mod x509;

use ::slh_dsa::{Sha2_128f, SigningKey};
use serde_json::Value;
use sha2::Digest as _;
use slh_dsa::{hash_slh_sign_sha256, hash_slh_verify_sha256};

const VECTORS: &str = include_str!("data/acvp/SLH-DSA-SHA2-128f-HashSLH-DSA-SHA256.json");

/// SHA-256 of the trimmed vector file, as `tests/data/README.md` records.
const VECTORS_SHA256: &str = "f229cbd28e08052abca6dc6002f4981703dba2b0de40d4c081b25426ae6239b5";

/// One ACVP test case with its group's parameters checked: a valid
/// `sigVer` signature, or a deterministic `sigGen` one.
struct Case {
    pk: Vec<u8>,
    sk: Option<Vec<u8>>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
}

fn hex_field(test: &Value, name: &str) -> Vec<u8> {
    hex::decode(test[name].as_str().unwrap()).unwrap()
}

fn case(mode: &str, tc_id: u64) -> Case {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    let doc = &all[mode];
    assert_eq!(doc["algorithm"], "SLH-DSA");
    assert_eq!(doc["mode"], mode);
    assert_eq!(doc["revision"], "FIPS205");
    for group in doc["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            if test["tcId"] != tc_id {
                continue;
            }
            assert_eq!(group["parameterSet"], "SLH-DSA-SHA2-128f");
            assert_eq!(group["signatureInterface"], "external");
            assert_eq!(group["preHash"], "preHash");
            assert_eq!(test["hashAlg"], "SHA2-256");
            match mode {
                "sigGen" => assert_eq!(group["deterministic"], true),
                _ => assert_eq!(test["testPassed"], true),
            }
            return Case {
                pk: hex_field(test, "pk"),
                sk: test.get("sk").map(|_| hex_field(test, "sk")),
                message: hex_field(test, "message"),
                context: hex_field(test, "context"),
                signature: hex_field(test, "signature"),
            };
        }
    }
    panic!("{mode} tcId {tc_id} not found");
}

#[test]
fn vector_file_is_the_recorded_one() {
    assert_eq!(
        hex::encode(sha2::Sha256::digest(VECTORS.as_bytes())),
        VECTORS_SHA256
    );
}

/// `sigVer` tcId 25: a valid signature with a 68-octet context.
#[test]
fn acvp_sig_ver_hash_sha256_with_context() {
    let tc = case("sigVer", 25);
    assert_eq!(tc.context.len(), 68);
    assert_eq!(tc.signature.len(), 17088);
    assert!(hash_slh_verify_sha256::<Sha2_128f>(
        &tc.pk,
        &tc.message,
        &tc.context,
        &tc.signature
    ));

    // The same signature fails as pure SLH-DSA, with the empty or another
    // context, and over another message.
    assert!(!hash_slh_verify_sha256::<Sha2_128f>(
        &tc.pk,
        &tc.message,
        &[],
        &tc.signature
    ));
    let mut ctx = tc.context.clone();
    ctx[0] ^= 1;
    assert!(!hash_slh_verify_sha256::<Sha2_128f>(
        &tc.pk,
        &tc.message,
        &ctx,
        &tc.signature
    ));
    let mut msg = tc.message.clone();
    msg[0] ^= 1;
    assert!(!hash_slh_verify_sha256::<Sha2_128f>(
        &tc.pk,
        &msg,
        &tc.context,
        &tc.signature
    ));
    let vk = ::slh_dsa::VerifyingKey::<Sha2_128f>::try_from(tc.pk.as_slice()).unwrap();
    let sig = ::slh_dsa::Signature::<Sha2_128f>::try_from(tc.signature.as_slice()).unwrap();
    assert!(
        vk.try_verify_with_context(&tc.message, &tc.context, &sig)
            .is_err()
    );
}

/// `sigGen` tcId 14: deterministic signing with a 224-octet context
/// reproduces the expected signature, which then verifies.
#[test]
fn acvp_sig_gen_hash_sha256_deterministic() {
    let tc = case("sigGen", 14);
    assert_eq!(tc.context.len(), 224);
    let key = SigningKey::<Sha2_128f>::try_from(tc.sk.as_deref().unwrap()).unwrap();
    let vk: &::slh_dsa::VerifyingKey<Sha2_128f> = key.as_ref();
    assert_eq!(vk.to_bytes().as_slice(), tc.pk.as_slice());

    let sig = hash_slh_sign_sha256(&key, &tc.message, &tc.context, None);
    assert_eq!(sig.to_bytes().as_slice(), tc.signature.as_slice());
    assert!(hash_slh_verify_sha256::<Sha2_128f>(
        &tc.pk,
        &tc.message,
        &tc.context,
        &tc.signature
    ));
}
