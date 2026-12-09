#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_lossless
)]
//! Wycheproof vectors for brainpoolP256r1 / brainpoolP384r1 ECDH and ECDSA.
//!
//! Files (unmodified, Apache-2.0, C2SP/wycheproof `testvectors_v1`; commit
//! and checksums in `data/wycheproof/README.md`):
//! `ecdh_brainpoolP{256,384}r1_test.json` (SPKI-encoded peer keys, including
//! compressed points, explicit curve parameters, wrong curves, invalid-curve
//! attacks and malformed ASN.1),
//! `ecdsa_brainpoolP256r1_sha256_test.json`,
//! `ecdsa_brainpoolP384r1_sha384_test.json` (DER signatures) and their
//! `_p1363` counterparts (fixed-size `r || s` signatures).

use browntls_crypto::brainpool::{bp256, bp384};
use browntls_crypto::hash::HashAlgorithm;
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/wycheproof/");
    let data = std::fs::read(format!("{path}{name}")).expect("vector file present");
    serde_json::from_slice(&data).expect("valid JSON")
}

fn hex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

/// Normalises a Wycheproof private key (an unsigned integer of any length) to
/// the fixed big-endian scalar encoding, or `None` when it does not fit.
fn fixed_scalar(private: &[u8], len: usize) -> Option<Vec<u8>> {
    let skip = private.iter().take_while(|&&b| b == 0).count();
    let mag = &private[skip..];
    if mag.len() > len {
        return None;
    }
    let mut out = vec![0u8; len - mag.len()];
    out.extend_from_slice(mag);
    Some(out)
}

fn sha(name: &str) -> HashAlgorithm {
    match name {
        "SHA-256" => HashAlgorithm::Sha256,
        "SHA-384" => HashAlgorithm::Sha384,
        "SHA-512" => HashAlgorithm::Sha512,
        other => panic!("unexpected hash {other}"),
    }
}

macro_rules! wycheproof_curve {
    (
        $curve:ident,
        ecdh = ($ecdh_test:ident, $ecdh_file:literal),
        der = ($der_test:ident, $der_file:literal),
        p1363 = ($p1363_test:ident, $p1363_file:literal)
    ) => {
        #[test]
        fn $ecdh_test() {
            let doc = load($ecdh_file);
            assert_eq!(doc["algorithm"], "ECDH");
            let mut valid = 0usize;
            let mut invalid = 0usize;
            let mut acceptable_ok = 0usize;
            let mut acceptable_rejected = 0usize;
            let mut compressed = 0usize;
            for group in doc["testGroups"].as_array().unwrap() {
                assert_eq!(group["encoding"], "asn");
                for t in group["tests"].as_array().unwrap() {
                    let id = t["tcId"].as_u64().unwrap();
                    let comment = t["comment"].as_str().unwrap_or("");
                    let result = t["result"].as_str().unwrap();
                    let public = hex(&t["public"]);
                    let private = hex(&t["private"]);
                    let shared = hex(&t["shared"]);
                    let outcome = (|| -> Result<Vec<u8>, browntls_crypto::Error> {
                        let peer = $curve::PublicKey::from_spki_der(&public)?;
                        let d = fixed_scalar(&private, $curve::FIELD_LEN)
                            .ok_or(browntls_crypto::Error::InvalidKey)?;
                        let sk = $curve::SecretKey::from_bytes(&d)?;
                        Ok(sk.diffie_hellman(&peer)?.to_vec())
                    })();
                    let flags = t["flags"].as_array().unwrap();
                    if flags.iter().any(|f| f == "CompressedPublic") && outcome.is_ok() {
                        compressed += 1;
                    }
                    match (result, outcome) {
                        ("valid", Ok(got)) => {
                            assert_eq!(got, shared, "tcId {id} ({comment}): wrong shared secret");
                            valid += 1;
                        }
                        ("valid", Err(e)) => {
                            panic!("tcId {id} ({comment}): rejected valid case: {e}")
                        }
                        ("invalid", Ok(_)) => {
                            panic!("tcId {id} ({comment}): accepted invalid case")
                        }
                        ("invalid", Err(_)) => invalid += 1,
                        ("acceptable", Ok(got)) => {
                            assert_eq!(got, shared, "tcId {id} ({comment}): wrong shared secret");
                            acceptable_ok += 1;
                        }
                        ("acceptable", Err(_)) => acceptable_rejected += 1,
                        (other, _) => panic!("tcId {id}: unknown result {other}"),
                    }
                }
            }
            assert_eq!(
                valid + invalid + acceptable_ok + acceptable_rejected,
                doc["numberOfTests"].as_u64().unwrap() as usize
            );
            assert!(valid > 100 && invalid > 0, "unexpected distribution");
            assert!(compressed > 0, "no compressed point decoded");
            eprintln!(
                "{}: {valid} valid, {invalid} invalid, {acceptable_ok} acceptable accepted, \
                 {acceptable_rejected} acceptable rejected",
                $ecdh_file
            );
        }

        #[test]
        fn $der_test() {
            let doc = load($der_file);
            assert_eq!(doc["algorithm"], "ECDSA");
            let mut valid = 0usize;
            let mut invalid = 0usize;
            for group in doc["testGroups"].as_array().unwrap() {
                let hash = sha(group["sha"].as_str().unwrap());
                let pk_bytes = hex(&group["publicKey"]["uncompressed"]);
                let pk = $curve::PublicKey::from_sec1_bytes(&pk_bytes).expect("valid public key");
                let pk_der = $curve::PublicKey::from_spki_der(&hex(&group["publicKeyDer"]))
                    .expect("valid SPKI");
                assert_eq!(pk, pk_der);
                assert_eq!(pk.to_uncompressed().as_slice(), pk_bytes.as_slice());
                let mut spki = [0u8; $curve::SPKI_MAX_LEN];
                let n = pk.to_spki_der(&mut spki).unwrap();
                assert_eq!($curve::PublicKey::from_spki_der(&spki[..n]).unwrap(), pk);
                for t in group["tests"].as_array().unwrap() {
                    let id = t["tcId"].as_u64().unwrap();
                    let comment = t["comment"].as_str().unwrap_or("");
                    let msg = hex(&t["msg"]);
                    let sig = hex(&t["sig"]);
                    let ok = $curve::verify(&pk, hash, &msg, &sig).is_ok();
                    match t["result"].as_str().unwrap() {
                        "valid" => {
                            assert!(ok, "tcId {id} ({comment}): rejected valid signature");
                            // The fixed form must round-trip and verify too.
                            let parsed = $curve::Signature::from_der(&sig).unwrap();
                            assert_eq!(parsed.as_der(), sig.as_slice(), "non-canonical DER");
                            $curve::verify_fixed(&pk, hash, &msg, parsed.fixed()).unwrap();
                            let digest = browntls_crypto::hash::DynHash::digest(hash, &msg);
                            $curve::verify_prehashed(&pk, digest.as_ref(), &sig).unwrap();
                            valid += 1;
                        }
                        "invalid" => {
                            assert!(!ok, "tcId {id} ({comment}): accepted invalid signature");
                            invalid += 1;
                        }
                        other => panic!("tcId {id}: unknown result {other}"),
                    }
                }
            }
            assert_eq!(
                valid + invalid,
                doc["numberOfTests"].as_u64().unwrap() as usize
            );
            assert!(valid > 50 && invalid > 200, "unexpected distribution");
            eprintln!("{}: {valid} valid, {invalid} invalid", $der_file);
        }

        #[test]
        fn $p1363_test() {
            let doc = load($p1363_file);
            assert_eq!(doc["algorithm"], "ECDSA");
            let mut valid = 0usize;
            let mut invalid = 0usize;
            for group in doc["testGroups"].as_array().unwrap() {
                let hash = sha(group["sha"].as_str().unwrap());
                let pk_bytes = hex(&group["publicKey"]["uncompressed"]);
                let pk = $curve::PublicKey::from_sec1_bytes(&pk_bytes).expect("valid public key");
                for t in group["tests"].as_array().unwrap() {
                    let id = t["tcId"].as_u64().unwrap();
                    let comment = t["comment"].as_str().unwrap_or("");
                    let msg = hex(&t["msg"]);
                    let sig = hex(&t["sig"]);
                    let ok = $curve::verify_fixed(&pk, hash, &msg, &sig).is_ok();
                    match t["result"].as_str().unwrap() {
                        "valid" => {
                            assert!(ok, "tcId {id} ({comment}): rejected valid signature");
                            let parsed = $curve::Signature::from_fixed(&sig).unwrap();
                            assert_eq!(parsed.fixed().as_slice(), sig.as_slice());
                            $curve::verify(&pk, hash, &msg, parsed.as_der()).unwrap();
                            valid += 1;
                        }
                        "invalid" => {
                            assert!(!ok, "tcId {id} ({comment}): accepted invalid signature");
                            invalid += 1;
                        }
                        other => panic!("tcId {id}: unknown result {other}"),
                    }
                }
            }
            assert_eq!(
                valid + invalid,
                doc["numberOfTests"].as_u64().unwrap() as usize
            );
            assert!(valid > 50 && invalid > 50, "unexpected distribution");
            eprintln!("{}: {valid} valid, {invalid} invalid", $p1363_file);
        }
    };
}

wycheproof_curve!(
    bp256,
    ecdh = (ecdh_bp256, "ecdh_brainpoolP256r1_test.json"),
    der = (ecdsa_bp256, "ecdsa_brainpoolP256r1_sha256_test.json"),
    p1363 = (
        ecdsa_p1363_bp256,
        "ecdsa_brainpoolP256r1_sha256_p1363_test.json"
    )
);
wycheproof_curve!(
    bp384,
    ecdh = (ecdh_bp384, "ecdh_brainpoolP384r1_test.json"),
    der = (ecdsa_bp384, "ecdsa_brainpoolP384r1_sha384_test.json"),
    p1363 = (
        ecdsa_p1363_bp384,
        "ecdsa_brainpoolP384r1_sha384_p1363_test.json"
    )
);
