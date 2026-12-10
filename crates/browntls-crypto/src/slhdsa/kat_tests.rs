//! Known-answer tests: NIST ACVP SLH-DSA vectors for all twelve parameter
//! sets.
//!
//! `tests/data/acvp-slhdsa/` holds a trimmed copy of the ACVP-Server
//! SLH-DSA `internalProjection.json` files; see the README there for
//! provenance and the trimming rule. Every group kept is run: key
//! generation, signature generation through the internal interface
//! ([`slh_sign_internal`]), the external pure interface and the external
//! HashSLH-DSA interface, deterministic and hedged, and signature
//! verification with its negative cases.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::format;
use std::fs;
use std::string::String;
use std::vec;
use std::vec::Vec;

use serde_json::Value;

use super::{
    Algorithm, ParameterSet, PreHash, SigningKey, VerifyingKey, slh_keygen_internal,
    slh_sign_internal, slh_verify_internal,
};
use crate::Error;
use crate::rand::FixedRng;

fn load(name: &str) -> Value {
    let path = format!(
        "{}/tests/data/acvp-slhdsa/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap()
}

fn hex_of(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap_or("")).unwrap()
}

fn set_of(g: &Value) -> ParameterSet {
    let name = g["parameterSet"].as_str().unwrap();
    *ParameterSet::ALL
        .iter()
        .find(|s| s.name() == name)
        .unwrap_or_else(|| panic!("unknown parameter set {name}"))
}

/// The pre-hash function of an ACVP `hashAlg`, `None` for one this crate
/// does not implement (the trimmed files have none of those).
fn pre_hash(name: &str) -> Option<PreHash> {
    Some(match name {
        "SHA2-224" => PreHash::Sha224,
        "SHA2-256" => PreHash::Sha256,
        "SHA2-384" => PreHash::Sha384,
        "SHA2-512" => PreHash::Sha512,
        "SHA3-256" => PreHash::Sha3_256,
        "SHA3-384" => PreHash::Sha3_384,
        "SHA3-512" => PreHash::Sha3_512,
        "SHAKE-128" => PreHash::Shake128,
        "SHAKE-256" => PreHash::Shake256,
        _ => return None,
    })
}

/// The interface of an ACVP group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Interface {
    /// `slh_sign_internal` / `slh_verify_internal` on `M'`.
    Internal,
    /// Pure SLH-DSA with a context.
    Pure,
    /// HashSLH-DSA with a context.
    PreHash,
}

fn interface(g: &Value) -> Interface {
    match (
        g["signatureInterface"].as_str().unwrap(),
        g["preHash"].as_str().unwrap(),
    ) {
        ("internal", "none") => Interface::Internal,
        ("external", "pure") => Interface::Pure,
        ("external", "preHash") => Interface::PreHash,
        other => panic!("unexpected group {other:?}"),
    }
}

/// The algorithm of an external test case.
fn algorithm(set: ParameterSet, iface: Interface, t: &Value) -> Algorithm {
    match iface {
        Interface::Pure => Algorithm::pure(set),
        Interface::PreHash => {
            Algorithm::hash_with(set, pre_hash(t["hashAlg"].as_str().unwrap()).unwrap())
        }
        Interface::Internal => panic!("internal interface has no algorithm"),
    }
}

#[test]
fn acvp_keygen() {
    let v = load("SLH-DSA-keyGen-FIPS205.json");
    let mut sets = BTreeSet::new();
    let mut count = 0;
    for g in v["testGroups"].as_array().unwrap() {
        let set = set_of(g);
        sets.insert(set.name());
        for t in g["tests"].as_array().unwrap() {
            let id = &t["tcId"];
            let (sk_seed, sk_prf, pk_seed) =
                (hex_of(t, "skSeed"), hex_of(t, "skPrf"), hex_of(t, "pkSeed"));
            let mut sk = vec![0u8; set.signing_key_len()];
            assert_eq!(
                slh_keygen_internal(set, &sk_seed, &sk_prf, &pk_seed, &mut sk),
                Ok(set.signing_key_len())
            );
            assert_eq!(sk, hex_of(t, "sk"), "tcId {id}");
            let key =
                SigningKey::from_seeds(Algorithm::pure(set), &sk_seed, &sk_prf, &pk_seed).unwrap();
            assert_eq!(key.as_bytes(), hex_of(t, "sk"), "tcId {id}");
            assert_eq!(key.verifying_key().as_bytes(), hex_of(t, "pk"), "tcId {id}");
            // The loader's PK.root check accepts the key.
            let loaded = SigningKey::from_bytes(Algorithm::pure(set), &sk).unwrap();
            assert_eq!(loaded.verifying_key(), key.verifying_key(), "tcId {id}");
            count += 1;
        }
    }
    assert_eq!((sets.len(), count), (12, 120));
}

fn acvp_siggen_case(g: &Value, t: &Value) {
    let id = &t["tcId"];
    let set = set_of(g);
    let iface = interface(g);
    let deterministic = g["deterministic"].as_bool().unwrap();
    let (sk, msg) = (hex_of(t, "sk"), hex_of(t, "message"));
    let addrnd = if deterministic {
        assert!(t.get("additionalRandomness").is_none());
        None
    } else {
        Some(hex_of(t, "additionalRandomness"))
    };
    let expected = hex_of(t, "signature");
    let mut sig = vec![0u8; set.signature_len()];
    let pk = &sk[2 * set.n()..];
    if iface == Interface::Internal {
        let len = slh_sign_internal(set, &msg, &sk, addrnd.as_deref(), &mut sig).unwrap();
        assert_eq!(len, set.signature_len());
        assert_eq!(sig, expected, "tcId {id}");
        slh_verify_internal(set, &msg, &sig, pk).unwrap();
        return;
    }
    let ctx = hex_of(t, "context");
    let key = SigningKey::from_bytes(algorithm(set, iface, t), &sk).unwrap();
    let len = match &addrnd {
        // The hedged API with a source that yields exactly `addrnd`.
        Some(r) => key.sign_into(&msg, &ctx, &FixedRng::new(r), &mut sig),
        None => key.sign_deterministic_into(&msg, &ctx, &mut sig),
    }
    .unwrap();
    assert_eq!(len, set.signature_len());
    assert_eq!(sig, expected, "tcId {id}");
    key.verifying_key().verify(&msg, &ctx, &sig).unwrap();
}

#[test]
fn acvp_siggen() {
    let v = load("SLH-DSA-sigGen-FIPS205.json");
    let mut seen = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    let mut sets = BTreeSet::new();
    let mut cases = 0;
    for g in v["testGroups"].as_array().unwrap() {
        let iface = interface(g);
        sets.insert(set_of(g).name());
        seen.insert((iface, g["deterministic"].as_bool().unwrap()));
        for t in g["tests"].as_array().unwrap() {
            if iface == Interface::PreHash {
                hashes.insert(String::from(t["hashAlg"].as_str().unwrap()));
            }
            acvp_siggen_case(g, t);
            cases += 1;
        }
    }
    // Every set, interface and mode, and every pre-hash function.
    assert_eq!((sets.len(), seen.len(), hashes.len()), (12, 6, 9));
    assert_eq!(cases, 80);
}

/// Runs one verification case; returns whether it was accepted.
fn acvp_sigver_case(g: &Value, t: &Value) -> bool {
    let set = set_of(g);
    let iface = interface(g);
    let (pk, msg, sig) = (
        hex_of(t, "pk"),
        hex_of(t, "message"),
        hex_of(t, "signature"),
    );
    let result = if iface == Interface::Internal {
        slh_verify_internal(set, &msg, &sig, &pk)
    } else {
        let vk = VerifyingKey::from_bytes(algorithm(set, iface, t), &pk).unwrap();
        vk.verify(&msg, &hex_of(t, "context"), &sig)
    };
    if let Err(e) = result {
        assert_eq!(e, Error::InvalidSignature);
    }
    assert_eq!(
        result.is_ok(),
        t["testPassed"].as_bool().unwrap(),
        "tcId {} ({})",
        t["tcId"],
        t["reason"]
    );
    result.is_ok()
}

#[test]
fn acvp_sigver() {
    let v = load("SLH-DSA-sigVer-FIPS205.json");
    let (mut valid, mut invalid) = (0, 0);
    let mut reasons = BTreeSet::new();
    let mut sets = BTreeSet::new();
    for g in v["testGroups"].as_array().unwrap() {
        sets.insert(set_of(g).name());
        for t in g["tests"].as_array().unwrap() {
            reasons.insert(String::from(t["reason"].as_str().unwrap()));
            if acvp_sigver_case(g, t) {
                valid += 1;
            } else {
                invalid += 1;
            }
        }
    }
    assert_eq!(sets.len(), 12);
    // Valid, modified message, R, SIG_FORS and SIG_HT, too short and too
    // long.
    assert_eq!(reasons.len(), 7);
    assert_eq!((valid, invalid), (12, 31));
}
