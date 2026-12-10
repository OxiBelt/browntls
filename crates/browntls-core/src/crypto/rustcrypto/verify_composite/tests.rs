use alloc::vec::Vec;

use super::*;

#[test]
fn identifiers_order_and_labels() {
    assert_eq!(COMPOSITE_ML_DSA_VERIFICATION_ALGS.len(), 17);
    let mut last_arcs = Vec::new();
    for (typed, alg) in TYPED.iter().zip(COMPOSITE_ML_DSA_VERIFICATION_ALGS) {
        assert!(core::ptr::addr_eq(
            *typed as *const CompositeMlDsaVerify,
            *alg as *const dyn SignatureVerificationAlgorithm,
        ));
        let id = alg.public_key_alg_id();
        assert_eq!(alg.signature_alg_id(), id);
        assert!(!alg.fips());
        // id-alg (1.3.6.1.5.5.7.6) and the last arc, absent parameters.
        let der = id.as_bytes();
        assert_eq!(
            der[..9],
            [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06]
        );
        assert_eq!(der.len(), 10);
        last_arcs.push(der[9]);
        assert!(id.matches_public_key(der));
        let with_null = [der, &[0x05, 0x00]].concat();
        assert!(!id.matches_public_key(&with_null));
        assert!(!id.matches_signature(&with_null));
        assert!(names_composite(der));
        assert!(names_composite(&with_null));
        // The label is the name without `id-`, after `COMPSIG-`, with the
        // brainpool curves shortened (RFC 10073 §6).
        let short = typed.name["id-".len()..]
            .replace("brainpoolP256r1", "BP256")
            .replace("brainpoolP384r1", "BP384");
        assert_eq!(typed.label, alloc::format!("COMPSIG-{short}"));
        assert!(typed.label.bytes().all(|b| b.is_ascii_graphic()));
    }
    // 37 to 54 in order, without 51 (Ed448).
    let expected: Vec<u8> = (37..=54).filter(|&arc| arc != 51).collect();
    assert_eq!(last_arcs, expected);
    // The key loader's check knows the Ed448 composite too.
    assert!(names_composite(alg_id::MLDSA87_ED448_SHAKE256.as_bytes()));
    assert!(!names_composite(alg_id::ML_DSA_87.as_bytes()));
    assert!(!names_composite(alg_id::ED448.as_bytes()));
    assert!(!names_composite(&[]));
    assert_eq!(
        alloc::format!("{MLDSA65_ED25519_SHA512:?}"),
        "CompositeMlDsaVerify { algorithm: \"id-MLDSA65-Ed25519-SHA512\" }"
    );
}

/// The RFC 10073 Appendix D-style message representative: prefix, label,
/// a zero context length and the pre-hash.
#[test]
fn message_representative() {
    let mut buf = [0; MAX_M_PRIME_LEN];
    let alg = &MLDSA44_ECDSA_P256_SHA256;
    let len = alg.message_representative(b"abc", &mut buf);
    let label = b"COMPSIG-MLDSA44-ECDSA-P256-SHA256";
    assert_eq!(len, 32 + label.len() + 1 + 32);
    assert_eq!(&buf[..32], b"CompositeAlgorithmSignatures2025");
    assert_eq!(&buf[32..32 + label.len()], label);
    assert_eq!(buf[32 + label.len()], 0);
    assert_eq!(&buf[len - 32..len], &sha2::Sha256::digest(b"abc")[..]);
    let alg = &MLDSA87_ECDSA_P521_SHA512;
    let len = alg.message_representative(b"abc", &mut buf);
    assert_eq!(&buf[len - 64..len], &sha2::Sha512::digest(b"abc")[..]);
}

/// Malformed input is invalid for every algorithm, without panicking.
#[test]
fn garbage_is_invalid_for_every_algorithm() {
    let junk = [0x5au8; 8192];
    for alg in TYPED {
        let pk = alg.level.public_key_len();
        let sig = alg.level.signature_len();
        for (key, signature) in [
            (&junk[..pk + 65], &junk[..sig + 64]),
            (&junk[..pk + 32], &junk[..sig + 64]),
            (&junk[..pk + 270], &junk[..sig + 256]),
            (&junk[..pk], &junk[..sig + 64]),
            (&junk[..pk + 65], &junk[..sig]),
            (&junk[..1], &junk[..1]),
            (&[][..], &[][..]),
        ] {
            assert_eq!(
                alg.verify_signature(key, b"tbs", signature),
                Err(InvalidSignature),
                "{alg:?}"
            );
        }
    }
}

/// The table against `browntls_crypto::composite_mldsa`, the native
/// provider's implementation, which RFC 10073's own vectors check: every
/// algorithm but Ed448 has the same name, label, ML-DSA parameter set,
/// pre-hash and traditional component.
#[cfg(feature = "native")]
#[test]
fn table_matches_browntls_crypto() {
    use browntls_crypto::composite_mldsa as crypto;
    use browntls_crypto::hash::HashAlgorithm;
    let hash = |h: Hash| match h {
        Hash::Sha256 => HashAlgorithm::Sha256,
        Hash::Sha384 => HashAlgorithm::Sha384,
        Hash::Sha512 => HashAlgorithm::Sha512,
    };
    let mut theirs: Vec<_> = crypto::Algorithm::ALL.into_iter().collect();
    for alg in TYPED {
        let der = alg.id.as_bytes();
        let other = crypto::Algorithm::from_oid(&der[2..]).unwrap();
        theirs.retain(|a| *a != other);
        assert_eq!(alg.name, other.name());
        assert_eq!(alg.label, other.label());
        assert_eq!(alg.level.public_key_len(), other.ml_dsa().public_key_len());
        assert_eq!(alg.level.signature_len(), other.ml_dsa().signature_len());
        let ph = match other.pre_hash() {
            crypto::PreHash::Sha256 => Hash::Sha256,
            crypto::PreHash::Sha512 => Hash::Sha512,
            crypto::PreHash::Shake256 => panic!("{}", alg.name),
        };
        assert_eq!(alg.pre_hash, ph);
        let expected = match other.traditional() {
            crypto::Traditional::RsaPss { modulus_bits, hash } => (1, modulus_bits, hash, None),
            crypto::Traditional::RsaPkcs1v15 { modulus_bits, hash } => {
                (2, modulus_bits, hash, None)
            }
            crypto::Traditional::Ecdsa { curve, hash } => (3, 0, hash, Some(curve.oid())),
            crypto::Traditional::Ed25519 => (4, 0, HashAlgorithm::Sha512, None),
            crypto::Traditional::Ed448 => panic!("{}", alg.name),
        };
        let ours = match alg.traditional {
            Traditional::RsaPss {
                modulus_bits,
                hash: h,
            } => (1, modulus_bits as usize, hash(h), None),
            Traditional::RsaPkcs1 {
                modulus_bits,
                hash: h,
            } => (2, modulus_bits as usize, hash(h), None),
            Traditional::Ecdsa { curve, hash: h } => {
                let oid = match curve {
                    Curve::P256 => crypto::EcdsaCurve::P256,
                    Curve::P384 => crypto::EcdsaCurve::P384,
                    Curve::P521 => crypto::EcdsaCurve::P521,
                    Curve::BrainpoolP256r1 => crypto::EcdsaCurve::BrainpoolP256r1,
                    Curve::BrainpoolP384r1 => crypto::EcdsaCurve::BrainpoolP384r1,
                };
                assert_eq!(curve.public_key_len(), oid.public_key_len());
                (3, 0, hash(h), Some(oid.oid()))
            }
            Traditional::Ed25519 => (4, 0, HashAlgorithm::Sha512, None),
        };
        assert_eq!(ours, expected, "{}", alg.name);
    }
    assert_eq!(theirs, [crypto::Algorithm::MlDsa87Ed448Shake256]);
}

/// Signatures by `browntls_crypto::composite_mldsa` verify with their own
/// algorithm only: not over another message, not with a component
/// changed, not with a context, not with another algorithm.
#[cfg(feature = "native")]
#[test]
fn verifies_browntls_crypto_signatures() {
    use browntls_crypto::composite_mldsa::{Algorithm, SigningKey};
    use browntls_crypto::rand::OsRng;
    for alg in [
        &MLDSA44_ECDSA_P256_SHA256,
        &MLDSA65_ED25519_SHA512,
        &MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
        &MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
        &MLDSA87_ECDSA_P521_SHA512,
        &MLDSA44_RSA2048_PSS_SHA256,
        &MLDSA44_RSA2048_PKCS15_SHA256,
    ] {
        let theirs = Algorithm::from_oid(&alg.id.as_bytes()[2..]).unwrap();
        let sk = SigningKey::generate(theirs, &OsRng).unwrap();
        let pk = sk.verifying_key().as_bytes().to_vec();
        let sig = sk.sign(b"tbs", b"", &OsRng).unwrap();
        assert_eq!(alg.verify_signature(&pk, b"tbs", &sig), Ok(()), "{alg:?}");
        assert!(alg.verify_signature(&pk, b"tbt", &sig).is_err());
        for other in TYPED.iter().filter(|o| o.id != alg.id) {
            assert!(
                other.verify_signature(&pk, b"tbs", &sig).is_err(),
                "{alg:?} {other:?}"
            );
        }
        let split = alg.level.signature_len();
        for index in [0, split - 1, split, sig.len() - 1] {
            let mut tampered = sig.clone();
            tampered[index] ^= 1;
            assert!(alg.verify_signature(&pk, b"tbs", &tampered).is_err());
        }
        let ctx_sig = sk.sign(b"tbs", b"ctx", &OsRng).unwrap();
        assert!(alg.verify_signature(&pk, b"tbs", &ctx_sig).is_err());
        let long_sig: Vec<u8> = [&sig[..], &[0]].concat();
        let long_key: Vec<u8> = [&pk[..], &[0]].concat();
        let split_key = alg.level.public_key_len();
        for (key, sig) in [
            (&pk[..], &sig[..split]),
            (&pk[..], &sig[..sig.len() - 1]),
            (&pk[..], &long_sig[..]),
            (&pk[..split_key], &sig[..]),
            (&pk[..pk.len() - 1], &sig[..]),
            (&long_key[..], &sig[..]),
        ] {
            assert_eq!(
                alg.verify_signature(key, b"tbs", sig),
                Err(InvalidSignature),
                "{alg:?}"
            );
        }
    }
}

/// Traditional keys that the native provider refuses are refused here
/// too: a compressed EC point, an RSA key with a non-canonical encoding,
/// an even exponent or the modulus size of another algorithm, an Ed25519
/// key of small order or with a non-canonical encoding.
///
/// Only the EC and RSA encoding cases keep a signature that would
/// otherwise verify. In the others the ML-DSA part or the traditional
/// signature belongs to another key, so they fail before or regardless of
/// the key check; the integration tests
/// (`tests/rustcrypto_slhdsa_composite/forgeries.rs`) exercise the RSA
/// modulus size and Ed25519 small-order checks with a valid ML-DSA part
/// and a traditional signature that verifies on its own.
#[cfg(feature = "native")]
#[test]
fn traditional_key_checks() {
    use browntls_crypto::composite_mldsa::{Algorithm, SigningKey};
    use browntls_crypto::rand::OsRng;

    let native_rejects = |alg: &CompositeMlDsaVerify, key: &[u8]| {
        let theirs = Algorithm::from_oid(&alg.id.as_bytes()[2..]).unwrap();
        browntls_crypto::composite_mldsa::VerifyingKey::from_bytes(theirs, key).is_err()
    };

    // P-256: the compressed form of the same point.
    let alg = &MLDSA44_ECDSA_P256_SHA256;
    let sk = SigningKey::generate(Algorithm::MlDsa44EcdsaP256Sha256, &OsRng).unwrap();
    let pk = sk.verifying_key().as_bytes().to_vec();
    let sig = sk.sign(b"tbs", b"", &OsRng).unwrap();
    assert_eq!(alg.verify_signature(&pk, b"tbs", &sig), Ok(()));
    let (ml, point) = pk.split_at(alg.level.public_key_len());
    let compressed = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
        .unwrap()
        .to_sec1_point(true);
    let key = [ml, compressed.as_bytes()].concat();
    assert!(native_rejects(alg, &key));
    assert_eq!(
        alg.verify_signature(&key, b"tbs", &sig),
        Err(InvalidSignature)
    );
    // A hybrid-looking point with the wrong leading octet.
    let mut key = pk.clone();
    key[alg.level.public_key_len()] = 0x06;
    assert!(native_rejects(alg, &key));
    assert!(alg.verify_signature(&key, b"tbs", &sig).is_err());

    // RSA-2048: the exponent 65537 (`02 03 01 00 01`) made even, and a
    // long-form length octet in the outer SEQUENCE.
    let alg = &MLDSA44_RSA2048_PKCS15_SHA256;
    let sk = SigningKey::generate(Algorithm::MlDsa44Rsa2048Pkcs15Sha256, &OsRng).unwrap();
    let pk = sk.verifying_key().as_bytes().to_vec();
    let sig = sk.sign(b"tbs", b"", &OsRng).unwrap();
    assert_eq!(alg.verify_signature(&pk, b"tbs", &sig), Ok(()));
    assert_eq!(&pk[pk.len() - 5..], [0x02, 0x03, 0x01, 0x00, 0x01]);
    let mut even = pk.clone();
    let last = even.len() - 1;
    even[last] = 0x00;
    assert!(native_rejects(alg, &even));
    assert_eq!(
        alg.verify_signature(&even, b"tbs", &sig),
        Err(InvalidSignature)
    );
    let (ml, rsa) = pk.split_at(alg.level.public_key_len());
    // `30 82 01 0a ...` as `30 83 00 01 0a ...`.
    assert_eq!(rsa[..2], [0x30, 0x82]);
    let long_form = [ml, &[0x30, 0x83, 0x00], &rsa[2..]].concat();
    assert!(native_rejects(alg, &long_form));
    assert!(alg.verify_signature(&long_form, b"tbs", &sig).is_err());
    // A 2048-bit key under an RSA-3072 algorithm, with an ML-DSA-65 key
    // but no valid signature: refused, though not by the modulus size
    // check alone (see `forgeries.rs`).
    let other = &MLDSA65_RSA3072_PKCS15_SHA512;
    let sk65 = SigningKey::generate(Algorithm::MlDsa65EcdsaP256Sha512, &OsRng).unwrap();
    let ml65 = &sk65.verifying_key().as_bytes()[..other.level.public_key_len()];
    let key = [ml65, rsa].concat();
    assert!(native_rejects(other, &key));
    assert!(
        other
            .verify_signature(&key, b"tbs", &[0; 3309 + 256])
            .is_err()
    );

    // Ed25519: the identity, a point of small order (with a signature of
    // another key; `forgeries.rs` has one that verifies).
    let alg = &MLDSA44_ED25519_SHA512;
    let sk = SigningKey::generate(Algorithm::MlDsa44Ed25519Sha512, &OsRng).unwrap();
    let pk = sk.verifying_key().as_bytes().to_vec();
    let sig = sk.sign(b"tbs", b"", &OsRng).unwrap();
    assert_eq!(alg.verify_signature(&pk, b"tbs", &sig), Ok(()));
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let key = [&pk[..alg.level.public_key_len()], &identity].concat();
    assert!(native_rejects(alg, &key));
    assert!(alg.verify_signature(&key, b"tbs", &sig).is_err());
    // A non-canonical encoding, `y = p + 1` (the identity once more,
    // encoded above the field size).
    let mut big = [0xffu8; 32];
    big[0] = 0xee;
    big[31] = 0x7f;
    let key = [&pk[..alg.level.public_key_len()], &big].concat();
    assert!(native_rejects(alg, &key));
    assert!(alg.verify_signature(&key, b"tbs", &sig).is_err());
}
