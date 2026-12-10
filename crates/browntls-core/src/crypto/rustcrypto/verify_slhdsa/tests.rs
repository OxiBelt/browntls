use alloc::vec::Vec;

use slh_dsa::SigningKey;

use super::*;

/// The sets in identifier order.
const SETS: [Set; 12] = [
    Set::Sha2_128s,
    Set::Sha2_128f,
    Set::Sha2_192s,
    Set::Sha2_192f,
    Set::Sha2_256s,
    Set::Sha2_256f,
    Set::Shake128s,
    Set::Shake128f,
    Set::Shake192s,
    Set::Shake192f,
    Set::Shake256s,
    Set::Shake256f,
];

#[test]
fn identifiers_and_order() {
    assert_eq!(SLH_DSA_VERIFICATION_ALGS.len(), 24);
    for (i, (typed, alg)) in TYPED.iter().zip(SLH_DSA_VERIFICATION_ALGS).enumerate() {
        // The typed list and the table hold the same statics.
        assert!(core::ptr::addr_eq(
            *typed as *const SlhDsaVerify,
            *alg as *const dyn SignatureVerificationAlgorithm,
        ));
        let id = alg.public_key_alg_id();
        assert_eq!(alg.signature_alg_id(), id);
        assert!(!alg.fips());
        // Pure first, then HashSLH-DSA with the RFC 9909 pre-hash, each in
        // the parameter set order; the identifiers are
        // 2.16.840.1.101.3.4.3.20 to .31 and .35 to .46.
        let set = SETS[i % 12];
        assert_eq!(typed.set, set);
        let expected = (i >= 12).then(|| set.rfc9909_pre_hash());
        assert_eq!(typed.pre_hash, expected);
        let last = if i < 12 { 20 + i } else { 35 + i - 12 };
        let der = [
            &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03][..],
            &[u8::try_from(last).unwrap()],
        ]
        .concat();
        assert_eq!(id.as_bytes(), der);
        // Only the identifier bytes match: no NULL parameters.
        assert!(id.matches_public_key(&der));
        let with_null = [&der[..], &[0x05, 0x00]].concat();
        assert!(!id.matches_public_key(&with_null));
        assert!(!id.matches_signature(&with_null));
        // The PKCS #8 check of the key loader recognises it.
        assert!(names_slh_dsa(&der));
        assert!(names_slh_dsa(&with_null));
    }
    assert!(!names_slh_dsa(&[]));
    assert!(!names_slh_dsa(alg_id::ML_DSA_44.as_bytes()));
    assert!(!names_slh_dsa(alg_id::MLDSA44_ED25519_SHA512.as_bytes()));
}

/// The pre-hash identifiers are the FIPS 205 `OID`s: `id-sha256`,
/// `id-sha512`, `id-shake128`, `id-shake256` (NIST hash algorithm arc
/// 2.16.840.1.101.3.4.2), and the outputs have the FIPS 205 lengths.
#[test]
fn pre_hash_identifiers_and_lengths() {
    let prefix = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
    for (ph, last, len) in [
        (PreHash::Sha256, 1, 32),
        (PreHash::Sha512, 3, 64),
        (PreHash::Shake128, 11, 32),
        (PreHash::Shake256, 12, 64),
    ] {
        assert_eq!(ph.oid()[..10], prefix);
        assert_eq!(ph.oid()[10], last);
        let mut out = [0; MAX_PRE_HASH_LEN];
        assert_eq!(ph.digest(b"abc", &mut out), len);
    }
    // FIPS 202 SHAKE128("abc", 256) and SHA-256("abc").
    let mut out = [0; MAX_PRE_HASH_LEN];
    PreHash::Shake128.digest(b"abc", &mut out);
    assert_eq!(
        hex::encode(&out[..32]),
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
    );
    PreHash::Sha256.digest(b"abc", &mut out);
    assert_eq!(
        hex::encode(&out[..32]),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn debug_names_the_algorithm() {
    assert_eq!(
        alloc::format!("{SLH_DSA_SHA2_128S:?}"),
        "SlhDsaVerify { parameter_set: \"SLH-DSA-SHA2-128s\", pre_hash: None }"
    );
    assert_eq!(
        alloc::format!("{HASH_SLH_DSA_SHAKE_256F_SHAKE256:?}"),
        "SlhDsaVerify { parameter_set: \"SLH-DSA-SHAKE-256f\", pre_hash: Some(Shake256) }"
    );
}

/// A SHAKE-128f key of the crate from fixed seeds (test data).
fn shake128f_key() -> SigningKey<Shake128f> {
    SigningKey::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16])
}

/// Signatures made with the `slh-dsa` crate itself: pure with its context
/// interface, HashSLH-DSA with `slh_sign_internal` over the FIPS 205
/// Algorithm 23 message. Each verifies with its own algorithm only.
#[test]
fn verifies_signatures_of_the_crate() {
    let sk = shake128f_key();
    let vk: &VerifyingKey<Shake128f> = sk.as_ref();
    let pk = vk.to_bytes();
    let pure_sig = sk.try_sign_with_context(b"tbs", &[], None).unwrap();
    let mut digest = [0; MAX_PRE_HASH_LEN];
    PreHash::Shake128.digest(b"tbs", &mut digest);
    let hash_sig = sk.slh_sign_internal(
        &[&[0x01, 0x00], PreHash::Shake128.oid(), &digest[..32]],
        None,
    );
    for (sig, own) in [
        (pure_sig.to_bytes(), &SLH_DSA_SHAKE_128F),
        (hash_sig.to_bytes(), &HASH_SLH_DSA_SHAKE_128F_SHAKE128),
    ] {
        assert_eq!(own.verify_signature(&pk, b"tbs", &sig), Ok(()));
        assert!(own.verify_signature(&pk, b"tbt", &sig).is_err());
        for alg in TYPED.iter().filter(|a| a.id != own.id) {
            assert!(alg.verify_signature(&pk, b"tbs", &sig).is_err(), "{alg:?}");
        }
        let mut tampered = sig;
        tampered[sig.len() / 2] ^= 1;
        assert!(own.verify_signature(&pk, b"tbs", &tampered).is_err());
    }
    // RFC 9909 uses the empty context; a signature with another one is
    // refused.
    let ctx_sig = sk.try_sign_with_context(b"tbs", b"ctx", None).unwrap();
    assert!(
        SLH_DSA_SHAKE_128F
            .verify_signature(&pk, b"tbs", &ctx_sig.to_bytes())
            .is_err()
    );
}

/// Wrong lengths are invalid signatures, never panics, for every
/// algorithm.
#[test]
fn wrong_lengths_are_invalid() {
    let sk = shake128f_key();
    let vk: &VerifyingKey<Shake128f> = sk.as_ref();
    let pk = vk.to_bytes().to_vec();
    let sig = sk.try_sign_with_context(b"tbs", &[], None).unwrap();
    let sig = sig.to_bytes().to_vec();
    let long_key: Vec<u8> = [&pk[..], &[0]].concat();
    let long_sig: Vec<u8> = [&sig[..], &[0]].concat();
    for alg in TYPED {
        for (key, sig) in [
            (&[][..], &[][..]),
            (&pk[..pk.len() - 1], &sig[..]),
            (&long_key[..], &sig[..]),
            (&pk[..], &sig[..sig.len() - 1]),
            (&pk[..], &long_sig[..]),
            (&pk[..], &[][..]),
        ] {
            assert_eq!(
                alg.verify_signature(key, b"tbs", sig),
                Err(InvalidSignature),
                "{alg:?}"
            );
        }
    }
}

/// Against `browntls_crypto::slhdsa` (the native provider's
/// implementation): its identifiers and pre-hash assignments, and its
/// signatures for every fast parameter set in both forms (the
/// integration tests cover the small sets).
#[cfg(feature = "native")]
#[test]
fn agrees_with_browntls_crypto() {
    use browntls_crypto::slhdsa as crypto;
    for (i, alg) in TYPED.iter().enumerate() {
        let der = alg.id.as_bytes();
        let theirs = crypto::Algorithm::from_oid(&der[2..]).unwrap();
        assert_eq!(theirs.parameter_set(), crypto::ParameterSet::ALL[i % 12]);
        assert_eq!(theirs.parameter_set().name(), alg.set.name());
        let expected = alg.pre_hash.map(|ph| match ph {
            PreHash::Sha256 => crypto::PreHash::Sha256,
            PreHash::Sha512 => crypto::PreHash::Sha512,
            PreHash::Shake128 => crypto::PreHash::Shake128,
            PreHash::Shake256 => crypto::PreHash::Shake256,
        });
        assert_eq!(theirs.pre_hash(), expected);
        if !alg.set.name().ends_with('f') {
            continue;
        }
        let n = theirs.parameter_set().n();
        let sk =
            crypto::SigningKey::from_seeds(theirs, &[4; 32][..n], &[5; 32][..n], &[6; 32][..n])
                .unwrap();
        let pk = sk.verifying_key().as_bytes().to_vec();
        let sig = sk.sign_deterministic(b"message", b"").unwrap();
        assert_eq!(
            alg.verify_signature(&pk, b"message", &sig),
            Ok(()),
            "{alg:?}"
        );
        assert!(alg.verify_signature(&pk, b"messagf", &sig).is_err());
        let ctx_sig = sk.sign_deterministic(b"message", b"c").unwrap();
        assert!(alg.verify_signature(&pk, b"message", &ctx_sig).is_err());
    }
}
