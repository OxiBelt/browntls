//! Negative tests: broken components, truncated and extended signatures,
//! keys of the wrong size, type or curve, contexts that are too long, and
//! the binding of signatures to their algorithm by the label.

use browntls_crypto::Error;
use browntls_crypto::composite_mldsa::{
    Algorithm, MAX_CONTEXT_LEN, SigningKey, Traditional, VerifyingKey,
};
use browntls_crypto::mldsa::{self, MlDsa44};
use browntls_crypto::rand::OsRng;

use crate::{vector_key, vectors};

/// Flipping any of a sample of bits in either component, or in the
/// boundary between them, rejects the signature; so do truncation,
/// extension, the ML-DSA part alone and an empty traditional part.
#[test]
fn broken_components_are_rejected() {
    let v = vectors();
    for alg in Algorithm::ALL {
        let c = v.case(alg);
        let vk = VerifyingKey::from_bytes(alg, &c.pk).unwrap();
        let split = alg.ml_dsa().signature_len();
        let s = &c.s;
        let positions = [
            0,
            1,
            split / 2,
            split - 1,
            split,
            split + 1,
            (split + s.len()) / 2,
            s.len() - 1,
        ];
        for pos in positions {
            for bit in [0, 7] {
                let mut bad = s.clone();
                bad[pos] ^= 1 << bit;
                assert_eq!(
                    vk.verify(&v.m, b"", &bad),
                    Err(Error::InvalidSignature),
                    "{} byte {pos} bit {bit}",
                    alg.name()
                );
            }
        }
        for len in [0, 1, split - 1, split, split + 1, s.len() - 1] {
            assert_eq!(
                vk.verify(&v.m, b"", &s[..len]),
                Err(Error::InvalidSignature),
                "{} truncated to {len}",
                alg.name()
            );
        }
        for extra in [&[0u8][..], &[0, 0], &[0x30]] {
            let long = [s.as_slice(), extra].concat();
            assert_eq!(
                vk.verify(&v.m, b"", &long),
                Err(Error::InvalidSignature),
                "{} extended",
                alg.name()
            );
        }
        // Both components of the vector signature are valid on their own:
        // a composite of the ML-DSA part of `s` and the traditional part of
        // `sWithContext` is rejected under either context.
        let mixed = [&s[..split], &c.s_with_context[split..]].concat();
        for ctx in [&b""[..], &v.ctx] {
            assert_eq!(vk.verify(&v.m, ctx, &mixed), Err(Error::InvalidSignature));
        }
    }
}

/// Mixing the components of two signatures of the same message and context
/// gives a valid signature (RFC 10073 §9.2.2: Composite ML-DSA is not
/// strongly unforgeable); documented, and checked so that a change of
/// behaviour is noticed.
#[test]
fn component_mixing_is_not_prevented() {
    let alg = Algorithm::MlDsa44EcdsaP256Sha256;
    let sk = vector_key(alg);
    let a = sk.sign(b"m", b"", &OsRng).unwrap();
    let b = sk.sign(b"m", b"", &OsRng).unwrap();
    let split = alg.ml_dsa().signature_len();
    let mixed = [&a[..split], &b[split..]].concat();
    sk.verifying_key().verify(b"m", b"", &mixed).unwrap();
}

#[test]
fn contexts_longer_than_255_bytes_are_rejected() {
    let ctx = [0x42u8; MAX_CONTEXT_LEN + 1];
    for alg in [
        Algorithm::MlDsa44Ed25519Sha512,
        Algorithm::MlDsa87EcdsaP521Sha512,
        Algorithm::MlDsa44Rsa2048PssSha256,
    ] {
        let sk = vector_key(alg);
        assert_eq!(
            sk.sign(b"m", &ctx, &OsRng).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            sk.sign_deterministic(b"m", &ctx).unwrap_err(),
            if matches!(alg.traditional(), Traditional::RsaPss { .. }) {
                Error::Unsupported
            } else {
                Error::InvalidLength
            }
        );
        let sig = sk.sign(b"m", &ctx[..MAX_CONTEXT_LEN], &OsRng).unwrap();
        let vk = sk.verifying_key();
        vk.verify(b"m", &ctx[..MAX_CONTEXT_LEN], &sig).unwrap();
        assert_eq!(vk.verify(b"m", &ctx, &sig), Err(Error::InvalidLength));
    }
}

/// A signature never verifies under another algorithm's key, and keys and
/// signatures of one algorithm are not accepted for another.
#[test]
fn algorithms_are_not_interchangeable() {
    let v = vectors();
    for a in Algorithm::ALL {
        for b in Algorithm::ALL {
            if a == b {
                continue;
            }
            let ca = v.case(a);
            if let Ok(vk) = VerifyingKey::from_bytes(b, &ca.pk) {
                // Only possible when both algorithms share the component
                // types and sizes (the RSA PSS and PKCS #1 v1.5 pairs).
                assert_eq!(a.ml_dsa(), b.ml_dsa());
                assert_eq!(vk.verify(&v.m, b"", &ca.s), Err(Error::InvalidSignature));
            }
            let vk_b = VerifyingKey::from_bytes(b, &v.case(b).pk).unwrap();
            assert_eq!(
                vk_b.verify(&v.m, b"", &ca.s),
                Err(Error::InvalidSignature),
                "{} signature under {}",
                a.name(),
                b.name()
            );
        }
    }
}

/// The label binds each component signature to its algorithm.
/// `id-MLDSA44-RSA2048-PSS-SHA256` and `id-MLDSA44-RSA2048-PKCS15-SHA256`
/// share their component types, so one set of component keys forms a key
/// of either (a key reuse RFC 10073 §3.1 forbids, done here only to show
/// the binding). A composite signature of one algorithm, and each of its
/// components spliced into an otherwise valid signature of the other, is
/// rejected by the other: the ML-DSA component because its context is the
/// other label, the traditional one because `M'` holds the other label.
/// The same holds between `id-MLDSA65-ECDSA-P256-SHA512` and a reuse of
/// its ECDSA key in `id-MLDSA44-ECDSA-P256-SHA256` with a matching ML-DSA
/// seed under the other parameter set.
#[test]
fn label_binds_signatures_to_the_algorithm() {
    let pss = Algorithm::MlDsa44Rsa2048PssSha256;
    let pkcs = Algorithm::MlDsa44Rsa2048Pkcs15Sha256;
    let raw = vectors().case(pss).sk.clone();
    let key_pss = SigningKey::from_bytes(pss, &raw).unwrap();
    let key_pkcs = SigningKey::from_bytes(pkcs, &raw).unwrap();
    assert_eq!(
        key_pss.verifying_key().as_bytes(),
        key_pkcs.verifying_key().as_bytes()
    );
    let split = pss.ml_dsa().signature_len();
    let sig_pss = key_pss.sign(b"m", b"", &OsRng).unwrap();
    let sig_pkcs = key_pkcs.sign(b"m", b"", &OsRng).unwrap();
    key_pss.verifying_key().verify(b"m", b"", &sig_pss).unwrap();
    key_pkcs
        .verifying_key()
        .verify(b"m", b"", &sig_pkcs)
        .unwrap();
    for (vk, own, foreign) in [
        (key_pss.verifying_key(), &sig_pss, &sig_pkcs),
        (key_pkcs.verifying_key(), &sig_pkcs, &sig_pss),
    ] {
        assert_eq!(vk.verify(b"m", b"", foreign), Err(Error::InvalidSignature));
        // Foreign ML-DSA component with an own, valid traditional one.
        let spliced = [&foreign[..split], &own[split..]].concat();
        assert_eq!(vk.verify(b"m", b"", &spliced), Err(Error::InvalidSignature));
        // Own ML-DSA component with a foreign traditional one.
        let spliced = [&own[..split], &foreign[split..]].concat();
        assert_eq!(vk.verify(b"m", b"", &spliced), Err(Error::InvalidSignature));
    }

    // The ML-DSA component verifies as plain ML-DSA only with M' and the
    // label as context (RFC 10073 §9.2.3).
    let m_prime = pss.message_representative(b"m", b"").unwrap();
    let mldsa_vk =
        mldsa::VerifyingKey::<MlDsa44>::from_bytes(key_pss.verifying_key().ml_dsa_public_key())
            .unwrap();
    let mldsa_sig = &sig_pss[..split];
    mldsa_vk
        .verify_with_context(&m_prime, pss.label().as_bytes(), mldsa_sig)
        .unwrap();
    assert!(mldsa_vk.verify(&m_prime, mldsa_sig).is_err());
    assert!(
        mldsa_vk
            .verify_with_context(&m_prime, pkcs.label().as_bytes(), mldsa_sig)
            .is_err()
    );
    assert!(
        mldsa_vk
            .verify_with_context(b"m", pss.label().as_bytes(), mldsa_sig)
            .is_err()
    );
}

/// The same component keys under two algorithms with identical traditional
/// components (ECDSA P-256 with SHA-256): the labels (and pre-hashes)
/// differ, so the traditional signatures are not interchangeable.
#[test]
fn label_binds_the_traditional_component() {
    let a = Algorithm::MlDsa44EcdsaP256Sha256;
    let b = Algorithm::MlDsa65EcdsaP256Sha512;
    let v = vectors();
    // Key of `b` assembled from `a`'s ECDSA key and `b`'s ML-DSA seed.
    let sk_a = &v.case(a).sk;
    let sk_b = [&v.case(b).sk[..32], &sk_a[32..]].concat();
    let key_a = SigningKey::from_bytes(a, sk_a).unwrap();
    let key_b = SigningKey::from_bytes(b, &sk_b).unwrap();
    assert_eq!(
        key_a.verifying_key().traditional_public_key(),
        key_b.verifying_key().traditional_public_key()
    );
    let sig_a = key_a.sign_deterministic(b"m", b"").unwrap();
    let sig_b = key_b.sign_deterministic(b"m", b"").unwrap();
    let (split_a, split_b) = (a.ml_dsa().signature_len(), b.ml_dsa().signature_len());
    // `b`'s ML-DSA part with `a`'s traditional part.
    let spliced = [&sig_b[..split_b], &sig_a[split_a..]].concat();
    assert_eq!(
        key_b.verifying_key().verify(b"m", b"", &spliced),
        Err(Error::InvalidSignature)
    );
    let spliced = [&sig_a[..split_a], &sig_b[split_b..]].concat();
    assert_eq!(
        key_a.verifying_key().verify(b"m", b"", &spliced),
        Err(Error::InvalidSignature)
    );
}

/// Public keys: wrong RSA modulus size, RSA in non-canonical form, wrong
/// curve, compressed and invalid points, EdDSA keys of the wrong length or
/// off the curve, truncated and extended keys.
#[test]
fn malformed_public_keys_are_rejected() {
    let v = vectors();
    let case = |alg| v.case(alg);
    let reject = |alg: Algorithm, pk: &[u8], what: &str| {
        assert_eq!(
            VerifyingKey::from_bytes(alg, pk).unwrap_err(),
            Error::InvalidKey,
            "{}: {what}",
            alg.name()
        );
    };
    for alg in Algorithm::ALL {
        let pk = &case(alg).pk;
        let split = alg.ml_dsa().public_key_len();
        reject(alg, &pk[..pk.len() - 1], "truncated");
        reject(alg, &[pk.as_slice(), &[0]].concat(), "extended");
        reject(alg, &pk[..split], "no traditional key");
        // Every other algorithm's traditional key with this ML-DSA key.
        for other in Algorithm::ALL {
            let o = &case(other).pk;
            let trad = &o[other.ml_dsa().public_key_len()..];
            let mixed = [&pk[..split], trad].concat();
            let same_kind = alg.traditional() == other.traditional()
                || matches!(
                    (alg.traditional(), other.traditional()),
                    (
                        Traditional::RsaPss { modulus_bits: a, .. }
                            | Traditional::RsaPkcs1v15 { modulus_bits: a, .. },
                        Traditional::RsaPss { modulus_bits: b, .. }
                            | Traditional::RsaPkcs1v15 { modulus_bits: b, .. },
                    ) if a == b
                )
                || matches!(
                    (alg.traditional(), other.traditional()),
                    (
                        Traditional::Ecdsa { curve: a, .. },
                        Traditional::Ecdsa { curve: b, .. }
                    ) if a == b
                );
            let result = VerifyingKey::from_bytes(alg, &mixed);
            assert_eq!(
                result.is_ok(),
                same_kind,
                "{} with the key of {}",
                alg.name(),
                other.name()
            );
        }
        // The ML-DSA part accepts any bytes (pkDecode), so flipping a bit
        // there still parses; the signature then fails.
        let mut flipped = pk.clone();
        flipped[0] ^= 1;
        let vk = VerifyingKey::from_bytes(alg, &flipped).unwrap();
        assert_eq!(
            vk.verify(&v.m, b"", &case(alg).s),
            Err(Error::InvalidSignature)
        );
    }

    // ECDSA: compressed form, an invalid prefix, a point off the curve.
    for alg in [
        Algorithm::MlDsa44EcdsaP256Sha256,
        Algorithm::MlDsa65EcdsaBrainpoolP256r1Sha512,
        Algorithm::MlDsa87EcdsaP521Sha512,
    ] {
        let pk = &case(alg).pk;
        let split = alg.ml_dsa().public_key_len();
        let point = &pk[split..];
        let field = (point.len() - 1) / 2;
        let y_odd = point[point.len() - 1] & 1;
        let compressed = [&pk[..split], &[2 | y_odd], &point[1..=field]].concat();
        reject(alg, &compressed, "compressed point");
        for prefix in [0u8, 2, 3, 6, 7] {
            let mut bad = pk.clone();
            bad[split] = prefix;
            reject(alg, &bad, "point prefix");
        }
        let mut off = pk.clone();
        let last = off.len() - 1;
        off[last] ^= 1;
        reject(alg, &off, "point off the curve");
    }

    // EdDSA: the identity is of small order; a non-canonical encoding.
    for alg in [
        Algorithm::MlDsa44Ed25519Sha512,
        Algorithm::MlDsa87Ed448Shake256,
    ] {
        let pk = &case(alg).pk;
        let split = alg.ml_dsa().public_key_len();
        let len = pk.len() - split;
        let mut identity = vec![0u8; len];
        identity[0] = 1;
        reject(alg, &[&pk[..split], &identity].concat(), "identity");
        reject(
            alg,
            &[&pk[..split], &vec![0xff; len]].concat(),
            "non-canonical",
        );
    }

    // RSA: a non-minimal INTEGER (leading zero), a 2048-bit key under a
    // 3072- and a 4096-bit algorithm, an even exponent.
    let rsa = Algorithm::MlDsa44Rsa2048PssSha256;
    let pk = &case(rsa).pk;
    let split = rsa.ml_dsa().public_key_len();
    let der = &pk[split..];
    // SEQUENCE (82 01 0a) { INTEGER (82 01 01) 00 n, INTEGER 03 01 00 01 }
    assert_eq!(&der[..8], &[0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01]);
    let mut padded = vec![0x30, 0x82, 0x01, 0x0b, 0x02, 0x82, 0x01, 0x02, 0x00];
    padded.extend_from_slice(&der[8..]);
    reject(
        rsa,
        &[&pk[..split], &padded].concat(),
        "non-minimal INTEGER",
    );
    let mut even_e = pk.clone();
    let last = even_e.len() - 1;
    even_e[last] = 0x02;
    reject(rsa, &even_e, "even exponent");
    for big in [
        Algorithm::MlDsa65Rsa3072PssSha512,
        Algorithm::MlDsa65Rsa4096Pkcs15Sha512,
    ] {
        let big_pk = &case(big).pk;
        let big_split = big.ml_dsa().public_key_len();
        reject(big, &[&big_pk[..big_split], der].concat(), "small modulus");
        reject(
            rsa,
            &[&pk[..split], &big_pk[big_split..]].concat(),
            "large modulus",
        );
    }
}

/// Private keys: wrong sizes and types, RSA with another modulus size,
/// `ECPrivateKey` without `namedCurve`, with another curve, with a
/// mismatched or matching public key, and EdDSA keys of the wrong length.
#[test]
fn malformed_private_keys_are_rejected() {
    let v = vectors();
    let reject = |alg: Algorithm, sk: &[u8], what: &str| {
        assert_eq!(
            SigningKey::from_bytes(alg, sk).unwrap_err(),
            Error::InvalidKey,
            "{}: {what}",
            alg.name()
        );
    };
    for alg in Algorithm::ALL {
        let sk = &v.case(alg).sk;
        reject(alg, &sk[..32], "seed only");
        reject(alg, &sk[..sk.len() - 1], "truncated");
        reject(alg, &[sk.as_slice(), &[0]].concat(), "extended");
        for other in Algorithm::ALL {
            let o = &v.case(other).sk;
            let mixed = [&sk[..32], &o[32..]].concat();
            let ok = SigningKey::from_bytes(alg, &mixed).is_ok();
            let compatible = match (alg.traditional(), other.traditional()) {
                (
                    Traditional::RsaPss {
                        modulus_bits: a, ..
                    }
                    | Traditional::RsaPkcs1v15 {
                        modulus_bits: a, ..
                    },
                    Traditional::RsaPss {
                        modulus_bits: b, ..
                    }
                    | Traditional::RsaPkcs1v15 {
                        modulus_bits: b, ..
                    },
                ) => a == b,
                (Traditional::Ecdsa { curve: a, .. }, Traditional::Ecdsa { curve: b, .. }) => {
                    a == b
                }
                (a, b) => a == b,
            };
            assert_eq!(ok, compatible, "{} with {}", alg.name(), other.name());
        }
    }

    // ECPrivateKey variants for P-256: 30 31 02 01 01 04 20 <d> a0 0a 06 08
    // <OID>.
    let alg = Algorithm::MlDsa44EcdsaP256Sha256;
    let sk = &v.case(alg).sk;
    let (seed, ec) = sk.split_at(32);
    assert_eq!(&ec[..7], &[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20]);
    let d = &ec[7..39];
    let oid_param = &ec[39..];
    let build = |content: &[&[u8]]| {
        let body = content.concat();
        [&[0x30, body.len() as u8][..], &body].concat()
    };
    let version = [0x02, 0x01, 0x01];
    let d_tlv = [&[0x04, 0x20][..], d].concat();
    // Without namedCurve.
    reject(
        alg,
        &[seed, &build(&[&version, &d_tlv])].concat(),
        "no namedCurve",
    );
    // Version 0.
    reject(
        alg,
        &[seed, &build(&[&[0x02, 0x01, 0x00], &d_tlv, oid_param])].concat(),
        "version 0",
    );
    // Short private key octets (leading zero stripped form of a 31-byte d).
    let short = [&[0x04, 0x1f][..], &d[1..]].concat();
    reject(
        alg,
        &[seed, &build(&[&version, &short, oid_param])].concat(),
        "31-byte d",
    );
    // Another curve's OID (P-384).
    let p384 = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    reject(
        alg,
        &[seed, &build(&[&version, &d_tlv, &p384])].concat(),
        "P-384 OID",
    );
    // With its public key: tolerated when it matches, rejected otherwise.
    let point = &v.case(alg).pk[alg.ml_dsa().public_key_len()..];
    let public = |p: &[u8]| {
        let bits = [&[0x03, 0x42, 0x00][..], p].concat();
        [&[0xa1, 0x44][..], &bits].concat()
    };
    let with = [seed, &build(&[&version, &d_tlv, oid_param, &public(point)])].concat();
    let key = SigningKey::from_bytes(alg, &with).unwrap();
    assert_eq!(key.verifying_key().as_bytes(), v.case(alg).pk);
    assert_eq!(key.to_bytes().unwrap().as_slice(), sk.as_slice());
    let other = &v.case(Algorithm::MlDsa65EcdsaP256Sha512).pk;
    let other_point = &other[Algorithm::MlDsa65EcdsaP256Sha512.ml_dsa().public_key_len()..];
    reject(
        alg,
        &[
            seed,
            &build(&[&version, &d_tlv, oid_param, &public(other_point)]),
        ]
        .concat(),
        "mismatched publicKey",
    );
    // A zero scalar.
    let zero = [&[0x04, 0x20][..], &[0u8; 32]].concat();
    reject(
        alg,
        &[seed, &build(&[&version, &zero, oid_param])].concat(),
        "d = 0",
    );

    // RSA: version 1 (multi-prime) and a 2048-bit key under a 3072-bit
    // algorithm.
    let rsa = Algorithm::MlDsa44Rsa2048Pkcs15Sha256;
    let mut v1 = v.case(rsa).sk.clone();
    // 30 82 xx xx 02 01 00: the version octet.
    assert_eq!(&v1[32 + 4..32 + 7], &[0x02, 0x01, 0x00]);
    v1[32 + 6] = 1;
    reject(rsa, &v1, "RSAPrivateKey version 1");
    reject(
        Algorithm::MlDsa65Rsa3072Pkcs15Sha512,
        &v.case(rsa).sk,
        "2048-bit key",
    );
}

/// Generated keys: fresh components, each algorithm signs and verifies, the
/// encodings round-trip. RSA key generation is slow, so the RSA algorithms
/// are covered by one 2048-bit key per padding.
#[test]
fn generated_keys_round_trip() {
    for alg in Algorithm::ALL {
        if let Traditional::RsaPss { modulus_bits, .. }
        | Traditional::RsaPkcs1v15 { modulus_bits, .. } = alg.traditional()
            && modulus_bits != 2048
        {
            continue;
        }
        let sk = SigningKey::generate(alg, &OsRng).unwrap();
        let other = SigningKey::generate(alg, &OsRng).unwrap();
        assert_ne!(sk.verifying_key(), other.verifying_key());
        assert_ne!(
            sk.verifying_key().ml_dsa_public_key(),
            other.verifying_key().ml_dsa_public_key()
        );
        assert_ne!(
            sk.verifying_key().traditional_public_key(),
            other.verifying_key().traditional_public_key()
        );
        let sig = sk.sign(b"msg", b"ctx", &OsRng).unwrap();
        sk.verifying_key().verify(b"msg", b"ctx", &sig).unwrap();
        assert_eq!(
            other.verifying_key().verify(b"msg", b"ctx", &sig),
            Err(Error::InvalidSignature)
        );
        let raw = sk.to_bytes().unwrap();
        let back = SigningKey::from_bytes(alg, &raw).unwrap();
        assert_eq!(back.verifying_key(), sk.verifying_key());
        let p8 = sk.to_pkcs8_der().unwrap();
        let back = SigningKey::from_pkcs8_der(&p8).unwrap();
        assert_eq!(back.to_bytes().unwrap().as_slice(), raw.as_slice());
        let spki = sk.verifying_key().to_spki_der().unwrap();
        assert_eq!(
            &VerifyingKey::from_spki_der(&spki).unwrap(),
            sk.verifying_key()
        );
    }
}

/// A failing random source fails hedged signing and key generation; it
/// never falls back to deterministic signing.
#[test]
fn failing_rng_fails() {
    struct Failing;
    impl browntls_crypto::rand::SecureRandom for Failing {
        fn fill(&self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::RandomFailure)
        }
    }
    for alg in [
        Algorithm::MlDsa44Ed25519Sha512,
        Algorithm::MlDsa44Rsa2048Pkcs15Sha256,
        Algorithm::MlDsa65EcdsaP384Sha512,
    ] {
        assert_eq!(
            vector_key(alg).sign(b"m", b"", &Failing).unwrap_err(),
            Error::RandomFailure
        );
        assert_eq!(
            SigningKey::generate(alg, &Failing).unwrap_err(),
            Error::RandomFailure
        );
    }
}
