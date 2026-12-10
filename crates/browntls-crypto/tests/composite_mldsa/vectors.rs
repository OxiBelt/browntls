//! RFC 10073 Appendix E: every composite test case and the three pure
//! ML-DSA ones.

use browntls_crypto::Error;
use browntls_crypto::composite_mldsa::{Algorithm, SigningKey, Traditional, VerifyingKey};
use browntls_crypto::mldsa::{self, MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use browntls_crypto::rand::OsRng;

use crate::{parse_certificate, vector_key, vectors};

#[test]
fn vectors_cover_every_algorithm() {
    let v = vectors();
    assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
    assert_eq!(
        v.ctx,
        b"The lethargic, colorless dog sat beneath the energetic, stationary fox."
    );
    assert_eq!(v.cases.len(), 21);
    for alg in Algorithm::ALL {
        assert_eq!(v.case(alg).tc_id, alg.name());
    }
}

/// Load `pk`; verify `s` (empty context) and `sWithContext`, each only under
/// its own context; the signatures have the expected lengths.
#[test]
fn appendix_e_signatures_verify() {
    let v = vectors();
    for alg in Algorithm::ALL {
        let c = v.case(alg);
        let vk = VerifyingKey::from_bytes(alg, &c.pk).unwrap();
        assert_eq!(vk.as_bytes(), c.pk);
        assert_eq!(vk.algorithm(), alg);
        vk.verify(&v.m, b"", &c.s)
            .unwrap_or_else(|e| panic!("{}: s: {e}", alg.name()));
        vk.verify(&v.m, &v.ctx, &c.s_with_context)
            .unwrap_or_else(|e| panic!("{}: sWithContext: {e}", alg.name()));
        assert_eq!(
            vk.verify(&v.m, &v.ctx, &c.s),
            Err(Error::InvalidSignature),
            "{}",
            alg.name()
        );
        assert_eq!(
            vk.verify(&v.m, b"", &c.s_with_context),
            Err(Error::InvalidSignature),
            "{}",
            alg.name()
        );
        assert_eq!(
            vk.verify(b"The quick brown fox jumps over the lazy dog", b"", &c.s),
            Err(Error::InvalidSignature)
        );
        for s in [&c.s, &c.s_with_context] {
            assert!(s.len() <= alg.max_signature_len(), "{}", alg.name());
            if !matches!(alg.traditional(), Traditional::Ecdsa { .. }) {
                assert_eq!(s.len(), alg.max_signature_len(), "{}", alg.name());
            }
        }
        // The component accessors split the key where §4.1 does.
        let split = alg.ml_dsa().public_key_len();
        assert_eq!(vk.ml_dsa_public_key(), &c.pk[..split]);
        assert_eq!(vk.traditional_public_key(), &c.pk[split..]);
    }
}

/// Load `sk` and `sk_pkcs8`; both derive `pk` and re-encode byte for byte;
/// fresh signatures (hedged, and deterministic where supported) verify with
/// the vector key, under their context only.
#[test]
fn appendix_e_private_keys_sign() {
    let v = vectors();
    for alg in Algorithm::ALL {
        let c = v.case(alg);
        let sk = vector_key(alg);
        assert_eq!(sk.algorithm(), alg);
        assert_eq!(sk.verifying_key().as_bytes(), c.pk, "{}", alg.name());
        assert_eq!(sk.to_bytes().unwrap().as_slice(), c.sk, "{}", alg.name());

        let p8 = SigningKey::from_pkcs8_der(&c.sk_pkcs8).unwrap();
        assert_eq!(p8.algorithm(), alg);
        assert_eq!(p8.verifying_key(), sk.verifying_key());
        assert_eq!(
            sk.to_pkcs8_der().unwrap().as_slice(),
            c.sk_pkcs8,
            "{}",
            alg.name()
        );

        let vk = VerifyingKey::from_bytes(alg, &c.pk).unwrap();
        for ctx in [&b""[..], &v.ctx] {
            let other: &[u8] = if ctx.is_empty() { &v.ctx } else { b"" };
            let sig = p8.sign(&v.m, ctx, &OsRng).unwrap();
            vk.verify(&v.m, ctx, &sig).unwrap();
            assert_eq!(vk.verify(&v.m, other, &sig), Err(Error::InvalidSignature));
            // Hedged signatures differ.
            let again = sk.sign(&v.m, ctx, &OsRng).unwrap();
            assert_ne!(sig, again);
            vk.verify(&v.m, ctx, &again).unwrap();
            match sk.sign_deterministic(&v.m, ctx) {
                Ok(det) => {
                    vk.verify(&v.m, ctx, &det).unwrap();
                    assert_eq!(det, sk.sign_deterministic(&v.m, ctx).unwrap());
                    assert!(!matches!(alg.traditional(), Traditional::RsaPss { .. }));
                }
                Err(e) => {
                    assert_eq!(e, Error::Unsupported);
                    assert!(matches!(alg.traditional(), Traditional::RsaPss { .. }));
                }
            }
        }
    }
}

/// Parse `x5c`: its public key is the vector key in our
/// `SubjectPublicKeyInfo` encoding, both signature algorithm identifiers
/// name the composite OID with absent parameters, and the self-signature
/// over the DER `tbsCertificate` verifies (empty context).
#[test]
fn appendix_e_certificates_verify() {
    let v = vectors();
    for alg in Algorithm::ALL {
        let c = v.case(alg);
        let cert = parse_certificate(&c.x5c);
        let vk = VerifyingKey::from_bytes(alg, &c.pk).unwrap();
        assert_eq!(cert.spki, vk.to_spki_der().unwrap(), "{}", alg.name());
        assert_eq!(VerifyingKey::from_spki_der(cert.spki).unwrap(), vk);
        assert_eq!(cert.signature_oid, alg.oid());
        assert_eq!(cert.tbs_signature_oid, alg.oid());
        assert!(cert.parameters_absent);
        vk.verify(cert.tbs, b"", cert.signature)
            .unwrap_or_else(|e| panic!("{}: certificate: {e}", alg.name()));
        let mut tbs = cert.tbs.to_vec();
        let last = tbs.len() - 1;
        tbs[last] ^= 1;
        assert!(vk.verify(&tbs, b"", cert.signature).is_err());
    }
}

/// The pure ML-DSA cases, through the plain `mldsa` API.
#[test]
fn appendix_e_pure_ml_dsa() {
    fn check<P: ParameterSet>(oid_arc: u8) {
        let v = vectors();
        let c = v
            .cases
            .iter()
            .find(|c| c.tc_id == format!("id-{}", P::NAME))
            .unwrap();
        let vk = mldsa::VerifyingKey::<P>::from_bytes(&c.pk).unwrap();
        vk.verify(&v.m, &c.s).unwrap();
        vk.verify_with_context(&v.m, &v.ctx, &c.s_with_context)
            .unwrap();
        assert!(vk.verify(&v.m, &c.s_with_context).is_err());
        assert!(vk.verify_with_context(&v.m, &v.ctx, &c.s).is_err());

        let seed: [u8; 32] = c.sk.as_slice().try_into().unwrap();
        let sk = mldsa::SigningKey::<P>::from_seed(&seed);
        assert_eq!(sk.verifying_key(), &vk);
        let p8 = mldsa::SigningKey::<P>::from_pkcs8_der(&c.sk_pkcs8).unwrap();
        assert_eq!(p8.seed(), Some(&seed));
        let sig = p8.sign(&v.m, &v.ctx, &OsRng).unwrap();
        vk.verify_with_context(&v.m, &v.ctx, sig.as_ref()).unwrap();

        let cert = parse_certificate(&c.x5c);
        assert_eq!(*cert.signature_oid.last().unwrap(), oid_arc);
        assert_eq!(
            mldsa::VerifyingKey::<P>::from_spki_der(cert.spki).unwrap(),
            vk
        );
        vk.verify(cert.tbs, cert.signature).unwrap();
    }
    check::<MlDsa44>(0x11);
    check::<MlDsa65>(0x12);
    check::<MlDsa87>(0x13);
}
