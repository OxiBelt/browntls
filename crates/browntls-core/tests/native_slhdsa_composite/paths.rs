//! Certificate path validation through the default `WebPkiServerVerifier`
//! and `WebPkiClientVerifier` with SLH-DSA and composite ML-DSA roots and
//! intermediates, the off switches, and chains that must fail: pure and
//! HashSLH-DSA confused, the wrong composite, a stripped composite
//! signature, corrupted signatures and forbidden key usages.

use browntls_crypto::composite_mldsa::Algorithm as Composite;
use browntls_crypto::composite_mldsa::Traditional;
use browntls_crypto::slhdsa::ParameterSet;
use browntls_pki::{AlgorithmIdentifier, alg_id};

use crate::ml_dsa::{Key, Set};
use crate::x509::{CertSpec, SignKey, Signed, flip, ku};
use crate::{
    BAD_SIGNATURE, COMPOSITE_IDS, Chain, CompositeKey, Purpose, Relabelled, SlhKey, UNSUPPORTED,
    chain, classical_provider, default_provider, ml_dsa_x509_provider, other_pki_error,
};

/// The chain validates for its purpose with the default provider and is
/// refused as unsupported by the classical and X.509-only ML-DSA tables.
fn accepted_by_default_only(chain: &Chain, purpose: Purpose, what: &str) {
    let verify = |provider| match purpose {
        Purpose::Server => chain.verify_server(provider, &[]),
        Purpose::Client => chain.verify_client(provider),
    };
    assert_eq!(verify(default_provider()), Ok(()), "{what}");
    assert_eq!(verify(classical_provider()), Err(UNSUPPORTED), "{what}");
    assert_eq!(verify(ml_dsa_x509_provider()), Err(UNSUPPORTED), "{what}");
}

/// Every fast SLH-DSA parameter set, as a pure SLH-DSA root and a
/// HashSLH-DSA intermediate (twelve of the 24 algorithms in a path).
#[test]
fn slh_dsa_fast_sets_as_root_and_intermediate() {
    let ee = Key::p256();
    for set in ParameterSet::ALL
        .into_iter()
        .filter(|s| s.name().ends_with('f'))
    {
        let root = SlhKey::pure(set, "root");
        let int = SlhKey::hash(set, "intermediate");
        let chain = chain(&root, &[&int], &ee, Purpose::Server);
        accepted_by_default_only(&chain, Purpose::Server, set.name());
    }
}

/// The small ("s") parameter sets sign slowly: one HashSLH-DSA root here
/// (pure SLH-DSA-SHA2-128s is the RFC 9909 example in `vectors.rs`), with
/// a client end entity.
#[test]
fn slh_dsa_small_set_root() {
    let root = SlhKey::hash(ParameterSet::Shake192s, "root");
    let ee = Key::ml_dsa(Set::MlDsa44, "end entity");
    let chain = chain(&root, &[], &ee, Purpose::Client);
    accepted_by_default_only(&chain, Purpose::Client, "SHAKE-192s");
}

/// The composite algorithms whose keys generate quickly (all but the RSA
/// 3072 and 4096 ones, which the RFC 10073 vectors cover), each as a root
/// over an ECDSA end entity.
#[test]
fn composite_roots() {
    let ee = Key::p256();
    for (alg, _) in COMPOSITE_IDS {
        let big_rsa = matches!(
            alg.traditional(),
            Traditional::RsaPss { modulus_bits, .. } | Traditional::RsaPkcs1v15 { modulus_bits, .. }
                if modulus_bits > 2048
        );
        if big_rsa {
            continue;
        }
        let root = CompositeKey::new(alg);
        let chain = chain(&root, &[], &ee, Purpose::Server);
        accepted_by_default_only(&chain, Purpose::Server, alg.name());
    }
}

/// Composite roots and intermediates over ECDSA and ML-DSA end entities,
/// for servers and clients: ML-DSA-44 with P-256, ML-DSA-65 with Ed25519,
/// ML-DSA-87 with Ed448, ML-DSA-65 with brainpoolP256r1 and ML-DSA-44
/// with RSA-2048 (PSS).
#[test]
fn composite_chains() {
    let p256 = Key::p256();
    let ml_dsa = Key::ml_dsa(Set::MlDsa65, "end entity");
    let cases: [(Composite, Composite, &dyn SignKey); 3] = [
        (
            Composite::MlDsa44EcdsaP256Sha256,
            Composite::MlDsa65Ed25519Sha512,
            &p256,
        ),
        (
            Composite::MlDsa87Ed448Shake256,
            Composite::MlDsa65EcdsaBrainpoolP256r1Sha512,
            &ml_dsa,
        ),
        (
            Composite::MlDsa44Rsa2048PssSha256,
            Composite::MlDsa44Ed25519Sha512,
            &p256,
        ),
    ];
    for (root, int, ee) in cases {
        let what = format!("{} / {}", root.name(), int.name());
        let root = CompositeKey::new(root);
        let int = CompositeKey::new(int);
        for purpose in [Purpose::Server, Purpose::Client] {
            let chain = chain(&root, &[&int], ee, purpose);
            accepted_by_default_only(&chain, purpose, &what);
        }
    }
}

/// SLH-DSA, composite ML-DSA, ML-DSA and classical issuers in one path.
#[test]
fn mixed_chains() {
    let composite = CompositeKey::new(Composite::MlDsa65EcdsaP256Sha512);
    let slh = SlhKey::pure(ParameterSet::Sha2_128f, "mixed");
    let ml_dsa = Key::ml_dsa(Set::MlDsa87, "mixed");
    let p256 = Key::p256();
    let chains = [
        chain(&composite, &[&slh], &ml_dsa, Purpose::Server),
        chain(&slh, &[&composite, &ml_dsa], &p256, Purpose::Server),
        chain(&ml_dsa, &[&slh, &composite], &p256, Purpose::Server),
    ];
    for (i, chain) in chains.iter().enumerate() {
        accepted_by_default_only(chain, Purpose::Server, &format!("chain {i}"));
    }
    // A classical root over SLH-DSA: the X.509-only ML-DSA table still
    // fails on the SLH-DSA signature below the root.
    let chain = chain(&p256, &[&slh], &ml_dsa, Purpose::Client);
    accepted_by_default_only(&chain, Purpose::Client, "classical root");
}

/// A chain `root -> end entity` whose end entity's signature is
/// `signed` (from `tbs` built for `label`'s identifier).
fn signed_ee(root: &dyn SignKey, label: &dyn SignKey, signer: &dyn SignKey) -> Chain {
    let root_cert = CertSpec::ca("root", "root", root).sign(root);
    let ee_key = Key::p256();
    let spec = CertSpec::ee("end entity", "root", &ee_key);
    let tbs = spec.tbs(label);
    let ee = Signed::new(tbs, label.sig_alg().as_bytes().to_vec(), signer).der();
    Chain {
        root: root_cert,
        intermediates: Vec::new(),
        ee,
    }
}

/// RFC 9909 §8: a key labelled pure SLH-DSA never verifies a HashSLH-DSA
/// signature, nor the reverse, even over the same key material.
#[test]
fn pure_and_hash_slh_dsa_are_not_confused() {
    for set in [ParameterSet::Sha2_128f, ParameterSet::Shake128f] {
        let pure = SlhKey::pure(set, "confused");
        let hash = SlhKey::hash(set, "confused");
        assert_eq!(pure.public_key(), hash.public_key());
        let provider = default_provider;
        // Signature made with the other form, labelled as the key's.
        for (key, other) in [(&pure, &hash), (&hash, &pure)] {
            let chain = signed_ee(key, key, other);
            assert_eq!(chain.verify_server(provider(), &[]), Err(BAD_SIGNATURE));
            // Labelled honestly, the signature's identifier is not the
            // key's: no algorithm takes that pair.
            let chain = signed_ee(key, other, other);
            assert_eq!(chain.verify_server(provider(), &[]), Err(UNSUPPORTED));
            // The genuine pair verifies.
            let chain = signed_ee(key, key, key);
            assert_eq!(chain.verify_server(provider(), &[]), Ok(()));
        }
    }
}

/// The ML-DSA component of a composite key and signature, presented as
/// plain ML-DSA (a stripping attempt, RFC 10073 §9.2.3).
struct Stripped<'a>(&'a CompositeKey);

impl SignKey for Stripped<'_> {
    fn key_alg(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn sig_alg(&self) -> AlgorithmIdentifier {
        alg_id::ML_DSA_65
    }

    fn public_key(&self) -> Vec<u8> {
        self.0.key.verifying_key().ml_dsa_public_key().to_vec()
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sig = self.0.sign(msg);
        sig[..3309].to_vec()
    }
}

/// A composite key verifies its own composite only.
#[test]
fn wrong_composite_and_stripped_signatures() {
    let key = CompositeKey::new(Composite::MlDsa65Ed25519Sha512);
    let provider = default_provider;
    assert_eq!(
        signed_ee(&key, &key, &key).verify_server(provider(), &[]),
        Ok(())
    );
    // The signature labelled as another composite: unsupported for the
    // key.
    for other in [
        alg_id::MLDSA44_ED25519_SHA512,
        alg_id::MLDSA65_ECDSA_P256_SHA512,
        alg_id::ML_DSA_65,
        alg_id::ED25519,
    ] {
        let label = Relabelled {
            key: &key,
            id: other,
        };
        assert_eq!(
            signed_ee(&key, &label, &key).verify_server(provider(), &[]),
            Err(UNSUPPORTED),
            "{other:?}"
        );
    }
    // The key and signature both labelled as another composite of the same
    // ML-DSA parameter set, or as plain ML-DSA: the key does not decode
    // for that algorithm, or the signature has the wrong length.
    for other in [alg_id::MLDSA65_ECDSA_P256_SHA512, alg_id::ML_DSA_65] {
        let label = Relabelled {
            key: &key,
            id: other,
        };
        assert_eq!(
            signed_ee(&label, &label, &key).verify_server(provider(), &[]),
            Err(BAD_SIGNATURE),
            "{other:?}"
        );
    }
    // The ML-DSA component alone under its own key, as plain ML-DSA: it
    // signed `M'` with the label as context, not the certificate.
    let stripped = Stripped(&key);
    assert_eq!(
        signed_ee(&stripped, &stripped, &stripped).verify_server(provider(), &[]),
        Err(BAD_SIGNATURE)
    );
}

/// A corrupted byte in either component of a composite signature, or in
/// an SLH-DSA signature, fails the path with `BadSignature`.
#[test]
fn corrupted_signatures() {
    let root = CompositeKey::new(Composite::MlDsa44EcdsaP256Sha256);
    let int = SlhKey::pure(ParameterSet::Shake128f, "corrupted");
    let ee = Key::p256();
    let good = chain(&root, &[&int], &ee, Purpose::Server);
    assert_eq!(good.verify_server(default_provider(), &[]), Ok(()));

    // The intermediate's composite signature: the ML-DSA part, then the
    // ECDSA part.
    let signed = CertSpec::ca("intermediate 0", "root", &int).signed(&root);
    for index in [10, signed.signature().len() - 3] {
        let mut tampered = signed.clone();
        tampered.set_signature(&flip(signed.signature().to_vec(), index));
        let chain = Chain {
            intermediates: vec![tampered.der()],
            ..chain(&root, &[&int], &ee, Purpose::Server)
        };
        assert_eq!(
            chain.verify_server(default_provider(), &[]),
            Err(BAD_SIGNATURE),
            "{index}"
        );
    }
    // The end entity's SLH-DSA signature.
    let signed = CertSpec::ee("end entity", "intermediate 0", &ee).signed(&int);
    let mut tampered = signed.clone();
    tampered.set_signature(&flip(signed.signature().to_vec(), 5000));
    let chain = Chain {
        ee: tampered.der(),
        ..good
    };
    assert_eq!(
        chain.verify_server(default_provider(), &[]),
        Err(BAD_SIGNATURE)
    );
}

/// RFC 9909 §6 and RFC 10073 §5.2: an intermediate with an SLH-DSA or
/// composite key and keyEncipherment is refused.
#[test]
fn forbidden_key_usage_of_intermediates() {
    let ee = Key::p256();
    let slh = SlhKey::pure(ParameterSet::Sha2_128f, "key usage");
    let composite = CompositeKey::new(Composite::MlDsa44Ed25519Sha512);
    let root = Key::ml_dsa(Set::MlDsa44, "key usage root");
    for int in [&slh as &dyn SignKey, &composite] {
        let root_cert = CertSpec::ca("root", "root", &root).sign(&root);
        let int_cert = CertSpec::ca("intermediate 0", "root", int)
            .key_usage(Some(&[ku::KEY_CERT_SIGN, ku::KEY_ENCIPHERMENT]))
            .sign(&root);
        let chain = Chain {
            root: root_cert,
            intermediates: vec![int_cert],
            ee: CertSpec::ee("end entity", "intermediate 0", &ee).sign(int),
        };
        assert_eq!(
            other_pki_error(chain.verify_server(default_provider(), &[])),
            browntls_pki::Error::KeyUsageNotPermittedForPublicKey
        );
    }
}
