//! Certificate path validation through the RustCrypto provider's default
//! `WebPkiServerVerifier` and `WebPkiClientVerifier` with SLH-DSA and
//! composite ML-DSA roots and intermediates, the off switches, the Ed448
//! composite the provider refuses, and chains that must fail.

use browntls_crypto::composite_mldsa::Algorithm as Composite;
use browntls_crypto::composite_mldsa::Traditional;
use browntls_crypto::slhdsa::ParameterSet;
use browntls_pki::alg_id;

use crate::ml_dsa::{Key, Set};
use crate::x509::{CertSpec, SignKey, Signed, flip};
use crate::{
    BAD_SIGNATURE, COMPOSITE_IDS, Chain, CompositeKey, Purpose, Relabelled, SlhKey, UNSUPPORTED,
    chain, classical_provider, default_provider, ml_dsa_x509_provider, native_provider,
};

/// The chain validates for its purpose with the default provider (and the
/// native one), and is refused as unsupported by the classical and
/// X.509-only ML-DSA tables.
fn accepted_by_default_only(chain: &Chain, purpose: Purpose, what: &str) {
    let verify = |provider| match purpose {
        Purpose::Server => chain.verify_server(provider, &[]),
        Purpose::Client => chain.verify_client(provider),
    };
    assert_eq!(verify(default_provider()), Ok(()), "{what}");
    assert_eq!(verify(native_provider()), Ok(()), "{what}");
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
        let root = SlhKey::pure(set, "rc root");
        let int = SlhKey::hash(set, "rc intermediate");
        let chain = chain(&root, &[&int], &ee, Purpose::Server);
        accepted_by_default_only(&chain, Purpose::Server, set.name());
    }
}

/// A small ("s") parameter set with the SHA-512 pre-hash as a root over a
/// client end entity (pure SLH-DSA-SHA2-128s is the RFC 9909 example in
/// `vectors.rs`).
#[test]
fn slh_dsa_small_set_root() {
    let root = SlhKey::hash(ParameterSet::Sha2_192s, "rc root");
    let ee = Key::ml_dsa(Set::MlDsa44, "end entity");
    let chain = chain(&root, &[], &ee, Purpose::Client);
    accepted_by_default_only(&chain, Purpose::Client, "SHA2-192s");
}

/// The supported composites whose keys generate quickly (all but the RSA
/// 3072 and 4096 ones, which the RFC 10073 vectors and the differential
/// tests cover), each as a root over an ECDSA end entity; the Ed448
/// composite root verifies with the native provider and is refused as
/// unsupported here.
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
        if alg == Composite::MlDsa87Ed448Shake256 {
            assert_eq!(chain.verify_server(native_provider(), &[]), Ok(()));
            for provider in [default_provider(), classical_provider()] {
                assert_eq!(chain.verify_server(provider, &[]), Err(UNSUPPORTED));
            }
            continue;
        }
        accepted_by_default_only(&chain, Purpose::Server, alg.name());
    }
}

/// Composite roots and intermediates over ECDSA and ML-DSA end entities,
/// for servers and clients, and SLH-DSA, composite, ML-DSA and classical
/// issuers in one path.
#[test]
fn composite_and_mixed_chains() {
    let p256 = Key::p256();
    let ml_dsa = Key::ml_dsa(Set::MlDsa65, "end entity");
    let cases: [(Composite, Composite, &dyn SignKey); 2] = [
        (
            Composite::MlDsa44EcdsaP256Sha256,
            Composite::MlDsa65Ed25519Sha512,
            &p256,
        ),
        (
            Composite::MlDsa87EcdsaBrainpoolP384r1Sha512,
            Composite::MlDsa44Rsa2048PssSha256,
            &ml_dsa,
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
    let composite = CompositeKey::new(Composite::MlDsa65EcdsaP384Sha512);
    let slh = SlhKey::pure(ParameterSet::Sha2_128f, "rc mixed");
    let ml_dsa = Key::ml_dsa(Set::MlDsa87, "rc mixed");
    let chains = [
        chain(&composite, &[&slh], &ml_dsa, Purpose::Server),
        chain(&slh, &[&composite, &ml_dsa], &p256, Purpose::Server),
        chain(&p256, &[&slh, &composite], &p256, Purpose::Server),
    ];
    for (i, chain) in chains.iter().enumerate() {
        accepted_by_default_only(chain, Purpose::Server, &format!("chain {i}"));
    }
}

/// An Ed448 composite intermediate under a supported composite root: the
/// path fails at the intermediate's signature over the end entity.
#[test]
fn ed448_composite_intermediate_is_unsupported() {
    let root = CompositeKey::new(Composite::MlDsa44Ed25519Sha512);
    let int = CompositeKey::new(Composite::MlDsa87Ed448Shake256);
    let chain = chain(&root, &[&int], &Key::p256(), Purpose::Server);
    assert_eq!(chain.verify_server(native_provider(), &[]), Ok(()));
    assert_eq!(
        chain.verify_server(default_provider(), &[]),
        Err(UNSUPPORTED)
    );
}

/// A chain `root -> end entity` whose end entity is signed by `signer`
/// under `label`'s identifier.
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
/// signature, nor the reverse; a composite key verifies its own composite
/// only; a corrupted signature fails the path.
#[test]
fn confusions_and_corruptions_fail() {
    let pure = SlhKey::pure(ParameterSet::Shake128f, "rc confused");
    let hash = SlhKey::hash(ParameterSet::Shake128f, "rc confused");
    for (key, other) in [(&pure, &hash), (&hash, &pure)] {
        assert_eq!(
            signed_ee(key, key, other).verify_server(default_provider(), &[]),
            Err(BAD_SIGNATURE)
        );
        assert_eq!(
            signed_ee(key, other, other).verify_server(default_provider(), &[]),
            Err(UNSUPPORTED)
        );
        assert_eq!(
            signed_ee(key, key, key).verify_server(default_provider(), &[]),
            Ok(())
        );
    }

    let key = CompositeKey::new(Composite::MlDsa65Ed25519Sha512);
    for other in [alg_id::MLDSA65_ECDSA_P256_SHA512, alg_id::ML_DSA_65] {
        let label = Relabelled {
            key: &key,
            id: other,
        };
        assert_eq!(
            signed_ee(&label, &label, &key).verify_server(default_provider(), &[]),
            Err(BAD_SIGNATURE),
            "{other:?}"
        );
        assert_eq!(
            signed_ee(&key, &label, &key).verify_server(default_provider(), &[]),
            Err(UNSUPPORTED),
            "{other:?}"
        );
    }

    let root = CompositeKey::new(Composite::MlDsa44EcdsaP256Sha256);
    let int = SlhKey::pure(ParameterSet::Sha2_128f, "rc corrupted");
    let ee = Key::p256();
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
            Err(BAD_SIGNATURE)
        );
    }
    let signed = CertSpec::ee("end entity", "intermediate 0", &ee).signed(&int);
    let mut tampered = signed.clone();
    tampered.set_signature(&flip(signed.signature().to_vec(), 5000));
    let chain = Chain {
        ee: tampered.der(),
        ..chain(&root, &[&int], &ee, Purpose::Server)
    };
    assert_eq!(
        chain.verify_server(default_provider(), &[]),
        Err(BAD_SIGNATURE)
    );
}
