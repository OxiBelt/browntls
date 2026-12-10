//! Certificate paths and CRLs signed with SLH-DSA (RFC 9909, pure and
//! HashSLH-DSA) and composite ML-DSA (RFC 10073), with the test signers
//! and oracles of `common/slh_dsa.rs` and `common/composite.rs`: whole
//! chains of one family, mixed chains, the supplied algorithms deciding,
//! damaged signatures, and revocation by CRLs these keys sign.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/composite.rs"]
mod composite;
#[path = "common/ml_dsa.rs"]
mod ml_dsa;
#[path = "common/slh_dsa.rs"]
mod slh_dsa;
#[path = "common/x509_builder.rs"]
mod x509;

use browntls_pki::{
    BorrowedCertRevocationList, CertRevocationList, CertificateDer, Error, ExpirationPolicy,
    KeyUsage, RevocationCheckDepth, RevocationOptionsBuilder, SignatureVerificationAlgorithm,
    UnknownStatusPolicy, anchor_from_trusted_cert,
};
use common::{ALGS, NOW};
use composite::CompositeKey;
use ml_dsa::{Counted, Key, ML_DSA_ALGS, Set};
use slh_dsa::{SLH_DSA_ALGS, Slh, SlhKey};
use x509::{CertSpec, CrlSpec, SignKey, ku};

const EE_SERIAL: &[u8] = &[0x7a, 0x01];
const THIS_UPDATE: u64 = 1_717_000_000;
const NEXT_UPDATE: u64 = 1_718_000_000;

fn all_algs() -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let mut algs: Vec<_> = ALGS
        .iter()
        .chain(ML_DSA_ALGS)
        .chain(SLH_DSA_ALGS)
        .copied()
        .collect();
    algs.extend(composite::composite_algs());
    algs
}

/// `root -> intermediate -> end entity` with the given keys.
struct Chain {
    root: Vec<u8>,
    int: Vec<u8>,
    ee: Vec<u8>,
}

impl Chain {
    fn new(root_key: &dyn SignKey, int_key: &dyn SignKey, ee_key: &dyn SignKey) -> Self {
        Self {
            root: CertSpec::ca("root", "root", root_key).sign(root_key),
            int: CertSpec::ca("intermediate", "root", int_key)
                .key_usage(Some(&[ku::KEY_CERT_SIGN, ku::CRL_SIGN]))
                .sign(root_key),
            ee: CertSpec::ee("end entity", "intermediate", ee_key)
                .serial(EE_SERIAL)
                .sign(int_key),
        }
    }

    fn verify_with(
        &self,
        int: &[u8],
        algs: &[&dyn SignatureVerificationAlgorithm],
        crls: &[&CertRevocationList<'_>],
    ) -> Result<(), Error> {
        let root = CertificateDer::from(&self.root[..]);
        let anchors = [anchor_from_trusted_cert(&root).unwrap()];
        let revocation = (!crls.is_empty()).then(|| {
            RevocationOptionsBuilder::new(crls)
                .unwrap()
                .with_depth(RevocationCheckDepth::EndEntity)
                .with_status_policy(UnknownStatusPolicy::Deny)
                .with_expiration_policy(ExpirationPolicy::Enforce)
                .build()
        });
        common::verify(
            &CertificateDer::from(&self.ee[..]),
            &[CertificateDer::from(int)],
            &anchors,
            algs,
            NOW,
            KeyUsage::server_auth(),
            revocation,
            None,
        )
    }

    fn verify(&self, algs: &[&dyn SignatureVerificationAlgorithm]) -> Result<(), Error> {
        self.verify_with(&self.int, algs, &[])
    }
}

/// One family's keys for `root`, `intermediate` and `end entity`.
fn family(name: &str) -> [Box<dyn SignKey>; 3] {
    let key = |label: &str| -> Box<dyn SignKey> {
        match name {
            "pure" => Box::new(SlhKey::new(Slh::Sha2_128f, label)),
            "hash" => Box::new(SlhKey::new(Slh::HashSha2_128f, label)),
            "composite" => Box::new(CompositeKey::mldsa44_p256(label)),
            "composite65" => Box::new(CompositeKey::mldsa65_p256(label)),
            _ => unreachable!(),
        }
    };
    [key("root"), key("intermediate"), key("end entity")]
}

#[test]
fn chains_of_one_family_validate() {
    for name in ["pure", "hash", "composite", "composite65"] {
        let [root, int, ee] = family(name);
        let chain = Chain::new(root.as_ref(), int.as_ref(), ee.as_ref());
        assert_eq!(chain.verify(&all_algs()), Ok(()), "{name}");
        // Only the supplied algorithms are accepted: classical and ML-DSA
        // ones leave both signatures unsupported.
        let classical: Vec<_> = ALGS.iter().chain(ML_DSA_ALGS).copied().collect();
        assert_eq!(
            chain.verify(&classical),
            Err(Error::UnsupportedSignatureAlgorithm),
            "{name}"
        );
    }
}

#[test]
fn each_signature_is_checked_by_its_own_algorithm() {
    // Root and intermediate of different families: each verification goes
    // to the algorithm of its issuer key, once.
    let root = SlhKey::new(Slh::HashSha2_128f, "root");
    let int = CompositeKey::mldsa44_p256("intermediate");
    let ee = Key::ml_dsa(Set::MlDsa44, "end entity");
    let chain = Chain::new(&root, &int, &ee);
    let hash = Counted::new(&slh_dsa::HASH_SLH_DSA_SHA2_128F_SHA256);
    let comp = Counted::new(&composite::MLDSA44_ECDSA_P256_SHA256);
    assert_eq!(chain.verify(&[&hash, &comp]), Ok(()));
    assert_eq!((hash.counts(), comp.counts()), ((1, 1), (1, 1)));
    // Without the root's algorithm the path is unsupported. Signatures are
    // checked from the trust anchor down, so the end entity's is not
    // checked at all.
    comp.reset();
    assert_eq!(
        chain.verify(&[&comp]),
        Err(Error::UnsupportedSignatureAlgorithm)
    );
    assert_eq!(comp.counts(), (0, 0));
    // The pure SLH-DSA algorithm does not stand in for the HashSLH-DSA one.
    assert_eq!(
        chain.verify(&[&slh_dsa::SLH_DSA_SHA2_128F, &comp]),
        Err(Error::UnsupportedSignatureAlgorithm)
    );
}

#[test]
fn damaged_signatures_are_invalid() {
    for name in ["pure", "hash", "composite"] {
        let [root, int, ee] = family(name);
        let int_key = int.as_ref();
        let chain = Chain::new(root.as_ref(), int_key, ee.as_ref());
        let spec = CertSpec::ca("intermediate", "root", int_key)
            .key_usage(Some(&[ku::KEY_CERT_SIGN, ku::CRL_SIGN]));
        let signed = spec.signed(root.as_ref());
        let sig = signed.signature().to_vec();
        // The first, middle and last octets, then a truncated and an
        // extended signature.
        for index in [0, sig.len() / 2, sig.len() - 1] {
            let mut damaged = signed.clone();
            let mut bytes = sig.clone();
            bytes[index] ^= 0x01;
            damaged.set_signature(&bytes);
            assert_eq!(
                chain.verify_with(&damaged.der(), &all_algs(), &[]),
                Err(Error::InvalidSignatureForPublicKey),
                "{name} {index}"
            );
        }
        for bytes in [&sig[..sig.len() - 1], &[&sig[..], &[0x00]].concat()[..]] {
            let mut damaged = signed.clone();
            damaged.set_signature(bytes);
            assert_eq!(
                chain.verify_with(&damaged.der(), &all_algs(), &[]),
                Err(Error::InvalidSignatureForPublicKey),
                "{name} {}",
                bytes.len()
            );
        }
    }
}

#[test]
fn both_composite_components_must_verify() {
    // A composite signature whose ML-DSA or ECDSA part is replaced by that
    // of another key's composite signature over the same certificate.
    let root = CompositeKey::mldsa44_p256("root");
    let other = CompositeKey::mldsa44_p256("other");
    let int = Key::ml_dsa(Set::MlDsa44, "intermediate");
    let ee = Key::ml_dsa(Set::MlDsa44, "end entity");
    let chain = Chain::new(&root, &int, &ee);
    let spec = CertSpec::ca("intermediate", "root", &int)
        .key_usage(Some(&[ku::KEY_CERT_SIGN, ku::CRL_SIGN]));
    let genuine = spec.signed(&root);
    let forged = spec.signed(&other);
    let split = Set::MlDsa44.signature_len();
    let (ml_dsa, ecdsa) = genuine.signature().split_at(split);
    let (other_ml_dsa, other_ecdsa) = forged.signature().split_at(split);
    for (label, sig) in [
        ("genuine", [ml_dsa, ecdsa].concat()),
        ("ECDSA part replaced", [ml_dsa, other_ecdsa].concat()),
        ("ML-DSA part replaced", [other_ml_dsa, ecdsa].concat()),
        ("ML-DSA part alone", ml_dsa.to_vec()),
    ] {
        let mut cert = genuine.clone();
        cert.set_signature(&sig);
        let expected = if label == "genuine" {
            Ok(())
        } else {
            Err(Error::InvalidSignatureForPublicKey)
        };
        assert_eq!(
            chain.verify_with(&cert.der(), &all_algs(), &[]),
            expected,
            "{label}"
        );
    }
}

fn parse(der: &[u8]) -> CertRevocationList<'_> {
    CertRevocationList::from(BorrowedCertRevocationList::from_der(der).unwrap())
}

#[test]
fn crls_signed_by_signature_only_issuers() {
    for name in ["pure", "hash", "composite"] {
        let [root, int, ee] = family(name);
        let chain = Chain::new(root.as_ref(), int.as_ref(), ee.as_ref());
        let revoking = CrlSpec::new("intermediate", THIS_UPDATE, NEXT_UPDATE)
            .revoke(EE_SERIAL, THIS_UPDATE - 1000)
            .sign(int.as_ref());
        let empty = CrlSpec::new("intermediate", THIS_UPDATE, NEXT_UPDATE).sign(int.as_ref());
        let (revoking, empty) = (parse(&revoking), parse(&empty));
        assert_eq!(
            chain.verify_with(&chain.int, &all_algs(), &[&revoking]),
            Err(Error::CertRevoked),
            "{name}"
        );
        assert_eq!(
            chain.verify_with(&chain.int, &all_algs(), &[&empty]),
            Ok(()),
            "{name}"
        );
        // The CRL's own signature is verified with the issuer's key.
        let int_spki = x509::spki_of(int.as_ref());
        assert_eq!(
            empty.verify_signature(&all_algs(), &int_spki),
            Ok(()),
            "{name}"
        );
    }
}
