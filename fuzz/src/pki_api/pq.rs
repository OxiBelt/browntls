//! SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073) through the native
//! and RustCrypto providers' default certificate path lists
//! (`native::DEFAULT_VERIFICATION_ALGS` and
//! `rustcrypto::DEFAULT_VERIFICATION_ALGS`, the `all` lists of their
//! `default_provider()`), the tables that leave them out, and fuzzed
//! subsets of the two new lists of each provider: the RFC 9909 Appendix
//! C.3 certificate, and signatures over [`MESSAGE`] by an SLH-DSA key and
//! four composite keys (Ed25519, Ed448, ECDSA P-256 and RSA-2048
//! PKCS #1 v1.5 components) made once per process from fixed bytes. Every
//! composite and SLH-DSA algorithm of either provider gives the same
//! answer as the other provider's algorithm of the same identifier, for
//! the genuine key and for fuzzed key bytes; the RustCrypto provider has
//! none for the Ed448 composite.

use std::sync::OnceLock;

use browntls_core::crypto::{native, rustcrypto};
use browntls_crypto::rand::SecureRandom;
use browntls_crypto::{Error, composite_mldsa, slhdsa};
use browntls_pki::{
    AlgorithmIdentifier, CertificateDer, EndEntityCert, KeyUsage, RawPublicKeyEntity,
    SignatureVerificationAlgorithm, SignedData, SubjectPublicKeyInfoDer, alg_id,
    anchor_from_trusted_cert,
};

use super::chains::{MESSAGE, corrupt, covered, signature_algorithm};
use crate::input::Input;

macro_rules! rfc9909 {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../../crates/browntls-crypto/tests/data/rfc9909/",
            $file
        ))
    };
}

/// Appendix C.3: the self-signed SLH-DSA-SHA2-128s CA certificate.
const C3_CERT: &[u8] = rfc9909!("slh-dsa-sha2-128s-certificate.der");
/// Appendix C.1: its public key.
const C1_SPKI: &[u8] = rfc9909!("slh-dsa-sha2-128s-public-key.der");

/// A key with a signature over [`MESSAGE`]: its SPKI, its identifier, and
/// an identifier its key bytes must never verify under.
struct Signer {
    spki: Vec<u8>,
    id: AlgorithmIdentifier,
    other: AlgorithmIdentifier,
    signature: Vec<u8>,
}

/// A deterministic random stream (SHA-256 of a counter), so that the
/// composite keys with ECDSA and RSA components, which have no fixed-byte
/// form short of a DER private key, are the same in every process.
struct Fixed(std::cell::Cell<u64>);

impl SecureRandom for Fixed {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error> {
        use sha2::Digest as _;
        for chunk in dest.chunks_mut(32) {
            let n = self.0.get();
            self.0.set(n + 1);
            let block = sha2::Sha256::new()
                .chain_update(b"pki_api pq")
                .chain_update(n.to_be_bytes())
                .finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

/// HashSLH-DSA-SHA2-128f, MLDSA44-Ed25519-SHA512 and MLDSA87-Ed448-SHAKE256
/// keys from fixed bytes, and MLDSA44-ECDSA-P256-SHA256 and
/// MLDSA44-RSA2048-PKCS15-SHA256 keys from a fixed random stream (test
/// data), each with a deterministic signature.
fn signers() -> &'static [Signer; 5] {
    static SIGNERS: OnceLock<[Signer; 5]> = OnceLock::new();
    SIGNERS.get_or_init(|| {
        let set = slhdsa::ParameterSet::Sha2_128f;
        let slh = slhdsa::SigningKey::from_seeds(
            slhdsa::Algorithm::hash(set),
            &[1; 16],
            &[2; 16],
            &[3; 16],
        )
        .expect("SLH-DSA key");
        let mut spki = vec![0; slhdsa::VerifyingKey::MAX_SPKI_LEN];
        let len = slh.verifying_key().to_spki_der(&mut spki).expect("SPKI");
        spki.truncate(len);
        let slh = Signer {
            spki,
            id: alg_id::HASH_SLH_DSA_SHA2_128F_SHA256,
            other: alg_id::SLH_DSA_SHA2_128F,
            signature: slh.sign_deterministic(MESSAGE, b"").expect("signing"),
        };
        let signer = |key: composite_mldsa::SigningKey, id, other| Signer {
            spki: key.verifying_key().to_spki_der().expect("SPKI"),
            id,
            other,
            signature: key.sign_deterministic(MESSAGE, b"").expect("signing"),
        };
        let composite = |alg, trad_len: usize, id, other| {
            let bytes: Vec<u8> = [&[7u8; 32][..], &vec![9u8; trad_len]].concat();
            let key = composite_mldsa::SigningKey::from_bytes(alg, &bytes).expect("composite key");
            signer(key, id, other)
        };
        let generated = |alg, id, other| {
            let rng = Fixed(std::cell::Cell::new(0));
            let key = composite_mldsa::SigningKey::generate(alg, &rng).expect("composite key");
            signer(key, id, other)
        };
        [
            slh,
            composite(
                composite_mldsa::Algorithm::MlDsa44Ed25519Sha512,
                32,
                alg_id::MLDSA44_ED25519_SHA512,
                alg_id::MLDSA65_ED25519_SHA512,
            ),
            composite(
                composite_mldsa::Algorithm::MlDsa87Ed448Shake256,
                57,
                alg_id::MLDSA87_ED448_SHAKE256,
                alg_id::ML_DSA_87,
            ),
            generated(
                composite_mldsa::Algorithm::MlDsa44EcdsaP256Sha256,
                alg_id::MLDSA44_ECDSA_P256_SHA256,
                alg_id::MLDSA65_ECDSA_P256_SHA512,
            ),
            generated(
                composite_mldsa::Algorithm::MlDsa44Rsa2048Pkcs15Sha256,
                alg_id::MLDSA44_RSA2048_PKCS15_SHA256,
                alg_id::MLDSA44_RSA2048_PSS_SHA256,
            ),
        ]
    })
}

/// A table: the default list of either provider (directly or through
/// `default_provider`), its classical one, its X.509-only ML-DSA one, or a
/// fuzzed subset of its composite ML-DSA and SLH-DSA lists.
fn table(input: &mut Input<'_>) -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let subset = |mask: u64, lists: [&'static [&'static dyn SignatureVerificationAlgorithm]; 2]| {
        lists
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(i, _)| mask >> i & 1 != 0)
            .map(|(_, a)| *a)
            .collect()
    };
    match input.choose(10) {
        0 => native::DEFAULT_VERIFICATION_ALGS.to_vec(),
        1 => native::default_provider()
            .signature_verification_algorithms
            .all
            .to_vec(),
        2 => native::SUPPORTED_SIG_ALGS.all.to_vec(),
        3 => native::SUPPORTED_SIG_ALGS_WITH_ML_DSA.all.to_vec(),
        4 => subset(
            input.u64(),
            [
                native::COMPOSITE_ML_DSA_VERIFICATION_ALGS,
                native::SLH_DSA_VERIFICATION_ALGS,
            ],
        ),
        5 => rustcrypto::DEFAULT_VERIFICATION_ALGS.to_vec(),
        6 => rustcrypto::default_provider()
            .signature_verification_algorithms
            .all
            .to_vec(),
        7 => rustcrypto::SUPPORTED_SIG_ALGS.all.to_vec(),
        8 => rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA.all.to_vec(),
        _ => subset(
            input.u64(),
            [
                rustcrypto::COMPOSITE_ML_DSA_VERIFICATION_ALGS,
                rustcrypto::SLH_DSA_VERIFICATION_ALGS,
            ],
        ),
    }
}

/// The composite ML-DSA or SLH-DSA algorithm of the other provider with the
/// identifiers of `alg`, if `alg` is one of either provider's and the
/// other has it (the RustCrypto provider has no Ed448 composite).
fn counterpart(
    alg: &dyn SignatureVerificationAlgorithm,
) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    let native = || {
        native::COMPOSITE_ML_DSA_VERIFICATION_ALGS
            .iter()
            .chain(native::SLH_DSA_VERIFICATION_ALGS)
    };
    let rc = || {
        rustcrypto::COMPOSITE_ML_DSA_VERIFICATION_ALGS
            .iter()
            .chain(rustcrypto::SLH_DSA_VERIFICATION_ALGS)
    };
    let is_alg = |a: &&&dyn SignatureVerificationAlgorithm| {
        core::ptr::addr_eq(
            **a as *const dyn SignatureVerificationAlgorithm,
            alg as *const dyn SignatureVerificationAlgorithm,
        )
    };
    let same_ids = |a: &&&dyn SignatureVerificationAlgorithm| {
        a.public_key_alg_id() == alg.public_key_alg_id()
            && a.signature_alg_id() == alg.signature_alg_id()
    };
    if native().any(|a| is_alg(&a)) {
        rc().find(same_ids).copied()
    } else if rc().any(|a| is_alg(&a)) {
        native().find(same_ids).copied()
    } else {
        None
    }
}

/// One operation: the C.3 certificate or a raw signature under a fuzzed
/// table.
pub(super) fn pq_op(input: &mut Input<'_>) {
    let algs = table(input);
    match input.choose(6) {
        0 => certificate(input, &algs),
        which => raw_signature(input, &signers()[which - 1], &algs),
    }
}

/// The C.3 certificate, possibly corrupted, verified with the C.1 key,
/// another key or a fuzzed one, then as an end entity under itself.
fn certificate(input: &mut Input<'_>, algs: &[&dyn SignatureVerificationAlgorithm]) {
    let id = alg_id::SLH_DSA_SHA2_128S;
    let has = covered(algs, id.as_bytes(), id.as_bytes());
    let mut bytes = C3_CERT.to_vec();
    let corrupted = input.bool();
    if corrupted {
        corrupt(input, &mut bytes);
    }
    let key_choice = input.choose(3);
    let spki = SubjectPublicKeyInfoDer::from(match key_choice {
        0 => C1_SPKI.to_vec(),
        1 => signers()[0].spki.clone(),
        _ => input.field().to_vec(),
    });
    let Ok(signed) = SignedData::from_der(&bytes) else {
        assert!(corrupted);
        return;
    };
    let result = signed.verify_signature(algs, &spki);
    if corrupted {
        assert!(result.is_err(), "a corrupted certificate verified");
    } else {
        assert_eq!(signature_algorithm(&bytes), id.as_bytes());
        match key_choice {
            0 => assert_eq!(result.is_ok(), has),
            1 => assert!(result.is_err()),
            _ => assert!(result.is_err() || spki.as_ref() == C1_SPKI),
        }
    }

    let der = CertificateDer::from(bytes.as_slice());
    let Ok(cert) = EndEntityCert::try_from(&der) else {
        assert!(corrupted);
        return;
    };
    let anchor_der = CertificateDer::from(C3_CERT);
    let anchors = [anchor_from_trusted_cert(&anchor_der).expect("C.3 anchor")];
    let path = cert.verify_for_usage(
        algs,
        &anchors,
        &[],
        crate::tls_config::NOW,
        KeyUsage::server_auth(),
        None,
        None,
    );
    assert!(path.is_err() || (has && !corrupted));
}

/// The signer's signature, possibly tampered with, through
/// `RawPublicKeyEntity` with every algorithm of the table and through
/// `SignedData` with the table, under its own identifier and another; then
/// under fuzzed key bytes, on which both providers still agree.
fn raw_signature(
    input: &mut Input<'_>,
    signer: &Signer,
    algs: &[&dyn SignatureVerificationAlgorithm],
) {
    let mut message = MESSAGE.to_vec();
    let mut signature = signer.signature.clone();
    let tamper = input.choose(4);
    match tamper {
        0 => {}
        1 => corrupt(input, &mut signature),
        2 => corrupt(input, &mut message),
        _ => signature.truncate(usize::from(input.u16()) % signature.len()),
    }
    let genuine = tamper == 0;
    let spki = SubjectPublicKeyInfoDer::from(signer.spki.as_slice());
    let raw = RawPublicKeyEntity::try_from(&spki).expect("an SPKI");
    for alg in algs {
        let result = raw.verify_signature(*alg, &message, &signature);
        let own = alg.public_key_alg_id() == signer.id && alg.signature_alg_id() == signer.id;
        assert_eq!(result.is_ok(), own && genuine, "{alg:?}");
        // The other provider decides alike.
        if let Some(other) = counterpart(*alg) {
            let theirs = raw.verify_signature(other, &message, &signature);
            assert_eq!(result.is_ok(), theirs.is_ok(), "{alg:?} {other:?}");
        }
    }
    let has = covered(algs, signer.id.as_bytes(), signer.id.as_bytes());
    let result = SignedData::from_parts(&message, signer.id.as_bytes(), &signature)
        .verify_signature(algs, &spki);
    assert_eq!(result.is_ok(), genuine && has);
    // The same key bytes and signature under another identifier never
    // verify: a HashSLH-DSA key as pure SLH-DSA, a composite key as
    // another composite or as plain ML-DSA.
    let relabelled = super::der(
        0x30,
        &[
            &super::der(0x30, signer.other.as_bytes())[..],
            &super::der(0x03, &[&[0][..], &spki_key(&signer.spki)].concat()),
        ]
        .concat(),
    );
    let relabelled = SubjectPublicKeyInfoDer::from(relabelled);
    let result = SignedData::from_parts(&message, signer.other.as_bytes(), &signature)
        .verify_signature(algs, &relabelled);
    assert!(result.is_err());
    // The key bytes with one octet changed (the ML-DSA or the traditional
    // part of a composite key) or replaced by fuzzed bytes.
    let key = if input.bool() {
        let mut key = spki_key(&signer.spki);
        corrupt(input, &mut key);
        key
    } else {
        input.field().to_vec()
    };
    for alg in algs {
        if let Some(other) = counterpart(*alg) {
            let ours = alg.verify_signature(&key, &message, &signature);
            let theirs = other.verify_signature(&key, &message, &signature);
            assert_eq!(
                ours.is_ok(),
                theirs.is_ok(),
                "fuzzed key: {alg:?} {other:?}"
            );
        }
    }
}

/// The `subjectPublicKey` octets of a DER SPKI (no unused bits).
fn spki_key(spki: &[u8]) -> Vec<u8> {
    let (_, contents, _) = super::tlv(spki).expect("SPKI");
    let (_, _, rest) = super::tlv(contents).expect("algorithm");
    let (_, bits, _) = super::tlv(rest).expect("key");
    bits[1..].to_vec()
}
