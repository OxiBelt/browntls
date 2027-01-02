//! Count actual candidate parses across recursive searches and hint passes.

use super::*;
use crate::{AlgorithmIdentifier, InvalidSignature, alg_id, anchor_from_trusted_cert};
use alloc::vec;
use core::time::Duration;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

#[derive(Debug)]
struct Ed25519;

impl SignatureVerificationAlgorithm for Ed25519 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn verify_signature(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> {
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(key.try_into().map_err(|_| InvalidSignature)?)
                .map_err(|_| InvalidSignature)?;
        let sig = ed25519_dalek::Signature::from_slice(sig).map_err(|_| InvalidSignature)?;
        key.verify_strict(msg, &sig).map_err(|_| InvalidSignature)
    }
}

fn key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap()
}

fn ca(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
}

fn chain(
    depth: usize,
    hint: bool,
) -> (
    CertificateDer<'static>,
    Vec<CertificateDer<'static>>,
    CertificateDer<'static>,
) {
    let mut issuer = CertifiedIssuer::self_signed(ca("root"), key()).unwrap();
    let root = issuer.der().to_vec().into();
    let mut inputs = Vec::new();
    for name in ["upper", "lower"].into_iter().take(depth) {
        issuer = CertifiedIssuer::signed_by(ca(name), key(), &issuer).unwrap();
        inputs.push(issuer.der().to_vec().into());
    }
    inputs.reverse();
    let mut params = CertificateParams::new(vec!["example.com".into()]).unwrap();
    params.use_authority_key_identifier_extension = hint;
    let leaf = params.signed_by(&key(), &issuer).unwrap();
    (leaf.der().to_vec().into(), inputs, root)
}

fn search<'p>(
    leaf: &'p EndEntityCert<'p>,
    inputs: &'p [CertificateDer<'p>],
    root: &'p TrustAnchor<'p>,
    cache: &mut Candidates<'p>,
    verify_path: Option<PathVerifier<'_>>,
) -> Result<Vec<usize>, Error> {
    let options = ChainOptions {
        algs: &[&Ed25519],
        trust_anchors: core::slice::from_ref(root),
        intermediates: inputs,
        time: UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000)),
        usage: KeyUsage::server_auth(),
        revocation: None,
        verify_path,
        policies: PolicyOptions::new(),
    };
    let mut path = PartialPath {
        end_entity: leaf,
        intermediates: Vec::new(),
    };
    options
        .build_from(&mut path, 0, &mut Budget::default(), cache)
        .map_err(Fail::into_error)?;
    Ok(path.intermediates.iter().map(|(index, _)| *index).collect())
}

#[test]
fn parses_only_the_visited_prefix_per_build() {
    let (leaf, mut inputs, root) = chain(2, false);
    let leaf = EndEntityCert::try_from(&leaf).unwrap();
    let root = anchor_from_trusted_cert(&root).unwrap();
    inputs.push(vec![0].into());
    for expected in [[0, 1], [1, 0]] {
        let mut cache = Candidates::default();
        assert_eq!(
            search(&leaf, &inputs, &root, &mut cache, None).unwrap(),
            expected
        );
        assert_eq!(cache.parses, [0, 1]);
        assert_eq!(cache.entries, [Ok(0), Ok(1)]);
        inputs.swap(0, 1);
    }

    let (leaf, _, root) = chain(0, false);
    let leaf = EndEntityCert::try_from(&leaf).unwrap();
    let root = anchor_from_trusted_cert(&root).unwrap();
    let mut cache = Candidates::default();
    assert_eq!(search(&leaf, &inputs, &root, &mut cache, None), Ok(vec![]));
    assert!(cache.parses.is_empty());
    assert_eq!((cache.entries.capacity(), cache.certs.capacity()), (0, 0));
}

#[test]
fn a_sole_candidate_is_visited_once_without_cache_storage() {
    for hint in [false, true] {
        let (leaf, inputs, root) = chain(1, hint);
        let leaf = EndEntityCert::try_from(&leaf).unwrap();
        let root = anchor_from_trusted_cert(&root).unwrap();
        let calls = core::cell::Cell::new(0);
        let reject = |_: &VerifiedPath<'_>| {
            calls.set(calls.get() + 1);
            Err(Error::CertRevoked)
        };
        let mut cache = Candidates::default();
        assert_eq!(
            search(&leaf, &inputs, &root, &mut cache, Some(&reject)),
            Err(Error::CertRevoked)
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(cache.parses, [0]);
        assert_eq!((cache.entries.capacity(), cache.certs.capacity()), (0, 0));
    }
}

#[test]
fn a_malformed_candidate_preserves_an_earlier_anchor_rejection() {
    let (leaf, _, root) = chain(0, true);
    let leaf = EndEntityCert::try_from(&leaf).unwrap();
    let root = anchor_from_trusted_cert(&root).unwrap();
    let inputs = [vec![0x30, 0x82, 0x01].into()];
    let mut cache = Candidates::default();
    let reject = |_: &VerifiedPath<'_>| Err(Error::CertRevoked);
    assert_eq!(
        search(&leaf, &inputs, &root, &mut cache, Some(&reject)),
        Err(Error::CertRevoked)
    );
    assert_eq!(cache.parses, [0]);
}

#[test]
fn reuses_errors_and_successes_across_hint_passes_and_backtracking() {
    let (leaf, mut inputs, root) = chain(1, true);
    let leaf = EndEntityCert::try_from(&leaf).unwrap();
    let root = anchor_from_trusted_cert(&root).unwrap();
    inputs.push(inputs[0].clone());
    inputs.insert(0, vec![0].into());
    let mut malformed = Candidates::default();
    assert_eq!(
        search(&leaf, &inputs[..1], &root, &mut malformed, None),
        Err(Error::BadDer)
    );
    assert_eq!(malformed.parses, [0]);
    assert_eq!(
        (malformed.entries.capacity(), malformed.certs.capacity()),
        (0, 0)
    );

    let mut cache = Candidates::default();
    let reject = |_: &VerifiedPath<'_>| Err(Error::UnknownIssuer);
    assert_eq!(
        search(&leaf, &inputs, &root, &mut cache, Some(&reject)),
        Err(Error::BadDer)
    );
    assert_eq!(cache.parses, [0, 1, 2]);
    assert_eq!(cache.entries, [Err(Error::BadDer), Ok(0), Ok(1)]);
    assert_eq!(cache.certs.len(), 2);
}

#[test]
fn reservation_failure_keeps_the_prefix_and_reparses_only_the_tail() {
    let (leaf, mut inputs, root) = chain(2, false);
    let leaf = EndEntityCert::try_from(&leaf).unwrap();
    let root = anchor_from_trusted_cert(&root).unwrap();
    inputs.reverse();
    inputs.insert(0, vec![0].into());
    for failure in [Reservation::Entry(1), Reservation::Cert(0)] {
        let mut cache = Candidates {
            fail_reserve: Some(failure),
            ..Candidates::default()
        };
        assert_eq!(
            search(&leaf, &inputs, &root, &mut cache, None),
            Ok(vec![2, 1])
        );
        assert_eq!(cache.parses, [0, 1, 2, 1]);
        assert!(cache.stopped);
        assert!(cache.fail_reserve.is_none());
        assert_eq!(cache.entries, [Err(Error::BadDer)]);
        assert!(cache.certs.is_empty());
    }
}

#[test]
fn a_cached_issuer_survives_a_one_time_allocation_failure() {
    let (leaf, mut inputs, root) = chain(2, false);
    let leaf = EndEntityCert::try_from(&leaf).unwrap();
    let root = anchor_from_trusted_cert(&root).unwrap();
    inputs.reverse();
    // After the second certificate fails to enter the cache, a third
    // candidate must not restart growth or take the failed slot.
    inputs.insert(1, inputs[0].clone());
    let mut cache = Candidates {
        fail_reserve: Some(Reservation::Cert(1)),
        ..Candidates::default()
    };
    assert_eq!(
        search(&leaf, &inputs, &root, &mut cache, None),
        Ok(vec![2, 0])
    );
    assert!(cache.fail_reserve.is_none());
    assert_eq!(cache.parses, [0, 1, 2]);
    assert_eq!(cache.entries, [Ok(0)]);
    assert_eq!(cache.certs.len(), 1);
}
