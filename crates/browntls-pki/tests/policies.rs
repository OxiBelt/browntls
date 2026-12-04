//! Certificate policies in generated chains: the policy extensions as
//! parsed, path validation with its default policy inputs, trust anchors
//! ignoring their policy extensions, and path building past a path that
//! fails policy processing. NIST PKITS (`pkits_policies.rs`) covers the
//! processing rules themselves.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use browntls_pki::policy::{ANY_POLICY, PolicyConstraints};
use browntls_pki::{
    Cert, CertificateDer, EndEntityCert, Error, KeyUsage, PolicyOptions, anchor_from_trusted_cert,
};
use common::{Chain, NOW, ca_params, ee_params, key_for};
use rcgen::{CertificateParams, CertifiedIssuer, CustomExtension};

// ------------------------------------------------------ DER helpers

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    assert!(contents.len() < 0x80);
    let mut out = vec![tag, contents.len() as u8];
    out.extend_from_slice(contents);
    out
}

/// 1.3.6.1.4.1.99999.<n> as encoded contents.
fn policy(n: u8) -> Vec<u8> {
    vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, n]
}

fn extension(arc: u64, value: Vec<u8>, critical: bool) -> CustomExtension {
    let mut ext = CustomExtension::from_oid_content(&[2, 5, 29, arc], value);
    ext.set_criticality(critical);
    ext
}

/// `certificatePolicies` with the given policies, without qualifiers.
fn certificate_policies(oids: &[Vec<u8>]) -> CustomExtension {
    let infos: Vec<u8> = oids
        .iter()
        .flat_map(|oid| tlv(0x30, &tlv(0x06, oid)))
        .collect();
    extension(32, tlv(0x30, &infos), false)
}

/// A critical `policyConstraints` with `requireExplicitPolicy`.
fn require_explicit_policy(skip: u8) -> CustomExtension {
    extension(36, tlv(0x30, &tlv(0x80, &[skip])), true)
}

fn with(mut params: CertificateParams, extensions: Vec<CustomExtension>) -> CertificateParams {
    params.custom_extensions.extend(extensions);
    params
}

fn verify(chain: &Chain, options: &PolicyOptions<'_>) -> Result<Vec<Vec<u8>>, Error> {
    let root = chain.root_der();
    let anchors = [anchor_from_trusted_cert(&root).unwrap()];
    let ee = chain.ee_der();
    let intermediates = chain.intermediate_ders();
    let cert = EndEntityCert::try_from(&ee)?;
    cert.verify_for_usage_with_policies(
        common::ALGS,
        &anchors,
        &intermediates,
        NOW,
        KeyUsage::server_auth(),
        None,
        None,
        options,
    )
    .map(|path| path.policies().iter().map(<[u8]>::to_vec).collect())
}

const ALG: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P256_SHA256;

#[test]
fn policy_extensions_are_parsed() {
    let (p1, p2) = (policy(1), policy(2));
    let mappings = tlv(0x30, &tlv(0x30, &[tlv(0x06, &p1), tlv(0x06, &p2)].concat()));
    let params = with(
        ca_params("policies"),
        vec![
            certificate_policies(&[p1.clone(), ANY_POLICY.to_vec()]),
            extension(33, mappings, true),
            extension(
                36,
                tlv(0x30, &[tlv(0x80, &[1]), tlv(0x81, &[0])].concat()),
                true,
            ),
            extension(54, tlv(0x02, &[3]), true),
        ],
    );
    let cert = CertifiedIssuer::self_signed(params, key_for(ALG)).unwrap();
    let der = CertificateDer::from(cert.der().to_vec());
    let parsed = Cert::try_from(&der).unwrap();
    assert_eq!(
        parsed.certificate_policies().unwrap().collect::<Vec<_>>(),
        [p1.as_slice(), ANY_POLICY]
    );
    assert_eq!(
        parsed.policy_mappings().unwrap().collect::<Vec<_>>(),
        [(p1.as_slice(), p2.as_slice())]
    );
    assert_eq!(
        parsed.policy_constraints(),
        Some(PolicyConstraints {
            require_explicit_policy: Some(1),
            inhibit_policy_mapping: Some(0),
        })
    );
    assert_eq!(parsed.inhibit_any_policy(), Some(3));

    // A policy listed twice rejects the certificate.
    let params = with(
        ee_params(&["example.com"]),
        vec![certificate_policies(&[p1.clone(), p2, p1])],
    );
    let issuer = CertifiedIssuer::self_signed(ca_params("issuer"), key_for(ALG)).unwrap();
    let ee = params.signed_by(&key_for(ALG), &issuer).unwrap();
    let der = CertificateDer::from(ee.der().to_vec());
    assert_eq!(
        Cert::try_from(&der).unwrap_err(),
        Error::ExtensionValueInvalid
    );
}

#[test]
fn default_inputs_accept_paths_without_policies() {
    let chain = Chain::simple(ALG, 2);
    assert_eq!(verify(&chain, &PolicyOptions::new()), Ok(vec![]));
    assert_eq!(chain.verify_at(NOW), Ok(()));
    assert_eq!(
        verify(&chain, &PolicyOptions::new().require_explicit_policy(true)),
        Err(Error::RequiredPolicyNotFound)
    );
}

#[test]
fn an_intermediate_can_require_an_explicit_policy() {
    let p1 = policy(1);
    // Without policies below it, the requirement fails the path even with
    // the default inputs.
    let chain = Chain::build(
        ALG,
        ca_params("root"),
        vec![with(ca_params("ca"), vec![require_explicit_policy(0)])],
        &ee_params(&["example.com"]),
    );
    assert_eq!(chain.verify_at(NOW), Err(Error::RequiredPolicyNotFound));

    let chain = Chain::build(
        ALG,
        ca_params("root"),
        vec![with(
            ca_params("ca"),
            vec![
                require_explicit_policy(0),
                certificate_policies(std::slice::from_ref(&p1)),
            ],
        )],
        &with(
            ee_params(&["example.com"]),
            vec![certificate_policies(std::slice::from_ref(&p1))],
        ),
    );
    assert_eq!(verify(&chain, &PolicyOptions::new()), Ok(vec![p1.clone()]));
    let other = policy(2);
    let acceptable: &[&[u8]] = &[&other];
    assert_eq!(
        verify(
            &chain,
            &PolicyOptions::new().with_acceptable_policies(acceptable)
        ),
        Err(Error::RequiredPolicyNotFound)
    );
}

#[test]
fn a_trust_anchor_policy_constraint_is_ignored() {
    let root = with(ca_params("root"), vec![require_explicit_policy(0)]);
    let chain = Chain::build(
        ALG,
        root,
        vec![ca_params("ca")],
        &ee_params(&["example.com"]),
    );
    assert_eq!(verify(&chain, &PolicyOptions::new()), Ok(vec![]));
    // Parsed as an anchor, its policy extensions are not decoded.
    let root = chain.root_der();
    assert!(anchor_from_trusted_cert(&root).is_ok());
}

/// A path that fails policy processing is only one candidate: a cross
/// certificate of the same CA without the requirement still validates.
#[test]
fn path_building_goes_past_a_policy_failure() {
    let root = CertifiedIssuer::self_signed(ca_params("root"), key_for(ALG)).unwrap();
    let ca_key = key_for(ALG);
    let constrained = with(ca_params("ca"), vec![require_explicit_policy(0)])
        .signed_by(&ca_key, &root)
        .unwrap();
    let ca = CertifiedIssuer::signed_by(ca_params("ca"), ca_key, &root).unwrap();
    let ee = ee_params(&["example.com"])
        .signed_by(&key_for(ALG), &ca)
        .unwrap();

    let root_der = CertificateDer::from(root.der().to_vec());
    let anchors = [anchor_from_trusted_cert(&root_der).unwrap()];
    let ee_der = CertificateDer::from(ee.der().to_vec());
    let cert = EndEntityCert::try_from(&ee_der).unwrap();
    let constrained_der = CertificateDer::from(constrained.der().to_vec());
    let plain_der = CertificateDer::from(ca.der().to_vec());

    let verify = |intermediates: &[CertificateDer<'static>]| {
        cert.verify_for_usage(
            common::ALGS,
            &anchors,
            intermediates,
            NOW,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map(|path| {
            path.intermediate_certificates()
                .map(|c| c.as_ref().to_vec())
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(
        verify(std::slice::from_ref(&constrained_der)),
        Err(Error::RequiredPolicyNotFound)
    );
    assert_eq!(
        verify(&[constrained_der, plain_der.clone()]),
        Ok(vec![plain_der.as_ref().to_vec()])
    );
}
