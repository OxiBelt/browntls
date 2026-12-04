//! NIST PKITS sections 4.8 to 4.12 (certificate policies, require
//! explicit policy, policy mappings, inhibit policy mapping, inhibit any
//! policy) through `verify_for_usage_with_policies`: every case of
//! `tests/data/pkits/policy_cases.txt`, with its policy inputs, its
//! expected outcome and, for a valid path, its expected user-constrained
//! policy set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use browntls_pki::policy::ANY_POLICY;
use browntls_pki::{
    CertificateDer, EndEntityCert, Error, KeyUsage, PolicyOptions, UnixTime,
    anchor_from_trusted_cert,
};

const CASES: &str = include_str!("data/pkits/policy_cases.txt");
const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pkits");

/// 2011-04-15, when PKITS was published (inside every certificate's
/// validity period).
const TIME: UnixTime = common::secs(1_302_825_600);

/// NIST-test-policy-N (2.16.840.1.101.3.2.1.48.N) as encoded contents.
fn nist_policy(n: u8) -> Vec<u8> {
    vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30, n]
}

/// A policy set of the case table: `-`, or policies separated by commas.
fn policy_set(text: &str) -> Vec<Vec<u8>> {
    if text == "-" {
        return Vec::new();
    }
    let mut set: Vec<Vec<u8>> = text
        .split(',')
        .map(|p| match p {
            "any" => ANY_POLICY.to_vec(),
            n => nist_policy(n.parse().unwrap()),
        })
        .collect();
    set.sort();
    set
}

struct Case<'a> {
    id: &'a str,
    valid: bool,
    user: Vec<Vec<u8>>,
    initial: Option<Vec<Vec<u8>>>,
    explicit: bool,
    inhibit_mapping: bool,
    inhibit_any: bool,
    ca_end_entity: bool,
    certs: Vec<&'a str>,
}

fn cases() -> Vec<Case<'static>> {
    let mut cases = Vec::new();
    for line in CASES.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (head, certs) = line.split_once(" : ").unwrap();
        let mut words = head.split(' ');
        let id = words.next().unwrap();
        let valid = match words.next().unwrap() {
            "valid" => true,
            "invalid" => false,
            other => panic!("{id}: {other}"),
        };
        let mut case = Case {
            id,
            valid,
            user: Vec::new(),
            initial: None,
            explicit: false,
            inhibit_mapping: false,
            inhibit_any: false,
            ca_end_entity: false,
            certs: certs.split(' ').collect(),
        };
        for word in words {
            match word.split_once('=') {
                Some(("user", set)) => case.user = policy_set(set),
                Some(("initial", set)) => case.initial = Some(policy_set(set)),
                None if word == "explicit" => case.explicit = true,
                None if word == "inhibit-mapping" => case.inhibit_mapping = true,
                None if word == "inhibit-any" => case.inhibit_any = true,
                None if word == "ca-ee" => case.ca_end_entity = true,
                _ => panic!("{id}: {word}"),
            }
        }
        cases.push(case);
    }
    cases
}

fn read(name: &str) -> CertificateDer<'static> {
    CertificateDer::from(std::fs::read(format!("{DATA}/{name}.crt")).unwrap())
}

/// Runs one case; `Err` describes a mismatch.
fn run(case: &Case<'_>) -> Result<(), String> {
    let root = read("TrustAnchorRootCertificate");
    let anchors = [anchor_from_trusted_cert(&root).unwrap()];
    let (ee, intermediates) = case.certs.split_last().unwrap();
    let ee = read(ee);
    let intermediates: Vec<_> = intermediates.iter().map(|name| read(name)).collect();
    let cert = EndEntityCert::try_from(&ee).map_err(|e| format!("parse: {e:?}"))?;

    let initial: Option<Vec<&[u8]>> = case
        .initial
        .as_ref()
        .map(|set| set.iter().map(Vec::as_slice).collect());
    let mut options = PolicyOptions::new()
        .require_explicit_policy(case.explicit)
        .inhibit_policy_mapping(case.inhibit_mapping)
        .inhibit_any_policy(case.inhibit_any);
    if let Some(initial) = &initial {
        options = options.with_acceptable_policies(initial);
    }

    let result = cert.verify_for_usage_with_policies(
        common::ALGS,
        &anchors,
        &intermediates,
        TIME,
        KeyUsage::server_auth(),
        None,
        None,
        &options,
    );
    if case.ca_end_entity {
        return match result {
            Err(Error::CaUsedAsEndEntity) => Ok(()),
            other => Err(format!("{other:?}, expected CaUsedAsEndEntity")),
        };
    }
    match (case.valid, result) {
        (true, Ok(path)) => {
            let got: Vec<Vec<u8>> = path.policies().iter().map(<[u8]>::to_vec).collect();
            if got == case.user {
                Ok(())
            } else {
                Err(format!("policies {:?}, expected {:?}", got, case.user))
            }
        }
        // A key-rollover sibling makes a wrong-key candidate path whose
        // signature error outranks the policy error of the real path.
        (
            false,
            Err(
                Error::RequiredPolicyNotFound
                | Error::InvalidPolicyMapping
                | Error::InvalidSignatureForPublicKey,
            ),
        ) => Ok(()),
        (false, Err(e)) => Err(format!("rejected with {e:?}, not for its policies")),
        (true, Err(e)) => Err(format!("rejected: {e:?}")),
        (false, Ok(path)) => Err(format!("accepted with {:?}", path.policies())),
    }
}

#[test]
fn pkits_policy_sections() {
    let cases = cases();
    assert_eq!(cases.len(), 88);
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| run(case).err().map(|e| format!("{}: {e}", case.id)))
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The policies that make a case fail are not an accident of the path
/// search: with an explicit policy required and the defaults otherwise,
/// a path made of certificates without policies is refused with
/// `RequiredPolicyNotFound`.
#[test]
fn a_required_explicit_policy_names_its_error() {
    let root = read("TrustAnchorRootCertificate");
    let anchors = [anchor_from_trusted_cert(&root).unwrap()];
    let ee = read("AllCertificatesNoPoliciesTest2EE");
    let intermediates = [read("NoPoliciesCACert")];
    let cert = EndEntityCert::try_from(&ee).unwrap();
    let err = cert
        .verify_for_usage_with_policies(
            common::ALGS,
            &anchors,
            &intermediates,
            TIME,
            KeyUsage::server_auth(),
            None,
            None,
            &PolicyOptions::new().require_explicit_policy(true),
        )
        .unwrap_err();
    assert_eq!(err, Error::RequiredPolicyNotFound);
    // Without the requirement the same path is valid for no policy.
    let path = cert
        .verify_for_usage(
            common::ALGS,
            &anchors,
            &intermediates,
            TIME,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .unwrap();
    assert!(path.policies().is_empty());
}
