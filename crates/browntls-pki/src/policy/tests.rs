#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::vec;
use alloc::vec::Vec;

use super::*;

// ------------------------------------------------------ DER helpers

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0xff => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(contents);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(tag::SEQUENCE, &parts.concat())
}

/// A private policy arc: 1.3.6.1.4.1.99999.<n>, encoded contents.
fn p(n: u16) -> Vec<u8> {
    let mut oid = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f];
    if n >= 0x80 {
        oid.push(0x80 | (n >> 7) as u8);
    }
    oid.push((n & 0x7f) as u8);
    oid
}

/// `certificatePolicies` contents without qualifiers.
fn policies(oids: &[&[u8]]) -> Vec<u8> {
    oids.iter()
        .map(|oid| seq(&[tlv(tag::OID, oid)]))
        .collect::<Vec<_>>()
        .concat()
}

/// `policyMappings` contents.
fn mappings(pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(issuer, subject)| seq(&[tlv(tag::OID, issuer), tlv(tag::OID, subject)]))
        .collect::<Vec<_>>()
        .concat()
}

// ------------------------------------------------------ parsing

#[test]
fn certificate_policies_are_validated() {
    let p1 = p(1);
    let p2 = p(2);
    let both = policies(&[&p1, &p2]);
    assert_eq!(validate_certificate_policies(&both), Ok(()));
    let collected: Vec<&[u8]> = CertificatePolicies::new(&both).collect();
    assert_eq!(collected, [p1.as_slice(), p2.as_slice()]);

    // A CPS pointer qualifier is skipped.
    let cps = seq(&[
        tlv(tag::OID, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01]),
        tlv(0x16, b"https://example.com/cps"),
    ]);
    let with_qualifier = seq(&[tlv(tag::OID, &p1), seq(&[cps])]);
    assert_eq!(validate_certificate_policies(&with_qualifier), Ok(()));
    assert_eq!(
        CertificatePolicies::new(&with_qualifier).collect::<Vec<_>>(),
        [p1.as_slice()]
    );

    for bad in [
        // SEQUENCE SIZE (1..MAX).
        Vec::new(),
        // A policy twice (RFC 5280 §4.2.1.4).
        policies(&[&p1, &p2, &p1]),
        // An empty qualifier list (SEQUENCE SIZE (1..MAX)).
        seq(&[tlv(tag::OID, &p1), seq(&[])]),
        // A qualifier without its value, and a stray element.
        seq(&[tlv(tag::OID, &p1), seq(&[seq(&[tlv(tag::OID, &p2)])])]),
        seq(&[tlv(tag::OID, &p1), tlv(tag::INTEGER, &[1])]),
        // Not a PolicyInformation.
        tlv(tag::OID, &p1),
        seq(&[tlv(tag::INTEGER, &[1])]),
    ] {
        assert_eq!(
            validate_certificate_policies(&bad),
            Err(Error::ExtensionValueInvalid),
            "{bad:02x?}"
        );
    }
}

#[test]
fn policy_mappings_are_validated() {
    let (p1, p2) = (p(1), p(2));
    let ok = mappings(&[(&p1, &p2), (&p1, &p1)]);
    assert_eq!(validate_policy_mappings(&ok), Ok(()));
    assert_eq!(
        PolicyMappings::new(&ok).collect::<Vec<_>>(),
        [
            (p1.as_slice(), p2.as_slice()),
            (p1.as_slice(), p1.as_slice())
        ]
    );
    // anyPolicy is well formed here; path validation refuses it.
    assert_eq!(
        validate_policy_mappings(&mappings(&[(ANY_POLICY, &p1)])),
        Ok(())
    );
    for bad in [
        Vec::new(),
        seq(&[tlv(tag::OID, &p1)]),
        seq(&[tlv(tag::OID, &p1), tlv(tag::OID, &p2), tlv(tag::OID, &p2)]),
        tlv(tag::OID, &p1),
    ] {
        assert_eq!(
            validate_policy_mappings(&bad),
            Err(Error::ExtensionValueInvalid)
        );
    }
}

#[test]
fn policy_constraints_and_inhibit_any_policy_are_read() {
    let read = |value: &[u8]| der::read_all(value, read_policy_constraints);
    assert_eq!(
        read(&seq(&[tlv(tag::context(0), &[0])])),
        Ok(PolicyConstraints {
            require_explicit_policy: Some(0),
            inhibit_policy_mapping: None,
        })
    );
    assert_eq!(
        read(&seq(&[
            tlv(tag::context(0), &[2]),
            tlv(tag::context(1), &[0x01, 0x00])
        ])),
        Ok(PolicyConstraints {
            require_explicit_policy: Some(2),
            inhibit_policy_mapping: Some(u8::MAX),
        })
    );
    // At least one field; no negative or non-minimal SkipCerts; fields in
    // order.
    for bad in [
        seq(&[]),
        seq(&[tlv(tag::context(0), &[0xff])]),
        seq(&[tlv(tag::context(1), &[0x00, 0x01])]),
        seq(&[tlv(tag::context(1), &[0]), tlv(tag::context(0), &[0])]),
        seq(&[tlv(tag::context(0), &[])]),
    ] {
        assert!(read(&bad).is_err(), "{bad:02x?}");
    }

    let read = |value: &[u8]| der::read_all(value, read_inhibit_any_policy);
    assert_eq!(read(&tlv(tag::INTEGER, &[0])), Ok(0));
    assert_eq!(read(&tlv(tag::INTEGER, &[0x00, 0x80])), Ok(128));
    assert_eq!(read(&tlv(tag::INTEGER, &[0x01, 0x00, 0x00])), Ok(u8::MAX));
    assert!(read(&tlv(tag::INTEGER, &[0x80])).is_err());
    assert!(read(&tlv(tag::BOOLEAN, &[0])).is_err());
}

#[test]
fn any_policy_in_the_acceptable_set_means_any() {
    let p1 = p(1);
    let set: &[&[u8]] = &[&p1, ANY_POLICY];
    assert!(
        PolicyOptions::new()
            .with_acceptable_policies(set)
            .acceptable()
            .is_none()
    );
    let set: &[&[u8]] = &[&p1];
    assert_eq!(
        PolicyOptions::new()
            .with_acceptable_policies(set)
            .acceptable(),
        Some(set)
    );
    assert!(PolicyOptions::default().acceptable().is_none());
}

// ------------------------------------------------------ processing

/// One certificate of a test path, its extensions encoded.
#[derive(Default)]
struct TestCert {
    self_issued: bool,
    policies: Option<Vec<u8>>,
    mappings: Option<Vec<u8>>,
    constraints: Option<PolicyConstraints>,
    inhibit_any_policy: Option<u8>,
}

impl TestCert {
    fn with(oids: &[&[u8]]) -> Self {
        Self {
            policies: Some(policies(oids)),
            ..Self::default()
        }
    }

    fn mapping(mut self, pairs: &[(&[u8], &[u8])]) -> Self {
        self.mappings = Some(mappings(pairs));
        self
    }

    fn require_explicit(mut self, skip: u8) -> Self {
        let mut constraints = self.constraints.unwrap_or(PolicyConstraints {
            require_explicit_policy: None,
            inhibit_policy_mapping: None,
        });
        constraints.require_explicit_policy = Some(skip);
        self.constraints = Some(constraints);
        self
    }

    fn info(&self) -> PolicyInfo<'_> {
        PolicyInfo {
            self_issued: self.self_issued,
            policies: self.policies.as_deref().map(CertificatePolicies::new),
            mappings: self.mappings.as_deref().map(PolicyMappings::new),
            constraints: self.constraints,
            inhibit_any_policy: self.inhibit_any_policy,
        }
    }
}

fn run(path: &[TestCert], options: &PolicyOptions<'_>) -> Result<Vec<Vec<u8>>, Error> {
    let infos: Vec<PolicyInfo<'_>> = path.iter().map(TestCert::info).collect();
    process(&infos, options).map(|set| set.iter().map(<[u8]>::to_vec).collect())
}

#[test]
fn an_end_entity_requiring_an_explicit_policy_needs_one() {
    let (p1, p2) = (p(1), p(2));
    // §6.1.5 (b): requireExplicitPolicy 0 in the end entity.
    let path = [
        TestCert::with(&[&p1]),
        TestCert::default().require_explicit(0),
    ];
    assert_eq!(
        run(&path, &PolicyOptions::new()),
        Err(Error::RequiredPolicyNotFound)
    );
    let path = [
        TestCert::with(&[&p1]),
        TestCert::with(&[&p2]).require_explicit(0),
    ];
    assert_eq!(
        run(&path, &PolicyOptions::new()),
        Err(Error::RequiredPolicyNotFound)
    );
    let path = [
        TestCert::with(&[&p1, &p2]),
        TestCert::with(&[&p2]).require_explicit(0),
    ];
    assert_eq!(run(&path, &PolicyOptions::new()), Ok(vec![p2.clone()]));
    // Any other value in the end entity counts for nothing.
    let path = [
        TestCert::with(&[&p1]),
        TestCert::default().require_explicit(1),
    ];
    assert_eq!(run(&path, &PolicyOptions::new()), Ok(vec![]));
}

#[test]
fn an_intermediate_requiring_an_explicit_policy_counts_down() {
    let p1 = p(1);
    // requireExplicitPolicy 1: one more certificate may follow before
    // the path must be valid for some policy.
    let ok = [
        TestCert::with(&[&p1]).require_explicit(1),
        TestCert::with(&[&p1]),
        TestCert::with(&[&p1]),
    ];
    assert_eq!(run(&ok, &PolicyOptions::new()), Ok(vec![p1.clone()]));
    let dropped = [
        TestCert::with(&[&p1]).require_explicit(1),
        TestCert::with(&[&p1]),
        TestCert::default(),
    ];
    assert_eq!(
        run(&dropped, &PolicyOptions::new()),
        Err(Error::RequiredPolicyNotFound)
    );
    // A self-issued intermediate does not count.
    let self_issued = [
        TestCert::with(&[&p1]).require_explicit(1),
        TestCert {
            self_issued: true,
            ..TestCert::default()
        },
        TestCert::default(),
    ];
    assert_eq!(
        run(&self_issued, &PolicyOptions::new()),
        Err(Error::RequiredPolicyNotFound)
    );
    // The count reaches 0 in the wrap-up (§6.1.5 (a)) for 2, which still
    // binds the end entity; 3 does not.
    let mut later = [
        TestCert::with(&[&p1]).require_explicit(2),
        TestCert::with(&[&p1]),
        TestCert::default(),
    ];
    assert_eq!(
        run(&later, &PolicyOptions::new()),
        Err(Error::RequiredPolicyNotFound)
    );
    later[0] = TestCert::with(&[&p1]).require_explicit(3);
    assert_eq!(run(&later, &PolicyOptions::new()), Ok(vec![]));
}

#[test]
fn mapping_any_policy_is_refused_in_an_intermediate_only() {
    let p1 = p(1);
    for pair in [(ANY_POLICY, p1.as_slice()), (p1.as_slice(), ANY_POLICY)] {
        let path = [
            TestCert::with(&[ANY_POLICY]).mapping(&[pair]),
            TestCert::with(&[&p1]),
        ];
        assert_eq!(
            run(&path, &PolicyOptions::new()),
            Err(Error::InvalidPolicyMapping)
        );
        // Even when the graph is already NULL.
        let path = [TestCert::default().mapping(&[pair]), TestCert::default()];
        assert_eq!(
            run(&path, &PolicyOptions::new()),
            Err(Error::InvalidPolicyMapping)
        );
        // The end entity's mappings are not processed.
        let path = [
            TestCert::with(&[&p1]),
            TestCert::with(&[&p1]).mapping(&[pair]),
        ];
        assert_eq!(run(&path, &PolicyOptions::new()), Ok(vec![p1.clone()]));
    }
}

#[test]
fn mappings_translate_and_report_issuer_domain_policies() {
    let (p1, p2, p3) = (p(1), p(2), p(3));
    let path = [
        TestCert::with(&[&p1, &p3]).mapping(&[(&p1, &p2)]),
        TestCert::with(&[&p2, &p3]),
    ];
    // Reported in the domain of the trust anchor: p1 (mapped to p2) and
    // p3 (unmapped).
    assert_eq!(
        run(&path, &PolicyOptions::new()),
        Ok(vec![p1.clone(), p3.clone()])
    );
    let acceptable: &[&[u8]] = &[&p2];
    assert_eq!(
        run(
            &path,
            &PolicyOptions::new()
                .with_acceptable_policies(acceptable)
                .require_explicit_policy(true)
        ),
        Err(Error::RequiredPolicyNotFound)
    );
    // Inhibited: the mapped policy is deleted, p3 remains.
    assert_eq!(
        run(&path, &PolicyOptions::new().inhibit_policy_mapping(true)),
        Ok(vec![p3.clone()])
    );
    // A mapping of a policy the intermediate only covers by anyPolicy.
    let path = [
        TestCert::with(&[ANY_POLICY]).mapping(&[(&p1, &p2)]),
        TestCert::with(&[&p2]),
    ];
    assert_eq!(run(&path, &PolicyOptions::new()), Ok(vec![p1.clone()]));
}

#[test]
fn any_policy_reaches_the_output_only_through_every_certificate() {
    let p1 = p(1);
    let path = [TestCert::with(&[ANY_POLICY]), TestCert::with(&[ANY_POLICY])];
    assert_eq!(
        run(&path, &PolicyOptions::new()),
        Ok(vec![ANY_POLICY.to_vec()])
    );
    // anyPolicy stands for every acceptable policy.
    let acceptable: &[&[u8]] = &[&p1];
    assert_eq!(
        run(
            &path,
            &PolicyOptions::new().with_acceptable_policies(acceptable)
        ),
        Ok(vec![p1.clone()])
    );
    // inhibitAnyPolicy 0 in the intermediate: the end entity's anyPolicy
    // no longer matches.
    let mut inhibited = [TestCert::with(&[ANY_POLICY]), TestCert::with(&[ANY_POLICY])];
    inhibited[0].inhibit_any_policy = Some(0);
    assert_eq!(run(&inhibited, &PolicyOptions::new()), Ok(vec![]));
    assert_eq!(
        run(
            &inhibited,
            &PolicyOptions::new().require_explicit_policy(true)
        ),
        Err(Error::RequiredPolicyNotFound)
    );
}

/// RFC 9618 §3.2: every certificate asserts N policies and maps each to
/// every other, so the tree of RFC 5280 would have N^depth leaves. The
/// graph keeps N nodes per level.
#[test]
fn mapping_every_policy_to_every_other_stays_linear() {
    const N: u16 = 100;
    let oids: Vec<Vec<u8>> = (1..=N).map(p).collect();
    let refs: Vec<&[u8]> = oids.iter().map(Vec::as_slice).collect();
    let pairs: Vec<(&[u8], &[u8])> = refs
        .iter()
        .flat_map(|issuer| refs.iter().map(move |subject| (*issuer, *subject)))
        .collect();
    let path: Vec<TestCert> = (0..7)
        .map(|_| TestCert::with(&refs).mapping(&pairs))
        .collect();
    let mut expected = oids.clone();
    expected.sort();
    assert_eq!(run(&path, &PolicyOptions::new()), Ok(expected));
}

/// RFC 9618 §5.4 (b) (2): a mapped policy without a node of its own, under
/// an `anyPolicy` node, hangs from the `anyPolicy` node above, so it is
/// reported in the anchor's domain.
#[test]
fn a_mapping_under_any_policy_hangs_from_the_any_policy_node() {
    let (p1, p2, p3) = (p(1), p(2), p(3));
    let path = [
        TestCert::with(&[&p1, ANY_POLICY]),
        TestCert::with(&[ANY_POLICY]).mapping(&[(&p2, &p3)]),
        TestCert::with(&[&p3]),
    ];
    assert_eq!(run(&path, &PolicyOptions::new()), Ok(vec![p2.clone()]));
}

/// Every case of `tests/data/pkits/policy_cases.txt` run directly through
/// the processing, without path building: the outcome, the
/// user-constrained set of a valid path and the error of an invalid one.
/// Path validation refuses the cases whose end entity is a CA (`ca-ee`)
/// before policies count, and reports a higher-ranked signature error
/// when a key-rollover sibling makes another candidate path, so only this
/// test pins their policies.
#[test]
fn pkits_policy_cases_run_directly() {
    extern crate std;
    use std::string::String;
    use std::{format, fs};

    use crate::cert::Cert;

    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pkits");
    let cases = include_str!("../../tests/data/pkits/policy_cases.txt");
    let nist = |n: &str| -> Vec<u8> {
        match n {
            "any" => ANY_POLICY.to_vec(),
            n => vec![
                0x60,
                0x86,
                0x48,
                0x01,
                0x65,
                0x03,
                0x02,
                0x01,
                0x30,
                n.parse().unwrap(),
            ],
        }
    };
    let set = |text: &str| -> Vec<Vec<u8>> {
        let mut set: Vec<Vec<u8>> = match text {
            "-" => Vec::new(),
            text => text.split(',').map(nist).collect(),
        };
        set.sort();
        set
    };
    let mut failures: Vec<String> = Vec::new();
    let mut count = 0;
    for line in cases.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        count += 1;
        let (head, certs) = line.split_once(" : ").unwrap();
        let mut words = head.split(' ');
        let id = words.next().unwrap();
        let valid = words.next() == Some("valid");
        let (mut user, mut initial) = (Vec::new(), None);
        let mut options = PolicyOptions::new();
        for word in words {
            match word.split_once('=') {
                Some(("user", text)) => user = set(text),
                Some(("initial", text)) => initial = Some(set(text)),
                _ if word == "explicit" => options = options.require_explicit_policy(true),
                _ if word == "inhibit-mapping" => options = options.inhibit_policy_mapping(true),
                _ if word == "inhibit-any" => options = options.inhibit_any_policy(true),
                _ if word == "ca-ee" => {}
                _ => panic!("{id}: {word}"),
            }
        }
        let initial: Option<Vec<&[u8]>> = initial
            .as_ref()
            .map(|set| set.iter().map(Vec::as_slice).collect());
        if let Some(initial) = &initial {
            options = options.with_acceptable_policies(initial);
        }
        let ders: Vec<Vec<u8>> = certs
            .split(' ')
            .map(|name| fs::read(format!("{dir}/{name}.crt")).unwrap())
            .collect();
        let parsed: Vec<Cert<'_>> = ders
            .iter()
            .map(|der| Cert::from_der(der).unwrap())
            .collect();
        let infos: Vec<PolicyInfo<'_>> = parsed.iter().map(PolicyInfo::from).collect();
        let got =
            process(&infos, &options).map(|s| s.iter().map(<[u8]>::to_vec).collect::<Vec<_>>());
        match (valid, got) {
            (true, Ok(got)) if got == user => {}
            (false, Err(Error::RequiredPolicyNotFound | Error::InvalidPolicyMapping)) => {}
            (_, got) => failures.push(format!("{id}: {got:02x?}")),
        }
    }
    assert_eq!(count, 88);
    assert!(failures.is_empty(), "{failures:#?}");
}
