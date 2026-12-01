//! Rejection, limit and ordering cases of `Resolution`.
//!
//! Covered elsewhere: AliasMode mixed with ServiceMode
//! (`origin_alias_alpn_transport_and_fresh_authentication`) and a mandatory
//! unknown key (`malformed_rrset_and_incompatible_record_are_distinct`).
use super::*;
use crate::crypto::GetRandomFailed;

#[derive(Debug)]
struct ConstantRandom(u8);

impl SecureRandom for ConstantRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        buf.fill(self.0);
        Ok(())
    }
}

fn config_with_random(random: &'static dyn SecureRandom) -> ClientConfig {
    config_with(CryptoProvider {
        secure_random: random,
        ..provider()
    })
}

fn fallback_policy() -> Policy<'static> {
    let mut policy = Policy::new(&|_, _, _| true);
    policy.allow_fallback = true;
    policy
}

/// A ServiceMode record for the owner, identified by its port.
fn service(priority: u16, port: u16) -> Vec<u8> {
    let mut record = priority.to_be_bytes().to_vec();
    record.push(0);
    param(&mut record, 3, &port.to_be_bytes());
    record
}

fn alias(target: &str) -> Vec<u8> {
    let mut record = alloc::vec![0, 0];
    record.extend(text_name(target).unwrap());
    record
}

fn ports(plan: &ConnectionPlan) -> Vec<u16> {
    plan.alternatives
        .iter()
        .map(|a| a.endpoint().port)
        .collect()
}

#[test]
fn priority_order_and_tie_shuffle_follow_the_provider_random() {
    static ZERO: ConstantRandom = ConstantRandom(0);
    static ONE: ConstantRandom = ConstantRandom(1);
    let records = [
        service(3, 30),
        service(1, 11),
        service(10, 100),
        service(1, 12),
        service(2, 20),
        service(1, 13),
    ];
    let records: Vec<_> = records.iter().map(Vec::as_slice).collect();
    // Fisher-Yates over [11, 12, 13]: index 0 swaps 0<->2 then 0<->1, and
    // index 1 swaps 1<->2 then leaves the pair.
    for (random, expected) in [
        (&ZERO, [12, 13, 11, 20, 30, 100]),
        (&ONE, [11, 13, 12, 20, 30, 100]),
    ] {
        let config = config_with_random(random);
        let mut resolution = resolver(config, 443, Policy::new(&|_, _, _| true));
        let result = plan(advance(&mut resolution, "origin.example", &records).unwrap());
        assert_eq!(ports(&result), expected);
    }
}

#[test]
fn constant_random_cannot_shuffle() {
    // 0xff is never below the rejection limit for three choices (255).
    static HIGH: ConstantRandom = ConstantRandom(0xff);
    let ties = [service(1, 11), service(1, 12), service(1, 13)];
    let ties: Vec<_> = ties.iter().map(Vec::as_slice).collect();
    let mut resolution = resolver(config_with_random(&HIGH), 443, fallback_policy());
    assert_eq!(
        advance(&mut resolution, "origin.example", &ties).unwrap_err(),
        ResolutionError::Random
    );
    let aliases = [alias("a.example"), alias("b.example"), alias("c.example")];
    let aliases: Vec<_> = aliases.iter().map(Vec::as_slice).collect();
    let mut resolution = resolver(config_with_random(&HIGH), 443, fallback_policy());
    assert_eq!(
        advance(&mut resolution, "origin.example", &aliases).unwrap_err(),
        ResolutionError::Random
    );
}

#[test]
fn alias_to_root_is_unavailable() {
    let mut resolution = resolver(config(), 443, Policy::new(&|_, _, _| true));
    assert_eq!(
        advance(&mut resolution, "origin.example", &[b"\0\0\0"]).unwrap_err(),
        ResolutionError::Unavailable
    );
    let mut resolution = resolver(config(), 443, fallback_policy());
    let result = plan(advance(&mut resolution, "origin.example", &[b"\0\0\0"]).unwrap());
    assert_eq!(result.discovery_failure, Some(ResolutionError::Unavailable));
    assert!(result.alternatives.is_empty() && result.alias_addresses.is_empty());
    assert_eq!(result.authority.len(), 1);
}

/// Follows `hops` aliases, then answers the last name with `last`.
fn alias_chain(hops: usize, last: &[u8]) -> Result<Progress, ResolutionError> {
    let mut resolution = resolver(config(), 443, Policy::new(&|_, _, _| true));
    let mut owner = alloc::string::String::from("origin.example");
    for hop in 1..=hops {
        let next = format!("a{hop}.example");
        let progress = advance(&mut resolution, &owner, &[&alias(&next)]).unwrap();
        assert!(matches!(progress, Progress::LookupAlias));
        owner = next;
    }
    advance(&mut resolution, &owner, &[last])
}

#[test]
fn eight_alias_hops_are_followed_and_a_ninth_is_refused() {
    let result = plan(alias_chain(8, &service(1, 8443)).unwrap());
    assert_eq!(
        result.alternatives[0].endpoint().name().as_wire(),
        text_name("a8.example").unwrap()
    );
    assert_eq!(
        alias_chain(8, &alias("a9.example")).unwrap_err(),
        ResolutionError::AliasLimit
    );
}

#[test]
fn multi_hop_alias_loops_are_refused() {
    let mut resolution = resolver(config(), 443, fallback_policy());
    for (owner, target) in [("origin.example", "a.example"), ("a.example", "b.example")] {
        let progress = advance(&mut resolution, owner, &[&alias(target)]).unwrap();
        assert!(matches!(progress, Progress::LookupAlias));
    }
    let result = plan(advance(&mut resolution, "b.example", &[&alias("origin.example")]).unwrap());
    assert_eq!(result.discovery_failure, Some(ResolutionError::AliasLimit));
    assert!(result.alias_addresses.is_empty());
    assert_eq!(result.authority.len(), 1);

    // A CNAME back to an earlier owner also loops.
    let mut resolution = resolver(config(), 443, Policy::new(&|_, _, _| true));
    let progress = advance(&mut resolution, "origin.example", &[&alias("a.example")]).unwrap();
    assert!(matches!(progress, Progress::LookupAlias));
    assert_eq!(
        advance(&mut resolution, "origin.example", &[&service(1, 443)]).unwrap_err(),
        ResolutionError::AliasLimit
    );
}

#[test]
fn incompatible_service_records_are_skipped() {
    let mut absent = b"\0\x01\0".to_vec();
    param(&mut absent, 0, &[0, 3]);
    let mut no_alpn = b"\0\x01\0".to_vec();
    param(&mut no_alpn, 2, b"");
    let mut hinted = b"\0\x01\0".to_vec();
    param(&mut hinted, 0, &[0, 4]);
    param(&mut hinted, 4, &[192, 0, 2, 1]);
    let fallback = service(9, 9);
    for skipped in [&absent, &no_alpn, &hinted] {
        let mut resolution = resolver(config(), 443, Policy::new(&|_, _, _| true));
        let result =
            plan(advance(&mut resolution, "origin.example", &[skipped, &fallback]).unwrap());
        assert_eq!(ports(&result), [9]);
    }

    // Mandatory hints are understood once the policy uses them.
    let mut policy = Policy::new(&|_, _, _| true);
    policy.use_address_hints = true;
    let mut resolution = resolver(config(), 443, policy);
    let result = plan(advance(&mut resolution, "origin.example", &[&hinted]).unwrap());
    assert_eq!(
        result.alternatives[0].endpoint().hints,
        [IpAddr::from([192, 0, 2, 1])]
    );
}

#[test]
fn unprotected_failure_after_an_alias_offers_alias_and_authority() {
    let mut resolution = resolver(config(), 443, fallback_policy());
    let progress = advance(&mut resolution, "origin.example", &[&alias("edge.example")]).unwrap();
    assert!(matches!(progress, Progress::LookupAlias));
    let name = resolution.query().unwrap().name.as_wire().to_vec();
    let query = Query {
        name: DnsWireName::from_wire(&name).unwrap(),
        record_type: RecordType::Https,
    };
    let result = plan(
        resolution
            .advance(query, Lookup::UnprotectedFailure)
            .unwrap(),
    );
    assert_eq!(result.discovery_failure, Some(ResolutionError::NoEndpoint));
    assert_eq!(
        result.alias_addresses[0].endpoint().name().as_wire(),
        text_name("edge.example").unwrap()
    );
    assert_eq!(
        result.alias_addresses[0].endpoint().kind,
        EndpointKind::AliasAddress
    );
    assert_eq!(result.authority[0].endpoint().kind, EndpointKind::Authority);
}

#[test]
fn record_count_and_byte_limits() {
    let record = service(1, 443);
    let records = alloc::vec![record.as_slice(); MAX_RECORDS];
    let mut resolution = resolver(config(), 443, fallback_policy());
    assert!(advance(&mut resolution, "origin.example", &records).is_ok());
    let records = alloc::vec![record.as_slice(); MAX_RECORDS + 1];
    let mut resolution = resolver(config(), 443, fallback_policy());
    assert_eq!(
        advance(&mut resolution, "origin.example", &records).unwrap_err(),
        ResolutionError::InputLimit
    );

    // A 3-byte record and a large one with an unknown key.
    let large = |len: usize| {
        let mut record = b"\0\x02\0".to_vec();
        param(&mut record, 100, &alloc::vec![0; len - 7]);
        record
    };
    let small = b"\0\x01\0";
    let fits = large(MAX_RDATA_BYTES - small.len());
    let mut resolution = resolver(config(), 443, fallback_policy());
    let result = plan(advance(&mut resolution, "origin.example", &[small, &fits]).unwrap());
    assert_eq!(result.alternatives.len(), 2);
    let over = large(MAX_RDATA_BYTES - small.len() + 1);
    let mut resolution = resolver(config(), 443, fallback_policy());
    assert_eq!(
        advance(&mut resolution, "origin.example", &[small, &over]).unwrap_err(),
        ResolutionError::InputLimit
    );
}

#[test]
#[cfg(feature = "native")]
fn preserved_grease_refuses_advertised_ech() {
    let grease = crate::ech::EchGreaseConfig::generate(ALL_SUPPORTED_SUITES[0]).unwrap();
    let mut config = config();
    config.ech_mode = Some(EchMode::Grease(grease));
    let mut record = b"\0\x01\0".to_vec();
    param(&mut record, 5, &ech_list());
    let mut policy = fallback_policy();
    policy.ech = DnsEch::PreserveConfigured(ALL_SUPPORTED_SUITES);
    let mut resolution = resolver(config, 443, policy);
    assert_eq!(
        advance(&mut resolution, "origin.example", &[&record]).unwrap_err(),
        ResolutionError::EchRequired
    );
}

#[test]
#[cfg(feature = "rustcrypto")]
fn rustcrypto_provider_resolves_and_requires_ech() {
    let config = config_with(crate::crypto::rustcrypto::default_provider());
    let mut resolution = resolver(config.clone(), 443, Policy::new(&|_, _, _| true));
    let result = plan(advance(&mut resolution, "origin.example", &[b"\0\x01\0"]).unwrap());
    assert_eq!(result.alternatives[0].endpoint().transport, Transport::Tls);
    assert!(result.alternatives[0].client_connection().is_ok());

    let mut record = b"\0\x01\0".to_vec();
    param(&mut record, 5, &ech_list());
    let mut policy = fallback_policy();
    policy.ech = DnsEch::OverrideConfigured(&[]);
    let mut resolution = resolver(config, 443, policy);
    assert_eq!(
        advance(&mut resolution, "origin.example", &[&record]).unwrap_err(),
        ResolutionError::EchRequired
    );
}
