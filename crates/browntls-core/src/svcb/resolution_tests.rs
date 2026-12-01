use super::*;
use crate::RootCertStore;
use crate::crypto::native::hpke::ALL_SUPPORTED_SUITES;

fn config() -> ClientConfig {
    let mut config =
        ClientConfig::builder_with_provider(crate::crypto::native::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
    config.alpn_protocols = [b"h2".as_slice(), b"http/1.1", b"h3"]
        .iter()
        .map(|id| id.to_vec())
        .collect();
    config.enable_early_data = true;
    config
}

fn resolver(config: ClientConfig, port: u16, policy: Policy<'_>) -> Resolution<'_> {
    Resolution::https(
        config.into(),
        DnsName::try_from("origin.example").unwrap(),
        port,
        None,
        policy,
    )
    .unwrap()
}

fn advance(
    resolution: &mut Resolution<'_>,
    owner: &str,
    records: &[&[u8]],
) -> Result<Progress, ResolutionError> {
    let current = resolution.query().unwrap();
    let name = current.name.as_wire().to_vec();
    let rr_type = current.record_type;
    let owner = text_name(owner).unwrap();
    resolution.advance(
        Query {
            name: DnsWireName::from_wire(&name).unwrap(),
            record_type: rr_type,
        },
        Lookup::Answer {
            owner: DnsWireName::from_wire(&owner).unwrap(),
            records,
        },
    )
}

fn plan(outcome: Progress) -> ConnectionPlan {
    match outcome {
        Progress::Complete(plan) => plan,
        Progress::LookupAlias => panic!("expected candidates"),
    }
}

fn param(record: &mut Vec<u8>, key: u16, value: &[u8]) {
    record.extend(key.to_be_bytes());
    record.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
    record.extend_from_slice(value);
}

#[test]
fn origin_alias_alpn_transport_and_fresh_authentication() {
    let mut policy = Policy::new(&|_, _, _| true);
    policy.allow_fallback = true;
    let mut resolution = resolver(config(), 8443, policy);
    assert_eq!(
        resolution.query().unwrap().name.as_wire(),
        b"\x05_8443\x06_https\x06origin\x07example\0"
    );
    let alias = b"\0\0\x04edge\x07example\0";
    let lower = b"\0\x08\0";
    assert!(matches!(
        advance(&mut resolution, "origin.example", &[lower, alias]).unwrap(),
        Progress::LookupAlias
    ));
    assert_eq!(resolution.query().unwrap().name.as_wire(), &alias[2..]);
    let high = b"\0\x01\0\0\x01\0\x03\x02h3\0\x02\0\0\0\x03\0\x02\x01\xbb";
    let result = plan(advance(&mut resolution, "canonical.example", &[lower, high]).unwrap());
    assert_eq!(result.alternatives.len(), 2);
    let chosen = &result.alternatives[0];
    assert_eq!(chosen.origin().as_ref(), "origin.example");
    assert_eq!(
        chosen.endpoint().name().as_wire(),
        b"\x09canonical\x07example\0"
    );
    assert_eq!(chosen.endpoint().port, 443);
    assert_eq!(chosen.endpoint().transport, Transport::Quic);
    assert_eq!(chosen.config.alpn_protocols, [b"h3"]);
    assert!(!chosen.config.enable_early_data);
    assert_eq!(
        result.alternatives[1].config.alpn_protocols,
        [b"h2".as_slice(), b"http/1.1"]
    );
    assert_eq!(result.alias_addresses[0].endpoint().port, 8443);
    assert!(!result.alias_addresses[0].config.enable_early_data);
    assert!(result.authority[0].config.enable_early_data);
    assert_eq!(result.authority[0].endpoint().kind, EndpointKind::Authority);
    assert!(resolution.query().is_none());
}

#[test]
fn malformed_rrset_and_incompatible_record_are_distinct() {
    let policy = Policy::new(&|_, _, _| true);
    let mut resolution = resolver(config(), 443, policy);
    let incompatible = b"\0\x01\0\0\0\0\x02\0\x64\0\x64\0\0";
    let good = b"\0\x02\0";
    let result = plan(advance(&mut resolution, "origin.example", &[incompatible, good]).unwrap());
    assert_eq!(
        result.alternatives[0].endpoint.kind,
        EndpointKind::Service { priority: 2 }
    );

    let mut resolution = resolver(config(), 443, Policy::new(&|_, _, _| true));
    assert!(matches!(
        advance(&mut resolution, "origin.example", &[good, b"\0"]),
        Err(ResolutionError::Malformed(WireError::Length))
    ));
}

#[test]
fn protected_failure_and_alias_limit_have_different_fallback() {
    let mut policy = Policy::new(&|_, _, _| true);
    policy.allow_fallback = true;
    let mut resolution = resolver(config(), 443, policy);
    let name = text_name("origin.example").unwrap();
    let query = Query {
        name: DnsWireName::from_wire(&name).unwrap(),
        record_type: RecordType::Https,
    };
    assert!(matches!(
        resolution.advance(query, Lookup::ProtectedFailure),
        Err(ResolutionError::ProtectedLookup)
    ));

    let mut policy = Policy::new(&|_, _, _| true);
    policy.allow_fallback = true;
    let mut resolution = resolver(config(), 443, policy);
    let alias = b"\0\0\x06ORIGIN\x07EXAMPLE\0";
    let result = plan(advance(&mut resolution, "origin.example", &[alias]).unwrap());
    assert_eq!(result.discovery_failure, Some(ResolutionError::AliasLimit));
    assert_eq!(result.authority.len(), 1);
    assert!(result.alias_addresses.is_empty());
}

#[test]
fn dns_ech_override_and_no_downgrade() {
    let encoded = concat!(
        "AEj+DQBEAQAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAA",
        "EAAWQVZWNoLXNpdGVzLmV4YW1wbGUubmV0AAA="
    );
    let list = crate::ech::svcb::ech_config_list_from_presentation(encoded).unwrap();
    let mut config = config();
    let configured = EchConfig::new(&list, ALL_SUPPORTED_SUITES)
        .unwrap()
        .with_random_config_id();
    config.ech_mode = Some(configured.into());
    let mut service = b"\0\x01\0".to_vec();
    param(&mut service, 5, &list);
    for (policy, pinned) in [
        (DnsEch::PreserveConfigured(ALL_SUPPORTED_SUITES), true),
        (DnsEch::OverrideConfigured(ALL_SUPPORTED_SUITES), false),
    ] {
        let mut options = Policy::new(&|_, _, _| true);
        options.allow_fallback = true;
        options.ech = policy;
        let mut resolution = resolver(config.clone(), 443, options);
        let result = plan(advance(&mut resolution, "origin.example", &[&service]).unwrap());
        assert!(result.authority.is_empty());
        let Some(EchMode::Enable(ech)) = &result.alternatives[0].config.ech_mode else {
            panic!("expected ECH");
        };
        assert_eq!(ech.random_config_id(), pinned);
    }

    let mut options = Policy::new(&|_, _, _| true);
    options.allow_fallback = true;
    options.ech = DnsEch::OverrideConfigured(&[]);
    let mut resolution = resolver(config.clone(), 443, options);
    assert!(matches!(
        advance(&mut resolution, "origin.example", &[&service]),
        Err(ResolutionError::EchRequired)
    ));

    let mut no_transport = b"\0\x01\0".to_vec();
    param(&mut no_transport, 1, b"\x07unknown");
    param(&mut no_transport, 2, b"");
    param(&mut no_transport, 5, &list);
    let mut options = Policy::new(&|_, _, _| true);
    options.allow_fallback = true;
    options.ech = DnsEch::OverrideConfigured(ALL_SUPPORTED_SUITES);
    let mut resolution = resolver(config, 443, options);
    assert!(matches!(
        advance(&mut resolution, "origin.example", &[&no_transport]),
        Err(ResolutionError::EchRequired)
    ));
}

#[test]
#[ignore = "requires the isolated BIND fixture output"]
fn external_bind_rrsets() {
    let path = std::env::var("BROWNTLS_SVCB_DNS_TSV").unwrap();
    let text = std::fs::read_to_string(path).unwrap();
    let mut alias = Vec::new();
    let mut https = Vec::new();
    let mut dtls = Vec::new();
    for line in text.lines() {
        let columns: Vec<_> = line.split('\t').collect();
        match columns.as_slice() {
            ["alias.example.test.", "alias.example.test.", "HTTPS", wire] => {
                alias.push(hex::decode(wire).unwrap());
            }
            [
                "service.example.test.",
                "service.example.test.",
                "HTTPS",
                wire,
            ] => {
                https.push(hex::decode(wire).unwrap());
            }
            [
                "_dtls._udp.example.test.",
                "_dtls._udp.example.test.",
                "SVCB",
                wire,
            ] => {
                dtls.push(hex::decode(wire).unwrap());
            }
            _ => panic!("unexpected BIND fixture row"),
        }
    }
    assert_eq!((alias.len(), https.len(), dtls.len()), (1, 2, 1));

    let mut resolution = Resolution::https(
        config().into(),
        DnsName::try_from("alias.example.test").unwrap(),
        443,
        None,
        Policy::new(&|_, _, _| true),
    )
    .unwrap();
    assert!(matches!(
        advance(&mut resolution, "alias.example.test.", &[&alias[0]]).unwrap(),
        Progress::LookupAlias
    ));
    let connection = plan(
        advance(
            &mut resolution,
            "service.example.test.",
            &[&https[0], &https[1]],
        )
        .unwrap(),
    );
    let ports: Vec<_> = connection
        .alternatives
        .iter()
        .map(|a| a.endpoint().port)
        .collect();
    assert_eq!(ports, [8443, 8443, 9443, 9443]);

    let query_wire = text_name("_dtls._udp.example.test").unwrap();
    let mut client = config();
    client.alpn_protocols = alloc::vec![b"dtls".to_vec()];
    let mut resolution = Resolution::svcb(
        client.into(),
        DnsName::try_from("example.test").unwrap(),
        5683,
        None,
        DnsWireName::from_wire(&query_wire).unwrap(),
        Scheme {
            protocols: &[Alpn {
                id: b"dtls",
                transport: Transport::Dtls,
            }],
            defaults: &[],
            mandatory_keys: &[3],
        },
        Policy::new(&|_, _, _| true),
    )
    .unwrap();
    let connection =
        plan(advance(&mut resolution, "_dtls._udp.example.test.", &[&dtls[0]]).unwrap());
    let endpoint = connection.alternatives[0].endpoint();
    assert_eq!(endpoint.transport, Transport::Dtls);
    assert_eq!(endpoint.port, 5684);
}
