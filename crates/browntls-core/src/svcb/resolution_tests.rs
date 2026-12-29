use super::*;
use crate::RootCertStore;
use crate::crypto::CryptoProvider;
#[cfg(feature = "native")]
use crate::crypto::native::hpke::ALL_SUPPORTED_SUITES;

#[path = "resolution_negative_tests.rs"]
mod negative;

/// The native provider when built, else RustCrypto.
fn provider() -> CryptoProvider {
    #[cfg(feature = "native")]
    let provider = crate::crypto::native::default_provider();
    #[cfg(not(feature = "native"))]
    let provider = crate::crypto::rustcrypto::default_provider();
    provider
}

fn config() -> ClientConfig {
    config_with(provider())
}

/// A client offering h2, http/1.1 and h3 with 0-RTT enabled.
fn config_with(provider: CryptoProvider) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider.into())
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

/// An ECHConfigList with one X25519/HKDF-SHA256/AES-128-GCM configuration.
fn ech_list() -> Vec<u8> {
    let encoded = concat!(
        "AEj+DQBEAQAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAA",
        "EAAWQVZWNoLXNpdGVzLmV4YW1wbGUubmV0AAA="
    );
    crate::ech::svcb::ech_config_list_from_presentation(encoded).unwrap()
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
#[cfg(feature = "native")]
fn dns_ech_override_and_no_downgrade() {
    let list = ech_list();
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

/// An HTTPS record for h3 with ECH gives a QUIC attempt that offers it:
/// QUIC carries ECH like TLS (RFC 9849 over RFC 9001).
#[test]
#[cfg(feature = "native")]
fn dns_ech_reaches_quic_attempts() {
    let list = ech_list();
    let mut client = config();
    client.alpn_protocols = alloc::vec![b"h3".to_vec()];
    let mut service = b"\0\x01\0".to_vec();
    param(&mut service, 1, b"\x02h3");
    param(&mut service, 2, b"");
    param(&mut service, 5, &list);
    let mut options = Policy::new(&|_, _, _| true);
    options.ech = DnsEch::OverrideConfigured(ALL_SUPPORTED_SUITES);
    let mut resolution = resolver(client, 443, options);
    let result = plan(advance(&mut resolution, "origin.example", &[&service]).unwrap());
    let attempt = &result.alternatives[0];
    assert_eq!(attempt.endpoint().transport, Transport::Quic);
    assert!(matches!(attempt.config.ech_mode, Some(EchMode::Enable(_))));
    use crate::quic::{Driver, Event, Level, Version};
    for v in [Version::V1, Version::V2] {
        let conn = attempt.quic_connection(v, alloc::vec![1, 2, 3]).unwrap();
        assert_eq!(conn.selected_suite_supports_multipath(), None);
        assert_eq!(conn.fresh_quic_transport_parameters(), None);
        assert_eq!(conn.ech_status(), crate::ech::EchStatus::Offered);
        let mut driver = Driver::client(conn).unwrap();
        assert_eq!(driver.connection().original_version(), v);
        assert!(matches!(
            driver.next_event().unwrap(),
            Event::Write {
                level: Level::Initial,
                ..
            }
        ));
    }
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

#[test]
fn https_client_without_alpn_is_http11_over_tls() {
    let mut client = config();
    client.alpn_protocols.clear();
    let mut default_set = b"\0\x01\0".to_vec();
    param(&mut default_set, 3, &[0x20, 0xfb]);
    let mut h2_only = b"\0\x02\0".to_vec();
    param(&mut h2_only, 1, b"\x02h2");
    param(&mut h2_only, 2, b"");
    let mut h3_and_default = b"\0\x03\0".to_vec();
    param(&mut h3_and_default, 1, b"\x02h3");
    let mut explicit = b"\0\x04\0".to_vec();
    param(&mut explicit, 1, b"\x08http/1.1");
    param(&mut explicit, 2, b"");
    let mut h3_only = b"\0\x05\0".to_vec();
    param(&mut h3_only, 1, b"\x02h3");
    param(&mut h3_only, 2, b"");

    let mut policy = Policy::new(&|_, _, _| true);
    policy.allow_fallback = true;
    let mut resolution = resolver(client.clone(), 443, policy);
    let records = [
        &default_set[..],
        &h2_only,
        &h3_and_default,
        &explicit,
        &h3_only,
    ];
    let result = plan(advance(&mut resolution, "origin.example", &records).unwrap());
    let kinds: Vec<_> = result
        .alternatives
        .iter()
        .map(|a| a.endpoint().kind)
        .collect();
    assert_eq!(
        kinds,
        [1, 3, 4].map(|priority| EndpointKind::Service { priority })
    );
    assert_eq!(result.alternatives[0].endpoint().port, 8443);
    for attempt in result.alternatives.iter().chain(&result.authority) {
        assert_eq!(attempt.endpoint().transport, Transport::Tls);
        assert!(attempt.config.alpn_protocols.is_empty());
        assert!(attempt.client_connection().is_ok());
    }
    assert_eq!(result.authority.len(), 1);

    // Records whose ALPN set lacks "http/1.1" are skipped. The same client
    // falls back over TLS, or fails without fallback.
    for allow_fallback in [true, false] {
        let mut policy = Policy::new(&|_, _, _| true);
        policy.allow_fallback = allow_fallback;
        let mut resolution = resolver(client.clone(), 443, policy);
        let outcome = advance(&mut resolution, "origin.example", &[&h2_only, &h3_only]);
        if allow_fallback {
            let result = plan(outcome.unwrap());
            assert!(result.alternatives.is_empty());
            assert_eq!(result.discovery_failure, Some(ResolutionError::NoEndpoint));
            assert_eq!(result.authority[0].endpoint().transport, Transport::Tls);
            assert!(result.authority[0].config.alpn_protocols.is_empty());
        } else {
            assert!(matches!(outcome, Err(ResolutionError::NoEndpoint)));
        }
    }

    // Generic SVCB has no implicit protocol: an empty ALPN list matches
    // nothing.
    let query = text_name("_svc.origin.example").unwrap();
    let mut resolution = Resolution::svcb(
        client.into(),
        DnsName::try_from("origin.example").unwrap(),
        443,
        None,
        DnsWireName::from_wire(&query).unwrap(),
        Scheme {
            protocols: HTTPS_PROTOCOLS,
            defaults: HTTPS_DEFAULTS,
            mandatory_keys: &[],
        },
        Policy::new(&|_, _, _| true),
    )
    .unwrap();
    assert!(matches!(
        advance(&mut resolution, "_svc.origin.example", &[&default_set]),
        Err(ResolutionError::NoEndpoint)
    ));
}

#[test]
fn attempts_keep_the_resolution_configuration() {
    use crate::client::Resumption;
    use crate::enums::ProtocolVersion::{TLSv1_2, TLSv1_3};

    let base = provider();
    let mapping = base.signature_verification_algorithms.mapping;
    let provider = CryptoProvider {
        signature_verification_algorithms: crate::crypto::WebPkiSupportedAlgorithms {
            all: base.signature_verification_algorithms.all,
            mapping: &mapping[..1],
        },
        ..base
    };
    let mut client = ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&crate::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    client.alpn_protocols = [b"h2".as_slice(), b"http/1.1", b"h3"]
        .iter()
        .map(|id| id.to_vec())
        .collect();
    client.enable_early_data = true;
    client.key_log = Arc::new(crate::NoKeyLog);
    client.resumption = Resumption::in_memory_sessions(4);
    let client = Arc::new(client);

    let mut policy = Policy::new(&|_, _, _| true);
    policy.allow_fallback = true;
    let mut resolution = Resolution::https(
        client.clone(),
        DnsName::try_from("origin.example").unwrap(),
        443,
        None,
        policy,
    )
    .unwrap();
    let service = b"\0\x01\0\0\x01\0\x06\x02h2\x02h3";
    let result = plan(advance(&mut resolution, "origin.example", &[service]).unwrap());
    let transports: Vec<_> = result
        .alternatives
        .iter()
        .chain(&result.authority)
        .map(|a| (a.endpoint().transport, a.endpoint().kind))
        .collect();
    let service = EndpointKind::Service { priority: 1 };
    assert_eq!(
        transports,
        [
            (Transport::Tls, service),
            (Transport::Quic, service),
            (Transport::Tls, EndpointKind::Authority)
        ]
    );
    let disabled = format!("{:?}", Resumption::disabled());
    for attempt in result.alternatives.iter().chain(&result.authority) {
        let got = &attempt.config;
        assert!(got.supports_version(TLSv1_3));
        assert!(!got.supports_version(TLSv1_2));
        assert!(Arc::ptr_eq(&got.key_log, &client.key_log));
        assert!(Arc::ptr_eq(
            &got.client_auth_cert_resolver,
            &client.client_auth_cert_resolver
        ));
        assert!(Arc::ptr_eq(got.crypto_provider(), client.crypto_provider()));
        let algorithms = &got.crypto_provider().signature_verification_algorithms;
        assert!(core::ptr::eq(algorithms.mapping, &mapping[..1]));
        assert!(core::ptr::addr_eq(got.verifier(), client.verifier()));

        // Only the ECH mode, resumption, 0-RTT and ALPN differ.
        let mut expected = (*client).clone();
        expected.ech_mode = got.ech_mode.clone();
        expected.resumption = got.resumption.clone();
        expected.enable_early_data = got.enable_early_data;
        expected.alpn_protocols = got.alpn_protocols.clone();
        assert_eq!(format!("{expected:?}"), format!("{got:?}"));

        let discovered = attempt.endpoint().kind != EndpointKind::Authority;
        assert_eq!(got.enable_early_data, !discovered);
        assert_eq!(format!("{:?}", got.resumption) == disabled, discovered);
        let alpn: &[&[u8]] = match attempt.endpoint().transport {
            Transport::Quic => &[b"h3"],
            _ => &[b"h2", b"http/1.1"],
        };
        assert_eq!(got.alpn_protocols, alpn);
    }
}

/// An HTTPS client with only "h2" falls back over TLS offering it; one with
/// only "h3" has no TLS fallback, which would offer no ALPN and so mean
/// HTTP/1.1, a protocol the client did not configure.
#[test]
fn https_authority_fallback_follows_the_client_alpn() {
    let mut h3_only = b"\0\x01\0".to_vec();
    param(&mut h3_only, 1, b"\x02h3");
    param(&mut h3_only, 2, b"");
    for (alpn, expected) in [(&b"h2"[..], Transport::Tls), (b"h3", Transport::Quic)] {
        let mut client = config();
        client.alpn_protocols = alloc::vec![alpn.to_vec()];
        let mut policy = Policy::new(&|_, _, _| true);
        policy.allow_fallback = true;
        let mut resolution = resolver(client, 443, policy);
        // No usable record: the h2 client skips it, the h3 client may use it.
        let outcome = advance(&mut resolution, "origin.example", &[&h3_only]);
        let result = plan(outcome.unwrap());
        for attempt in &result.authority {
            assert_eq!(attempt.endpoint().transport, Transport::Tls);
            assert_eq!(attempt.config.alpn_protocols, [alpn.to_vec()]);
        }
        match expected {
            Transport::Tls => {
                assert!(result.alternatives.is_empty());
                assert_eq!(result.authority.len(), 1);
            }
            _ => {
                assert_eq!(result.alternatives.len(), 1);
                assert_eq!(result.alternatives[0].endpoint().transport, Transport::Quic);
                assert!(result.authority.is_empty());
            }
        }
    }
}
