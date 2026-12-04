use std::sync::{Arc, OnceLock};

use browntls_core::crypto::native::hpke::ALL_SUPPORTED_SUITES;
use browntls_core::ech::{EchConfig, EchGreaseConfig, EchMode, EchStatus};
use browntls_core::pki_types::DnsName;
use browntls_core::svcb::{
    Alpn, DnsEch, DnsWireName, Lookup, Policy, Progress, Record, Resolution, ResolutionError,
    Scheme, SvcParam, Transport,
};
use browntls_core::{ClientConfig, RootCertStore, quic};

use crate::input::Input;

const ORIGIN: &[u8] = b"\x06origin\x07example\0";
const SCHEME: Scheme<'_> = Scheme {
    protocols: &[Alpn {
        id: b"h2",
        transport: Transport::Dtls,
    }],
    defaults: &[b"h2"],
    mandatory_keys: &[2, 3],
};

/// One X25519/HKDF-SHA256/AES-128-GCM configuration for public.example.
const ECH_LIST: &str = concat!(
    "AEj+DQBEAQAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAA",
    "EAAWQVZWNoLXNpdGVzLmV4YW1wbGUubmV0AAA="
);

/// Records accepted per lookup (RFC 9460 does not bound an RRset).
const MAX_RECORDS: usize = 64;
/// The attempts of a plan whose connections are built.
const MAX_CONSTRUCTED: usize = 8;

fn ech_list() -> &'static [u8] {
    static LIST: OnceLock<Vec<u8>> = OnceLock::new();
    LIST.get_or_init(|| {
        browntls_core::ech::svcb::ech_config_list_from_presentation(ECH_LIST).unwrap()
    })
}

/// Client configurations without ECH, with a real ECH configuration, and
/// with GREASE.
fn config(ech: usize) -> Arc<ClientConfig> {
    static CONFIGS: OnceLock<[Arc<ClientConfig>; 3]> = OnceLock::new();
    CONFIGS.get_or_init(|| {
        crate::init();
        let mut config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = [b"h2".as_slice(), b"http/1.1", b"h3"]
            .iter()
            .map(|id| id.to_vec())
            .collect();
        let mut enabled = config.clone();
        enabled.ech_mode = Some(EchMode::Enable(
            EchConfig::new(ech_list(), ALL_SUPPORTED_SUITES).unwrap(),
        ));
        let mut grease = config.clone();
        grease.ech_mode = Some(EchMode::Grease(
            EchGreaseConfig::generate(ALL_SUPPORTED_SUITES[0]).unwrap(),
        ));
        [config.into(), enabled.into(), grease.into()]
    })[ech]
        .clone()
}

/// An intact ServiceMode record for the owner, optionally with ECH.
fn intact(https: bool, ech: bool) -> Vec<u8> {
    let mut record = b"\0\x01\0".to_vec();
    if https {
        record.extend_from_slice(b"\0\x01\0\x06\x02h2\x02h3");
    }
    if ech {
        let list = ech_list();
        record.extend_from_slice(&5u16.to_be_bytes());
        record.extend_from_slice(&u16::try_from(list.len()).unwrap().to_be_bytes());
        record.extend_from_slice(list);
    }
    record
}

fn advertises_ech(record: &[u8]) -> bool {
    matches!(
        Record::from_rdata(record),
        Ok(Record::Service { params, .. })
            if params.iter().any(|param| matches!(param, SvcParam::Ech(_)))
    )
}

pub(super) fn exercise(data: &[u8]) {
    let mut input = Input::new(data);
    let origin = DnsName::try_from("origin.example").unwrap();
    let name = DnsWireName::from_wire(ORIGIN).unwrap();
    assert!(!name.is_root());
    let mut policy = Policy::new(&|_, port, _| port != 0);
    policy.allow_fallback = input.bool();
    policy.use_address_hints = input.bool();
    let suites = if input.bool() {
        ALL_SUPPORTED_SUITES
    } else {
        &[]
    };
    policy.ech = match input.choose(3) {
        0 => DnsEch::Disabled,
        1 => DnsEch::PreserveConfigured(suites),
        _ => DnsEch::OverrideConfigured(suites),
    };
    let dns_ech = !matches!(policy.ech, DnsEch::Disabled);
    let allow_fallback = policy.allow_fallback;
    let client_ech = input.choose(3);
    let config = config(client_ech);
    let https = input.bool();
    let mut resolution = if https {
        Resolution::https(config, origin, 443, None, policy)
    } else {
        Resolution::svcb(config, origin, 443, None, name, SCHEME, policy)
    }
    .unwrap();

    // Include an intact ServiceMode record for every supported transport
    // alongside the arbitrary inputs so success paths are also exercised.
    // Up to 64 more records reach the RRset size limit.
    let first = intact(https, input.bool());
    for _ in 0..=8 {
        let query = resolution.query().unwrap();
        let query_wire = query.name.as_wire().to_vec();
        let query = browntls_core::svcb::Query {
            name: DnsWireName::from_wire(&query_wire).unwrap(),
            record_type: query.record_type,
        };
        let count = input.choose(MAX_RECORDS + 1);
        let mut records = vec![first.as_slice()];
        for _ in 0..count {
            let bytes = input.field();
            if let Ok(Record::Service { params, .. }) = Record::from_rdata(bytes) {
                assert!(params.windows(2).all(|pair| pair[0].key() < pair[1].key()));
            }
            records.push(bytes);
        }
        let all_ech = records.iter().all(|record| advertises_ech(record));
        match resolution.advance(
            query,
            Lookup::Answer {
                owner: query.name,
                records: &records,
            },
        ) {
            Ok(Progress::LookupAlias) => continue,
            Ok(Progress::Complete(plan)) => {
                // A plan with fallback attempts never stems from ECH being
                // required, and with DNS ECH, alternatives that all come
                // from ECH records exclude fallback (RFC 9848 §5.1).
                assert_ne!(plan.discovery_failure, Some(ResolutionError::EchRequired));
                assert!(allow_fallback || plan.discovery_failure.is_none());
                if dns_ech && all_ech && !plan.alternatives.is_empty() {
                    assert!(plan.alias_addresses.is_empty() && plan.authority.is_empty());
                }
                let attempts = plan.alternatives.iter().chain(&plan.alias_addresses);
                for (index, attempt) in attempts.chain(&plan.authority).enumerate() {
                    let endpoint = attempt.endpoint();
                    assert!(!endpoint.name().is_root());
                    assert_eq!(attempt.origin().as_ref(), "origin.example");
                    // Building connections costs key shares (and HPKE): a
                    // plan from 65 records would build hundreds.
                    if index >= MAX_CONSTRUCTED {
                        continue;
                    }
                    assert_eq!(
                        attempt.client_connection().is_ok(),
                        endpoint.transport == Transport::Tls
                    );
                    let tls = attempt.unbuffered_client_connection();
                    assert_eq!(tls.is_ok(), endpoint.transport == Transport::Tls);
                    if let Ok(tls) = tls
                        && !dns_ech
                        && client_ech == 0
                    {
                        assert_eq!(tls.ech_status(), EchStatus::NotOffered);
                    }
                    assert_eq!(
                        attempt.dtls_connection(Default::default()).is_ok(),
                        endpoint.transport == Transport::Dtls
                    );
                    // QUIC carries ECH like TLS: an attempt offers the
                    // client's mode unless DNS ECH is in play (which may
                    // replace it with an advertised configuration).
                    let quic = attempt.quic_connection(quic::Version::V1, Vec::new());
                    if endpoint.transport == Transport::Quic {
                        let quic = match quic {
                            Ok(quic) => quic,
                            Err(error) => panic!("QUIC attempt unusable: {error}"),
                        };
                        let status = quic.ech_status();
                        if dns_ech {
                            assert!(matches!(
                                status,
                                EchStatus::NotOffered | EchStatus::Offered | EchStatus::Grease
                            ));
                        } else {
                            let configured =
                                [EchStatus::NotOffered, EchStatus::Offered, EchStatus::Grease];
                            assert_eq!(status, configured[client_ech]);
                        }
                    } else {
                        assert!(quic.is_err());
                    }
                }
            }
            Err(ResolutionError::EchRequired) => assert!(dns_ech),
            Err(_) => {}
        }
        assert!(resolution.query().is_none());
        break;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_adapters_reach_prepared_attempts() {
        let origin = DnsName::try_from("origin.example").unwrap();
        let query = browntls_core::svcb::Query {
            name: DnsWireName::from_wire(ORIGIN).unwrap(),
            record_type: browntls_core::svcb::RecordType::Https,
        };
        let mut resolution =
            Resolution::https(config(0), origin, 443, None, Policy::new(&|_, _, _| true)).unwrap();
        let Progress::Complete(plan) = resolution
            .advance(
                query,
                Lookup::Answer {
                    owner: query.name,
                    records: &[b"\0\x01\0"],
                },
            )
            .unwrap()
        else {
            panic!("expected a TLS attempt");
        };
        let attempt = &plan.alternatives[0];
        let (io, _) = tokio::io::duplex(4096);
        drop(browntls_tokio::TlsConnector::from(config(0)).connect_prepared(attempt, io));
        let (io, _) = tokio::io::duplex(4096);
        drop(
            browntls_tokio::unbuffered::TlsConnector::from(config(0)).connect_prepared(attempt, io),
        );

        // Wrong-transport entry points must fail before starting a handshake.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(
            browntls_core::dtls::UdpClient::connect_prepared(attempt, socket, Default::default())
                .is_err()
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            assert!(
                browntls_tokio::dtls::UdpClient::new_prepared(attempt, socket, Default::default())
                    .is_err()
            );
        });

        // These minimal programs reach the successful TLS, QUIC and DTLS
        // constructors even when the existing ECH seeds change shape.
        // Bytes: fallback, hints, suites, DNS ECH, client ECH, HTTPS, ECH
        // in the intact record, then the record count.
        exercise(&[0, 0, 0, 0, 0, 1]);
        exercise(&[0, 0, 0, 0, 0, 0]);
        // A QUIC attempt with the client's real ECH offer and with GREASE.
        exercise(&[0, 0, 0, 0, 1, 1]);
        exercise(&[0, 0, 0, 0, 2, 1]);
        for client_ech in 0..3 {
            // DNS ECH overriding the client setting, with suites or none
            // (ECH required).
            exercise(&[1, 0, 1, 2, client_ech, 1, 1]);
            exercise(&[1, 0, 0, 2, client_ech, 1, 1]);
            exercise(&[1, 0, 1, 1, client_ech, 0, 1]);
        }
        // 65 records exceed the RRset limit.
        let mut limit = vec![1, 0, 0, 0, 0, 1, 0, 64];
        limit.extend([0; 128]);
        exercise(&limit);
    }
}
