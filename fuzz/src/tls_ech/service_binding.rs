use std::sync::{Arc, OnceLock};

use browntls_core::pki_types::DnsName;
use browntls_core::svcb::{
    Alpn, DnsWireName, Lookup, Policy, Progress, Record, Resolution, Scheme, Transport,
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

fn config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            crate::init();
            let mut config = ClientConfig::builder()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            config.alpn_protocols = [b"h2".as_slice(), b"http/1.1", b"h3"]
                .iter()
                .map(|id| id.to_vec())
                .collect();
            config.into()
        })
        .clone()
}

pub(super) fn exercise(data: &[u8]) {
    let mut input = Input::new(data);
    let origin = DnsName::try_from("origin.example").unwrap();
    let name = DnsWireName::from_wire(ORIGIN).unwrap();
    assert!(!name.is_root());
    let mut policy = Policy::new(&|_, port, _| port != 0);
    policy.allow_fallback = input.bool();
    policy.use_address_hints = input.bool();
    let mut resolution = if input.bool() {
        Resolution::https(config(), origin, 443, None, policy)
    } else {
        Resolution::svcb(config(), origin, 443, None, name, SCHEME, policy)
    }
    .unwrap();

    // Include an intact ServiceMode record for every supported transport
    // alongside the arbitrary inputs so success paths are also exercised.
    const TLS_QUIC: &[u8] = b"\0\x01\0\0\x01\0\x06\x02h2\x02h3";
    const DTLS: &[u8] = b"\0\x01\0";
    for _ in 0..=8 {
        let query = resolution.query().unwrap();
        let query_wire = query.name.as_wire().to_vec();
        let query = browntls_core::svcb::Query {
            name: DnsWireName::from_wire(&query_wire).unwrap(),
            record_type: query.record_type,
        };
        let count = input.choose(4);
        let mut records = vec![
            if query.record_type == browntls_core::svcb::RecordType::Https {
                TLS_QUIC
            } else {
                DTLS
            },
        ];
        for _ in 0..count {
            let bytes = input.field();
            if let Ok(Record::Service { params, .. }) = Record::from_rdata(bytes) {
                assert!(params.windows(2).all(|pair| pair[0].key() < pair[1].key()));
            }
            records.push(bytes);
        }
        match resolution.advance(
            query,
            Lookup::Answer {
                owner: query.name,
                records: &records,
            },
        ) {
            Ok(Progress::LookupAlias) => continue,
            Ok(Progress::Complete(plan)) => {
                for attempt in plan.alternatives {
                    let endpoint = attempt.endpoint();
                    assert!(!endpoint.name().is_root());
                    assert_eq!(attempt.origin().as_ref(), "origin.example");
                    assert_eq!(
                        attempt.client_connection().is_ok(),
                        endpoint.transport == Transport::Tls
                    );
                    assert_eq!(
                        attempt.unbuffered_client_connection().is_ok(),
                        endpoint.transport == Transport::Tls
                    );
                    assert_eq!(
                        attempt.dtls_connection(Default::default()).is_ok(),
                        endpoint.transport == Transport::Dtls
                    );
                    assert_eq!(
                        attempt
                            .quic_connection(quic::Version::V1, Vec::new())
                            .is_ok(),
                        endpoint.transport == Transport::Quic
                    );
                }
            }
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
            Resolution::https(config(), origin, 443, None, Policy::new(&|_, _, _| true)).unwrap();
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
        drop(browntls_tokio::TlsConnector::from(config()).connect_prepared(attempt, io));
        let (io, _) = tokio::io::duplex(4096);
        drop(
            browntls_tokio::unbuffered::TlsConnector::from(config()).connect_prepared(attempt, io),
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
        exercise(&[0, 0, 1]);
        exercise(&[0, 0, 0]);
    }
}
