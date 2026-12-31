//! The connector's own ways to start a client: a service identity, ALPN
//! protocols for one connection and a prepared service binding attempt.

use browntls_core::pki_types::{DnsName, ServerName};
use browntls_core::svcb::{
    DnsWireName, Lookup, Policy, PreparedAttempt, Progress, Query, RecordType, Resolution,
};
use browntls_core::{
    AlertDescription, CertificateError, ClientConfig, ClientServerIdentity, Error as CoreError,
    ReferenceIdentifier, ServiceIdentity,
};

use super::*;

fn dns(name: &str) -> ReferenceIdentifier {
    ReferenceIdentifier::Dns(DnsName::try_from(name.to_owned()).unwrap())
}

/// Routes to `edge.example` and expects a certificate for `name`.
fn identity(name: &str) -> ClientServerIdentity {
    ClientServerIdentity::new(
        ServerName::try_from("edge.example").unwrap(),
        ServiceIdentity::new(vec![dns(name)]).unwrap(),
    )
}

/// An attempt for `localhost` at `target.example`, from an HTTPS record
/// that lists `alpn` alone.
fn prepared(config: ClientConfig, alpn: &[u8]) -> PreparedAttempt {
    let origin = b"\x09localhost\0";
    let mut record = b"\0\x01\x06target\x07example\0".to_vec();
    // The `alpn` parameter, then an empty `no-default-alpn`.
    let id = u8::try_from(alpn.len()).unwrap();
    record.extend_from_slice(&[0, 1, 0, id + 1, id]);
    record.extend_from_slice(alpn);
    record.extend_from_slice(&[0, 2, 0, 0]);
    let mut resolution = Resolution::https(
        Arc::new(config),
        DnsName::try_from("localhost").unwrap(),
        443,
        None,
        Policy::new(&|_, _, _| true),
    )
    .unwrap();
    let name = DnsWireName::from_wire(origin).unwrap();
    let query = Query {
        name,
        record_type: RecordType::Https,
    };
    let answer = Lookup::Answer {
        owner: name,
        records: &[record.as_slice()],
    };
    let Progress::Complete(plan) = resolution.advance(query, answer).unwrap() else {
        panic!("expected a complete plan");
    };
    plan.alternatives.into_iter().next().unwrap()
}

fn server(pki: &Pki, alpn: &[u8], io: Carrier) -> Session<Carrier> {
    let mut config = pki.server_config(&TLS13);
    config.alpn_protocols = vec![alpn.to_vec()];
    Acceptor::new(Arc::new(config))
        .accept(Version::V1, vec![2], io)
        .unwrap()
}

fn sni(server: &Session<Carrier>) -> Option<&str> {
    match server.connection() {
        Connection::Server(server) => server.server_name(),
        Connection::Client(_) => panic!("expected a server"),
    }
}

/// Every way to start a client asks the connector's fetcher (when `ocsp`
/// is built) for the certificate status.
#[tokio::test]
async fn every_start_uses_the_connector_settings() {
    let pki = Pki::new();
    let mut config = live_status_config(&pki, false);
    config.alpn_protocols = vec![b"h3".to_vec()];
    let attempt = prepared(config.clone(), b"h3");
    let connector = Connector::new(Arc::new(config));
    #[cfg(feature = "ocsp")]
    let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    #[cfg(feature = "ocsp")]
    let connector = {
        let count = fetches.clone();
        let fetcher = browntls_tokio::revocation::RevocationFetcher::builder(move |_, _| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async {
                tokio::task::yield_now().await;
                Err(io::ErrorKind::Unsupported.into())
            }
        })
        .unavailable_ttl(Duration::ZERO)
        .build();
        connector.revocation_fetcher(Arc::new(fetcher))
    };

    let doq = || vec![b"doq".to_vec()];
    type Start<'a> = Box<dyn Fn(Carrier) -> Result<Session<Carrier>, Error> + 'a>;
    let starts: [(&[u8], &str, Start<'_>); 5] = [
        (
            b"h3",
            "localhost",
            Box::new(|io| connector.connect(localhost(), Version::V1, vec![1], io)),
        ),
        (
            b"h3",
            "edge.example",
            Box::new(|io| {
                connector.connect_with_identity(identity("localhost"), Version::V1, vec![1], io)
            }),
        ),
        (
            b"doq",
            "localhost",
            Box::new(|io| {
                let connector = connector.with_alpn(doq());
                connector.connect(localhost(), Version::V1, vec![1], io)
            }),
        ),
        (
            b"doq",
            "edge.example",
            Box::new(|io| {
                let connector = connector.with_alpn(doq());
                connector.connect_with_identity(identity("localhost"), Version::V1, vec![1], io)
            }),
        ),
        (
            b"h3",
            "localhost",
            Box::new(|io| connector.connect_prepared(&attempt, Version::V1, vec![1], io)),
        ),
    ];
    for (alpn, name, start) in starts {
        let (c, s) = pair();
        let mut client = start(c).unwrap();
        let mut server = server(&pki, alpn, s);
        handshakes(&mut client, &mut server).await.unwrap();
        check(&client, 2);
        check(&server, 1);
        assert_eq!(sni(&server), Some(name));
        assert_eq!(client.connection().alpn_protocol(), Some(alpn));
        assert_eq!(
            client.connection().matched_service_identity(),
            Some(&dns("localhost"))
        );
        assert_eq!(
            client.connection().peer_revocation_status(),
            Some(RevocationStatus::Indeterminate)
        );
        #[cfg(feature = "ocsp")]
        assert_eq!(fetches.swap(0, std::sync::atomic::Ordering::SeqCst), 1);
    }
}

/// The routing name does not authenticate the server when an identity is
/// given, with or without an ALPN override.
#[tokio::test]
async fn a_certificate_for_another_identity_is_refused() {
    let pki = Pki::new();
    let mut config = pki.client_config(&TLS13);
    config.alpn_protocols = vec![b"h3".to_vec()];
    let connector = Connector::new(Arc::new(config));
    for alpn in [None, Some(vec![b"h3".to_vec()])] {
        let route = ClientServerIdentity::new(
            localhost(),
            ServiceIdentity::new(vec![dns("other.example")]).unwrap(),
        );
        let (c, s) = pair();
        let mut client = match alpn {
            None => connector.connect_with_identity(route, Version::V1, vec![1], c),
            Some(alpn) => {
                connector
                    .with_alpn(alpn)
                    .connect_with_identity(route, Version::V1, vec![1], c)
            }
        }
        .unwrap();
        let mut server = server(&pki, b"h3", s);
        let result = handshakes(&mut client, &mut server).await;
        assert!(
            matches!(
                &result,
                Err(Error::Tls {
                    source: CoreError::InvalidCertificate(
                        CertificateError::NotValidForName
                            | CertificateError::NotValidForNameContext { .. }
                    ),
                    ..
                })
            ),
            "{result:?}"
        );
        assert!(!client.is_complete());
    }
}

/// The override replaces the configuration's list, which this server
/// would have accepted.
#[tokio::test]
async fn an_alpn_override_replaces_the_configured_list() {
    let pki = Pki::new();
    let mut config = pki.client_config(&TLS13);
    config.alpn_protocols = vec![b"h3".to_vec()];
    let connector = Connector::new(Arc::new(config));
    let (c, s) = pair();
    let mut client = connector
        .with_alpn(vec![b"doq".to_vec()])
        .connect(localhost(), Version::V1, vec![1], c)
        .unwrap();
    let mut server = server(&pki, b"h3", s);
    let result = handshakes(&mut client, &mut server).await;
    assert!(
        matches!(
            result,
            Err(Error::Tls {
                alert: AlertDescription::NoApplicationProtocol,
                ..
            })
        ),
        "{result:?}"
    );
}

/// A prepared attempt brings its own configuration, and one for another
/// transport is refused before anything is sent.
#[tokio::test]
async fn a_prepared_attempt_is_used_as_resolved() {
    let pki = Pki::new();
    // This connector trusts nobody and offers no ALPN.
    let bare = ClientConfig::builder_with_provider(common::provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(browntls_core::RootCertStore::empty())
        .with_no_client_auth();
    let connector = Connector::new(Arc::new(bare));
    let resolved = |alpn: &[u8]| {
        let mut config = pki.client_config(&TLS13);
        config.alpn_protocols = vec![alpn.to_vec()];
        prepared(config, alpn)
    };

    let (c, s) = pair();
    let mut client = connector
        .connect_prepared(&resolved(b"h3"), Version::V1, vec![1], c)
        .unwrap();
    let mut server = server(&pki, b"h3", s);
    handshakes(&mut client, &mut server).await.unwrap();
    assert_eq!(client.connection().alpn_protocol(), Some(&b"h3"[..]));

    let (c, _) = pair();
    let refused = connector.connect_prepared(&resolved(b"h2"), Version::V1, vec![1], c);
    assert!(matches!(refused, Err(Error::Core(CoreError::General(_)))));
}
