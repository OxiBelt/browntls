use alloc::vec;

use super::*;
#[cfg(feature = "native")]
use crate::enums::CipherSuite;
#[cfg(any(feature = "native", feature = "rustcrypto"))]
use crate::suites::SupportedCipherSuite;

fn dns(name: &str) -> DnsName<'static> {
    DnsName::try_from(name).unwrap().to_owned()
}

#[test]
fn new_checks_lengths() {
    assert!(Tls12Psk::new(vec![], vec![1; 16]).is_err());
    assert!(Tls12Psk::new(vec![1; 65536], vec![1; 16]).is_err());
    assert!(Tls12Psk::new(vec![1], vec![1; 15]).is_err());
    assert!(Tls12Psk::new(vec![1], vec![1; 1025]).is_err());
    let psk = Tls12Psk::new(vec![1; 65535], vec![1; 16]).unwrap();
    assert_eq!(psk.identity().len(), 65535);
    assert!(Tls12Psk::new(vec![1], vec![1; 1024]).is_ok());
}

#[test]
fn debug_hides_the_key() {
    let psk = Tls12Psk::new(b"id".to_vec(), vec![0xab; 16]).unwrap();
    let text = alloc::format!("{psk:?}");
    assert!(text.contains("Tls12Psk"));
    assert!(!text.contains("ab, ab") && !text.contains("171"));
}

#[test]
fn server_name_restriction() {
    let open = Tls12Psk::new(b"a".to_vec(), vec![1; 16]).unwrap();
    let bound = Tls12Psk::new(b"b".to_vec(), vec![1; 16])
        .unwrap()
        .with_server_name(dns("example.com"));
    assert_eq!(bound.server_name(), Some(&dns("example.com")));
    let name = ServerName::DnsName(dns("example.com"));
    let other = ServerName::DnsName(dns("example.org"));
    let ip = ServerName::try_from("192.0.2.1").unwrap();
    assert!(open.usable_by_client(&ip) && open.usable_by_server(None));
    assert!(bound.usable_by_client(&name));
    assert!(!bound.usable_by_client(&other) && !bound.usable_by_client(&ip));
    assert!(bound.usable_by_server(Some(&dns("example.com"))));
    assert!(!bound.usable_by_server(Some(&dns("example.org"))));
    assert!(!bound.usable_by_server(None));

    let psks = vec![Arc::new(bound), Arc::new(open)];
    assert_eq!(client_key(&psks, &name).unwrap().identity(), b"b");
    assert_eq!(client_key(&psks, &other).unwrap().identity(), b"a");
    assert!(client_key(&psks[..1], &other).is_none());
}

#[test]
fn vec_resolver_finds_by_identity() {
    let psks: Vec<Arc<Tls12Psk>> = vec![
        Arc::new(Tls12Psk::new(b"one".to_vec(), vec![1; 16]).unwrap()),
        Arc::new(Tls12Psk::new(b"two".to_vec(), vec![2; 16]).unwrap()),
    ];
    assert_eq!(psks.resolve(b"two").unwrap().key(), &[2; 16]);
    assert!(psks.resolve(b"three").is_none());
    assert!(psks.identity_hint().is_none());
}

#[cfg(feature = "native")]
#[test]
fn aes_256_suites_need_192_bit_keys() {
    let short = Tls12Psk::new(b"s".to_vec(), vec![1; 23]).unwrap();
    let long = Tls12Psk::new(b"l".to_vec(), vec![1; 24]).unwrap();
    for suite in crate::crypto::native::TLS12_PSK_CIPHER_SUITES {
        let SupportedCipherSuite::Tls12(suite) = suite else {
            panic!("TLS 1.3 suite in the TLS 1.2 PSK list");
        };
        assert!(suite.psk.is_some() && suite.sign.is_empty());
        let aes_256 = matches!(
            suite.common.suite,
            CipherSuite::TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384
                | CipherSuite::TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384
                | CipherSuite::TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA
                | CipherSuite::TLS_PSK_WITH_AES_256_GCM_SHA384
                | CipherSuite::TLS_PSK_WITH_AES_256_CBC_SHA384
                | CipherSuite::TLS_PSK_WITH_AES_256_CCM
                | CipherSuite::TLS_PSK_WITH_AES_256_CCM_8
        );
        assert_eq!(short.strong_enough_for(suite), !aes_256, "{suite:?}");
        assert!(long.strong_enough_for(suite));
    }
}

/// `CipherSuite::is_tls12_psk`, a list kept by hand, names exactly the
/// suites of the providers' PSK lists (which decides how a server treats a
/// TLS 1.2 PSK client without `signature_algorithms`), and
/// `lacks_forward_secrecy` exactly their `PSK` (not `ECDHE_PSK`) suites.
#[cfg(any(feature = "native", feature = "rustcrypto"))]
#[test]
fn is_tls12_psk_matches_the_provider_lists() {
    let mut lists: Vec<(&[SupportedCipherSuite], &[SupportedCipherSuite], usize)> = Vec::new();
    #[cfg(feature = "native")]
    lists.push((
        crate::crypto::native::TLS12_PSK_CIPHER_SUITES,
        crate::crypto::native::ALL_CIPHER_SUITES,
        18,
    ));
    #[cfg(feature = "rustcrypto")]
    lists.push((
        crate::crypto::rustcrypto::TLS12_PSK_CIPHER_SUITES,
        crate::crypto::rustcrypto::ALL_CIPHER_SUITES,
        6,
    ));
    for (psk, all, len) in lists {
        assert_eq!(psk.len(), len);
        for suite in psk {
            let SupportedCipherSuite::Tls12(tls12) = suite else {
                panic!("TLS 1.3 suite in the TLS 1.2 PSK list");
            };
            let s = suite.suite();
            assert!(s.is_tls12_psk(), "{s:?}");
            let plain = matches!(tls12.psk, Some(crate::tls12::Tls12PskKeyExchange::Psk));
            assert_eq!(s.lacks_forward_secrecy(), plain, "{s:?}");
        }
        for suite in all {
            assert!(!suite.suite().is_tls12_psk(), "{:?}", suite.suite());
            assert!(!suite.suite().lacks_forward_secrecy());
        }
    }
}
