use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::enums::AlertDescription;
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::msgs::codec::Codec;
use crate::supplemental::codec::{SupplementalData, SupplementalDataEntry, SupplementalDataType};
use crate::supplemental::handshake::{Expected, SupplementalState, receive};

use AuthzDataFormat::{SamlAssertion, SamlAssertionUrl, X509AttrCert, X509AttrCertUrl};
use SupplementalDataError as E;

const SHA256: [u8; 32] = [0x5a; 32];

#[allow(clippy::unwrap_used)]
fn saml(bytes: &[u8]) -> AuthorizationData {
    AuthorizationData::saml_assertion(bytes).unwrap()
}

#[allow(clippy::unwrap_used)]
fn ac_url(url: &str) -> AuthorizationData {
    AuthorizationData::x509_attr_cert_url(url, HashAlgorithm::SHA256, &SHA256).unwrap()
}

/// An `AuthorizationData` of the given encoded entries.
fn data_of(entries: &[&[u8]]) -> Vec<u8> {
    let list = entries.concat();
    let mut out = (list.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&list);
    out
}

/// A `URLandHash` entry.
fn url_entry(format: u8, url: &[u8], alg: u8, hash: &[u8]) -> Vec<u8> {
    let mut out = vec![format];
    out.extend_from_slice(&(url.len() as u16).to_be_bytes());
    out.extend_from_slice(url);
    out.push(alg);
    out.extend_from_slice(hash);
    out
}

#[test]
fn objects_are_built_and_reported() {
    let ac = AuthorizationData::x509_attr_cert(&[0x30, 0x00]).unwrap();
    assert_eq!(ac.format(), X509AttrCert);
    assert_eq!(ac.object(), Some(&[0x30, 0x00][..]));
    assert_eq!((ac.url(), ac.hash()), (None, None));
    assert_eq!(saml(b"<a/>").format(), SamlAssertion);
    assert_eq!(
        AuthorizationData::saml_assertion(b""),
        Err(E::EmptyAuthorizationData)
    );
    assert_eq!(
        AuthorizationData::x509_attr_cert(&vec![1; MAX_AUTHORIZATION_DATA_LEN + 1]),
        Err(E::AuthorizationDataTooLarge)
    );
}

#[test]
fn debug_hides_objects() {
    let text = alloc::format!("{:?}", saml(b"secret-assertion"));
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("object_len: 16"), "{text}");
    let text = alloc::format!("{:?}", ac_url("http://user:pw@a/?sig=x"));
    assert!(!text.contains("pw") && !text.contains("sig"), "{text}");
    assert!(
        text.contains("url_len: 23") && text.contains("SHA256"),
        "{text}"
    );
}

#[test]
fn urls_are_checked() {
    let url = ac_url("http://ac.example/a");
    assert_eq!(url.format(), X509AttrCertUrl);
    assert_eq!(url.url(), Some("http://ac.example/a"));
    assert_eq!(url.hash(), Some((HashAlgorithm::SHA256, &SHA256[..])));
    assert_eq!(url.object(), None);
    let make = |url: &str, alg, hash: &[u8]| AuthorizationData::saml_assertion_url(url, alg, hash);
    for (alg, len) in [
        (HashAlgorithm::SHA224, 28),
        (HashAlgorithm::SHA384, 48),
        (HashAlgorithm::SHA512, 64),
    ] {
        let ok = make("http://a/", alg, &vec![0; len]).unwrap();
        assert_eq!(ok.format(), SamlAssertionUrl);
        assert_eq!(
            make("http://a/", alg, &vec![0; len - 1]),
            Err(E::InvalidAuthzHashLength)
        );
    }
    // RFC 9155 reasoning: MD5 and SHA-1 are never sent.
    assert_eq!(
        make("http://a/", HashAlgorithm::MD5, &[0; 16]),
        Err(E::WeakAuthzHash)
    );
    assert_eq!(
        make("http://a/", HashAlgorithm::SHA1, &[0; 20]),
        Err(E::WeakAuthzHash)
    );
    for alg in [HashAlgorithm::NONE, HashAlgorithm::from(7)] {
        assert_eq!(make("http://a/", alg, &[]), Err(E::UnsupportedAuthzHash));
    }
    for bad in ["", "http://a/ b", "http://\u{e9}/", "http://a/\n"] {
        assert_eq!(
            make(bad, HashAlgorithm::SHA256, &SHA256),
            Err(E::InvalidAuthzUrl),
            "{bad:?}"
        );
    }
    let long = "h".repeat(MAX_AUTHORIZATION_DATA_LEN + 1);
    assert_eq!(
        make(&long, HashAlgorithm::SHA256, &SHA256),
        Err(E::AuthorizationDataTooLarge)
    );
}

#[test]
fn configs_are_bounded() {
    let config = AuthzConfig::new(
        vec![ac_url("http://a/"), saml(b"x"), ac_url("http://b/")],
        &[SamlAssertion, X509AttrCert, SamlAssertion],
    )
    .unwrap();
    assert_eq!(config.accept(), [SamlAssertion, X509AttrCert]);
    assert_eq!(config.provide().len(), 3);
    assert_eq!(config.provided_formats(), [X509AttrCertUrl, SamlAssertion]);
    assert_eq!(AuthzConfig::default().provided_formats(), []);
    assert_eq!(
        AuthzConfig::new(vec![saml(b"x"); MAX_AUTHORIZATION_DATA_ENTRIES + 1], &[]),
        Err(E::AuthorizationDataTooLarge)
    );
    AuthzConfig::new(vec![saml(b"x"); MAX_AUTHORIZATION_DATA_ENTRIES], &[]).unwrap();
    let big = saml(&vec![1; MAX_AUTHORIZATION_DATA_LEN / 2]);
    assert_eq!(
        AuthzConfig::new(vec![big.clone(), big], &[]),
        Err(E::AuthorizationDataTooLarge)
    );
    // Received data may carry SHA-1; it is still never sent.
    let received = read_data(
        &data_of(&[&url_entry(2, b"http://a/", 2, &[0; 20])]),
        &[X509AttrCertUrl],
    )
    .unwrap();
    assert_eq!(
        received[0].hash(),
        Some((HashAlgorithm::SHA1, &[0; 20][..]))
    );
    assert_eq!(AuthzConfig::new(received, &[]), Err(E::WeakAuthzHash));
}

#[test]
fn format_lists() {
    assert_eq!(
        encode_format_list(&[SamlAssertion, X509AttrCertUrl]),
        [2, 1, 2]
    );
    assert_eq!(read_format_list(&[3, 0, 9, 0]), Ok(vec![0, 9, 0]));
    for (bad, err) in [
        (
            &[0][..],
            InvalidMessage::IllegalEmptyList("AuthzDataFormats"),
        ),
        (&[2, 0], InvalidMessage::MessageTooShort),
        (&[1, 0, 1], InvalidMessage::TrailingData("AuthzDataFormats")),
        (&[], InvalidMessage::MissingData("u8")),
    ] {
        assert_eq!(read_format_list(bad), Err(err), "{bad:?}");
    }
    // The server keeps the client's order, drops the unknown and the
    // unacceptable, and each format once.
    assert_eq!(
        select_formats(&[3, 9, 1, 0, 3], &[X509AttrCert, SamlAssertionUrl]),
        [SamlAssertionUrl, X509AttrCert]
    );
    assert_eq!(select_formats(&[1], &[X509AttrCert]), []);
    // The client refuses an answer beyond its offer.
    assert_eq!(
        read_answer(&[2, 1, 1], &[SamlAssertion]),
        Ok(vec![SamlAssertion])
    );
    for bad in [&[1, 0][..], &[1, 200]] {
        assert_eq!(
            read_answer(bad, &[SamlAssertion]),
            Err(AuthzReceiveError::Illegal(E::UnofferedAuthzDataFormat))
        );
    }
    assert!(matches!(
        read_answer(&[0], &[SamlAssertion]),
        Err(AuthzReceiveError::Decode(_))
    ));
}

#[test]
fn rfc5878_example_data() {
    // RFC 5878 §3.2: one 5-octet SAML assertion.
    let wire = [0x00, 0x08, 0x01, 0x00, 0x05, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa];
    let config = AuthzConfig::new(vec![saml(&[0xaa; 5])], &[]).unwrap();
    assert_eq!(encode_data(&config, &[SamlAssertion]).unwrap(), wire);
    assert_eq!(encode_data(&config, &[X509AttrCert]), None);
    assert_eq!(
        read_data(&wire, &[SamlAssertion]),
        Ok(vec![saml(&[0xaa; 5])])
    );
}

#[test]
fn data_round_trips_by_format() {
    let all = vec![
        AuthorizationData::x509_attr_cert(&[0x30, 0x03, 1, 2, 3]).unwrap(),
        ac_url("http://ac.example/x"),
        saml(b"<Assertion/>"),
        AuthorizationData::saml_assertion_url("https://s/y", HashAlgorithm::SHA512, &[7; 64])
            .unwrap(),
        saml(b"<Second/>"),
    ];
    let config = AuthzConfig::new(all.clone(), &[]).unwrap();
    let encoded = encode_data(&config, &AuthzDataFormat::ALL).unwrap();
    assert_eq!(read_data(&encoded, &AuthzDataFormat::ALL), Ok(all.clone()));
    // Only the agreed formats go out, in order.
    let some = encode_data(&config, &[SamlAssertion]).unwrap();
    assert_eq!(
        read_data(&some, &[SamlAssertion]),
        Ok(vec![all[2].clone(), all[4].clone()])
    );
    // Data of a format not agreed on is refused by its code.
    assert_eq!(
        read_data(&encoded, &[X509AttrCert]),
        Err(AuthzReceiveError::Unnegotiated(2))
    );
}

#[test]
fn malformed_data_is_refused() {
    let illegal = |e| Err(AuthzReceiveError::Illegal(e));
    let decode = |e| Err(AuthzReceiveError::Decode(e));
    let all = &AuthzDataFormat::ALL;
    let sha256 = |url: &[u8]| url_entry(3, url, 4, &SHA256);
    type Case = (Vec<u8>, Result<Vec<AuthorizationData>, AuthzReceiveError>);
    let cases: Vec<Case> = vec![
        (
            vec![0, 0],
            decode(InvalidMessage::IllegalEmptyList("AuthorizationData")),
        ),
        (vec![0, 3, 1], decode(InvalidMessage::MessageTooShort)),
        (
            [data_of(&[&[1, 0, 1, 9]]), vec![0]].concat(),
            decode(InvalidMessage::TrailingData("AuthorizationData")),
        ),
        (
            data_of(&[&[1, 0, 2, 9]]),
            decode(InvalidMessage::MessageTooShort),
        ),
        (data_of(&[&[1, 0, 0]]), illegal(E::EmptyAuthorizationData)),
        (
            data_of(&[&[200, 0, 1, 9]]),
            Err(AuthzReceiveError::Unnegotiated(200)),
        ),
        (
            data_of(&[&url_entry(3, b"http://a/", 0, &[])]),
            illegal(E::UnsupportedAuthzHash),
        ),
        (
            data_of(&[&url_entry(3, b"http://a/", 9, &[0; 32])]),
            illegal(E::UnsupportedAuthzHash),
        ),
        (
            data_of(&[&url_entry(3, b"http://a/", 4, &[0; 31])]),
            decode(InvalidMessage::MissingData("URLandHash")),
        ),
        (data_of(&[&sha256(b"")]), illegal(E::InvalidAuthzUrl)),
        (
            data_of(&[&sha256(b"http://a/\xc3\xa9")]),
            illegal(E::InvalidAuthzUrl),
        ),
        (
            data_of(&[&sha256(b"http://a/ b")]),
            illegal(E::InvalidAuthzUrl),
        ),
        (
            data_of(&[&[1u8, 0, 1, 9][..]; MAX_AUTHORIZATION_DATA_ENTRIES + 1]),
            decode(InvalidMessage::MessageTooLarge),
        ),
    ];
    for (bytes, want) in cases {
        assert_eq!(read_data(&bytes, all), want, "{bytes:02x?}");
    }
    // MD5 is accepted from a peer (RFC 5878 §3.3), as is the most entries.
    assert!(read_data(&data_of(&[&url_entry(2, b"u", 1, &[0; 16])]), all).is_ok());
    let most = read_data(
        &data_of(&[&[1u8, 0, 1, 9][..]; MAX_AUTHORIZATION_DATA_ENTRIES]),
        all,
    );
    assert_eq!(most.map(|d| d.len()), Ok(MAX_AUTHORIZATION_DATA_ENTRIES));
}

fn authz_expected(required: bool) -> [Expected; 1] {
    [Expected {
        typ: SupplementalDataType::AuthzData,
        required,
    }]
}

fn message(entries: Vec<SupplementalDataEntry>) -> Vec<u8> {
    SupplementalData(entries).get_encoding()
}

#[test]
fn received_data_takes_the_rfc_alerts() {
    let entry = |data: Vec<u8>| SupplementalDataEntry {
        typ: SupplementalDataType::AuthzData,
        data,
    };
    let state = |formats: &[AuthzDataFormat]| {
        let mut state = SupplementalState::default();
        state.authz.receive = formats.to_vec();
        state
    };
    let ok = data_of(&[&[1, 0, 1, 9]]);
    let mut good = state(&[SamlAssertion]);
    receive(
        &mut good,
        &authz_expected(true),
        &message(vec![entry(ok.clone())]),
    )
    .unwrap();
    assert_eq!(good.authz.received, [saml(&[9])]);
    // RFC 5878 §4: a format not agreed on, an unparseable
    // AuthorizationData, and none at all when it was agreed on.
    for (formats, data, alert, err) in [
        (
            &[X509AttrCert][..],
            ok.clone(),
            AlertDescription::UnsupportedCertificate,
            PeerMisbehaved::UnnegotiatedAuthzDataFormat,
        ),
        (
            &[SamlAssertion],
            vec![0, 0],
            AlertDescription::CertificateUnknown,
            PeerMisbehaved::InvalidAuthorizationData,
        ),
        (
            &[SamlAssertion],
            data_of(&[&[1, 0, 0]]),
            AlertDescription::CertificateUnknown,
            PeerMisbehaved::InvalidAuthorizationData,
        ),
    ] {
        let failure = receive(
            &mut state(formats),
            &authz_expected(true),
            &message(vec![entry(data)]),
        );
        assert_eq!(failure, Err((alert, Error::PeerMisbehaved(err))));
    }
    // A message that carries other data only.
    let user_mapping = SupplementalDataEntry {
        typ: SupplementalDataType::UserMappingData,
        data: crate::supplemental::user_mapping::encode_list(
            &crate::supplemental::UpnDomainHint::new(None, Some("a.example")).unwrap(),
        ),
    };
    let expected = [
        authz_expected(true)[0],
        Expected {
            typ: SupplementalDataType::UserMappingData,
            required: false,
        },
    ];
    assert_eq!(
        receive(
            &mut state(&[SamlAssertion]),
            &expected,
            &message(vec![user_mapping])
        ),
        Err((
            AlertDescription::BadCertificate,
            Error::PeerMisbehaved(PeerMisbehaved::MissingAuthorizationData)
        ))
    );
}
