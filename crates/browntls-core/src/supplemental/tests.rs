use alloc::vec;
use alloc::vec::Vec;

use super::MAX_SUPPLEMENTAL_DATA_ENTRIES;
use super::codec::{SupplementalData, SupplementalDataEntry, SupplementalDataType};
use super::handshake::{Expected, SupplementalState, receive};
use crate::enums::{AlertDescription, HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};

/// The fictitious example of RFC 5878 §3.2: one 5-octet SAML assertion.
const RFC5878_EXAMPLE: [u8; 21] = [
    0x17, 0x00, 0x00, 0x11, // Handshake: supplemental_data, length 17
    0x00, 0x00, 0x0e, // supp_data length 14
    0x40, 0x02, // supp_data_type authz_data (16386)
    0x00, 0x0a, // supp_data_length 10
    0x00, 0x08, // authz_data_list length 8
    0x01, // saml_assertion
    0x00, 0x05, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
];

#[test]
fn rfc5878_example_frames() {
    let mut r = Reader::init(&RFC5878_EXAMPLE);
    let message = HandshakeMessagePayload::read_version(&mut r, ProtocolVersion::TLSv1_2).unwrap();
    let HandshakePayload::SupplementalData(body) = &message.0 else {
        panic!("not SupplementalData: {message:?}");
    };
    assert_eq!(message.0.handshake_type(), HandshakeType::SupplementalData);
    let data = SupplementalData::read_bytes(body.bytes()).unwrap();
    assert_eq!(
        data,
        SupplementalData(vec![SupplementalDataEntry {
            typ: SupplementalDataType::AuthzData,
            data: vec![0x00, 0x08, 0x01, 0x00, 0x05, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa],
        }])
    );
    // Encoding gives the same bytes back.
    let mut again = Vec::new();
    message.encode(&mut again);
    assert_eq!(again, RFC5878_EXAMPLE);
    assert_eq!(data.get_encoding(), RFC5878_EXAMPLE[4..]);
}

#[test]
fn tls13_leaves_the_type_unknown() {
    let mut r = Reader::init(&RFC5878_EXAMPLE);
    let message = HandshakeMessagePayload::read_version(&mut r, ProtocolVersion::TLSv1_3).unwrap();
    assert!(matches!(
        message.0,
        HandshakePayload::Unknown((HandshakeType::SupplementalData, _))
    ));
}

#[test]
fn malformed_messages_are_refused() {
    let cases: &[(&[u8], InvalidMessage)] = &[
        // Empty list (RFC 4680 §2: `supp_data<1..2^24-1>`).
        (
            &[0, 0, 0],
            InvalidMessage::IllegalEmptyList("SupplementalData"),
        ),
        // Truncated length.
        (&[0, 0], InvalidMessage::MissingData("u24")),
        // List longer than the body.
        (&[0, 0, 5, 0, 0, 0], InvalidMessage::MessageTooShort),
        // Entry longer than the list.
        (&[0, 0, 4, 0, 0, 0, 1], InvalidMessage::MessageTooShort),
        // Truncated entry header.
        (&[0, 0, 3, 0, 0, 0], InvalidMessage::MissingData("u16")),
        // Trailing bytes after the list.
        (
            &[0, 0, 4, 0, 0, 0, 0, 9],
            InvalidMessage::TrailingData("read_bytes"),
        ),
        // A list longer than any handshake message.
        (&[1, 0, 0], InvalidMessage::MessageTooLarge),
    ];
    for (bytes, err) in cases {
        assert_eq!(
            SupplementalData::read_bytes(bytes).as_ref(),
            Err(err),
            "{bytes:?}"
        );
    }
}

#[test]
fn entry_count_is_bounded() {
    let entry = SupplementalDataEntry {
        typ: SupplementalDataType::Unknown(7),
        data: Vec::new(),
    };
    let at_limit = SupplementalData(vec![entry.clone(); MAX_SUPPLEMENTAL_DATA_ENTRIES]);
    let encoded = at_limit.get_encoding();
    assert_eq!(SupplementalData::read_bytes(&encoded).unwrap(), at_limit);
    let over = SupplementalData(vec![entry; MAX_SUPPLEMENTAL_DATA_ENTRIES + 1]);
    assert_eq!(
        SupplementalData::read_bytes(&over.get_encoding()),
        Err(InvalidMessage::MessageTooLarge)
    );
}

fn entry(typ: u16, data: &[u8]) -> SupplementalDataEntry {
    SupplementalDataEntry {
        typ: SupplementalDataType::from(typ),
        data: data.to_vec(),
    }
}

fn alert_of(result: Result<(), (AlertDescription, Error)>) -> Option<AlertDescription> {
    result.err().map(|(alert, _)| alert)
}

#[test]
fn nothing_expected_refuses_every_entry() {
    let body = SupplementalData(vec![entry(0, &[1])]).get_encoding();
    let mut state = SupplementalState::default();
    assert_eq!(
        receive(&mut state, &[], &body).unwrap_err().1,
        Error::PeerMisbehaved(PeerMisbehaved::UnnegotiatedSupplementalDataType)
    );
    // An unknown type is just as unnegotiated.
    let body = SupplementalData(vec![entry(0x1234, &[])]).get_encoding();
    let expected = [Expected {
        typ: SupplementalDataType::UserMappingData,
        required: false,
    }];
    assert_eq!(
        alert_of(receive(&mut state, &expected, &body)),
        Some(AlertDescription::UnexpectedMessage)
    );
}

#[test]
fn malformed_body_is_decode_error() {
    let mut state = SupplementalState::default();
    for body in [&[][..], &[0, 0, 0], &[0, 0, 1, 0]] {
        assert_eq!(
            alert_of(receive(&mut state, &[], body)),
            Some(AlertDescription::DecodeError),
            "{body:?}"
        );
    }
}

#[test]
fn state_defaults_allow_resumption() {
    let state = SupplementalState::default();
    assert!(state.allows_resumption());
    assert!(state.expected.is_empty());
    let negotiated = SupplementalState {
        negotiated: true,
        ..Default::default()
    };
    assert!(!negotiated.allows_resumption());
}

mod user_mapping {
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::error::InvalidMessage;
    use crate::msgs::codec::Codec;
    use crate::msgs::enums::ExtensionType;
    use crate::msgs::handshake::{ClientExtensions, ServerExtensions};
    use crate::supplemental::user_mapping::{
        MAX_USER_MAPPING_DATA, ReceiveError, UserMappingType, encode_list, read_list,
        read_type_list, type_list,
    };
    use crate::supplemental::{
        MAX_DOMAIN_NAME_LEN, MAX_USER_PRINCIPAL_NAME_LEN, SupplementalDataError, UpnDomainHint,
    };

    /// `UserMappingDataList` with one `upn_domain_hint` of
    /// "alice@example.com" and "example.com" (RFC 4681 §3, §6).
    const BOTH: &[u8] = b"\x00\x23\x40\x00\x20\
        \x00\x11alice@example.com\
        \x00\x0bexample.com";

    /// The same with the user principal name alone.
    const UPN_ONLY: &[u8] = b"\x00\x18\x40\x00\x15\
        \x00\x11alice@example.com\
        \x00\x00";

    #[allow(clippy::unwrap_used)]
    fn hint(upn: Option<&str>, domain: Option<&str>) -> UpnDomainHint {
        UpnDomainHint::new(upn, domain).unwrap()
    }

    #[test]
    fn debug_hides_the_names() {
        let text = alloc::format!("{:?}", hint(Some("alice@corp.example"), None));
        assert!(!text.contains("alice") && !text.contains("corp"), "{text}");
        assert!(text.contains("user_principal_name_len: Some(18)"), "{text}");
        assert!(text.contains("domain_name_len: None"), "{text}");
    }

    fn entry(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![typ];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn list(entries: &[Vec<u8>]) -> Vec<u8> {
        let inner = entries.concat();
        let mut out = (inner.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&inner);
        out
    }

    fn upn_body(upn: &[u8], domain: &[u8]) -> Vec<u8> {
        let mut out = (upn.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(upn);
        out.extend_from_slice(&(domain.len() as u16).to_be_bytes());
        out.extend_from_slice(domain);
        out
    }

    #[test]
    fn vectors_round_trip() {
        let both = hint(Some("alice@example.com"), Some("example.com"));
        assert_eq!(encode_list(&both), BOTH);
        assert_eq!(read_list(BOTH), Ok(Some(both)));
        let upn = hint(Some("alice@example.com"), None);
        assert_eq!(encode_list(&upn), UPN_ONLY);
        assert_eq!(read_list(UPN_ONLY), Ok(Some(upn.clone())));
        assert_eq!(upn.user_principal_name(), Some("alice@example.com"));
        assert_eq!(upn.domain_name(), None);
        let domain = hint(None, Some("corp.example"));
        let back = read_list(&encode_list(&domain)).unwrap().unwrap();
        assert_eq!(back.domain_name(), Some("corp.example"));
        assert_eq!(back.user_principal_name(), None);
    }

    #[test]
    fn hint_construction_is_checked() {
        use SupplementalDataError::*;
        let long_label = "a".repeat(64);
        let long_upn = alloc::format!("{}@example.com", "u".repeat(MAX_USER_PRINCIPAL_NAME_LEN));
        let long_domain = ["abcdefghi"; 26].join(".");
        assert!(long_domain.len() > MAX_DOMAIN_NAME_LEN);
        let cases: &[(Option<&str>, Option<&str>, SupplementalDataError)] = &[
            (None, None, EmptyUpnDomainHint),
            (Some(""), None, InvalidUserPrincipalName),
            (Some("alice"), None, InvalidUserPrincipalName),
            (Some("@example.com"), None, InvalidUserPrincipalName),
            // Split at the first `@`, the domain part holds the second.
            (Some("a@b@example.com"), None, InvalidUserPrincipalName),
            (Some("alice@"), None, InvalidUserPrincipalName),
            (Some(&long_upn), None, InvalidUserPrincipalName),
            (None, Some(""), InvalidDomainName),
            (None, Some("-example.com"), InvalidDomainName),
            (None, Some("example-.com"), InvalidDomainName),
            (None, Some("example..com"), InvalidDomainName),
            (None, Some("example.com."), InvalidDomainName),
            (None, Some("exa_mple.com"), InvalidDomainName),
            (None, Some("bücher.example"), InvalidDomainName),
            (None, Some(&long_label), InvalidDomainName),
            (None, Some(&long_domain), InvalidDomainName),
        ];
        for (upn, domain, err) in cases {
            assert_eq!(
                UpnDomainHint::new(*upn, *domain),
                Err(*err),
                "{upn:?} {domain:?}"
            );
        }
        // Unicode user parts, hyphens inside labels, digits, one label.
        for (upn, domain) in [
            (Some("jörg.müller@corp-1.example"), None),
            (Some("x@localhost"), Some("9lives.example")),
            (None, Some(&*"a".repeat(63))),
        ] {
            assert!(
                UpnDomainHint::new(upn, domain).is_ok(),
                "{upn:?} {domain:?}"
            );
        }
    }

    #[test]
    fn malformed_lists_are_refused() {
        let illegal = |err| Err(ReceiveError::Illegal(err));
        let decode = |err| Err(ReceiveError::Decode(err));
        let good = entry(0x40, &upn_body(b"a@b.example", b""));
        type Case = (Vec<u8>, Result<Option<UpnDomainHint>, ReceiveError>);
        let cases: Vec<Case> = vec![
            (
                vec![0, 0],
                decode(InvalidMessage::IllegalEmptyList("UserMappingDataList")),
            ),
            (vec![0, 5, 0x40], decode(InvalidMessage::MessageTooShort)),
            (
                [list(core::slice::from_ref(&good)), vec![0]].concat(),
                decode(InvalidMessage::TrailingData("UserMappingDataList")),
            ),
            (
                list(&[vec![0x40, 0, 1]]),
                decode(InvalidMessage::MessageTooShort),
            ),
            (
                list(&[vec![0x40, 0]]),
                decode(InvalidMessage::MissingData("u16")),
            ),
            (
                list(&[entry(0x40, &[0, 0])]),
                decode(InvalidMessage::MissingData("u16")),
            ),
            (
                list(&[entry(0x40, &[0, 0, 0, 0, 9])]),
                decode(InvalidMessage::TrailingData("UpnDomainHint")),
            ),
            (
                list(&[entry(0x40, &upn_body(b"", b""))]),
                illegal(SupplementalDataError::EmptyUpnDomainHint),
            ),
            (
                list(&[entry(0x40, &upn_body(b"\xff@b.example", b""))]),
                illegal(SupplementalDataError::InvalidUserPrincipalName),
            ),
            (
                list(&[entry(0x40, &upn_body(b"alice", b""))]),
                illegal(SupplementalDataError::InvalidUserPrincipalName),
            ),
            (
                list(&[entry(0x40, &upn_body(b"", b"bad_name"))]),
                illegal(SupplementalDataError::InvalidDomainName),
            ),
            (
                list(&[entry(0x40, &upn_body(b"", b"\xc3"))]),
                illegal(SupplementalDataError::InvalidDomainName),
            ),
            (
                list(&[good.clone(), good.clone()]),
                illegal(SupplementalDataError::DuplicateUpnDomainHint),
            ),
            (
                list(&vec![entry(0x41, &[]); MAX_USER_MAPPING_DATA + 1]),
                decode(InvalidMessage::MessageTooLarge),
            ),
        ];
        for (bytes, want) in cases {
            assert_eq!(read_list(&bytes), want, "{bytes:02x?}");
        }
    }

    #[test]
    fn other_hint_types_are_skipped() {
        let upn = upn_body(b"a@b.example", b"");
        let bytes = list(&[entry(0x41, b"opaque"), entry(0x40, &upn), entry(0xff, &[])]);
        assert_eq!(
            read_list(&bytes).unwrap().unwrap().user_principal_name(),
            Some("a@b.example")
        );
        let only_other = list(&vec![entry(0x41, &[1, 2, 3]); MAX_USER_MAPPING_DATA]);
        assert_eq!(read_list(&only_other), Ok(None));
    }

    #[test]
    fn type_lists() {
        assert_eq!(type_list(), [1, 0x40]);
        let offered = Some(&[UserMappingType::UpnDomainHint][..]);
        assert_eq!(read_type_list(&[1, 0x40], offered), Ok(true));
        assert_eq!(read_type_list(&[2, 0x40, 0x40], offered), Ok(true));
        assert_eq!(
            read_type_list(&[1, 0x41], offered),
            Err(ReceiveError::Illegal(
                SupplementalDataError::UnofferedUserMappingType
            ))
        );
        assert_eq!(read_type_list(&[1, 0x41], None), Ok(false));
        assert_eq!(read_type_list(&[2, 0x41, 0x40], None), Ok(true));
        assert_eq!(
            read_type_list(&[0], None),
            Err(ReceiveError::Decode(InvalidMessage::IllegalEmptyList(
                "UserMappingTypeList"
            )))
        );
        assert_eq!(
            read_type_list(&[1, 0x40, 0], None),
            Err(ReceiveError::Decode(InvalidMessage::TrailingData(
                "UserMappingTypeList"
            )))
        );
        assert_eq!(
            read_type_list(&[], None),
            Err(ReceiveError::Decode(InvalidMessage::MissingData("u8")))
        );
    }

    #[test]
    fn hello_extensions_keep_the_body() {
        let mut client = ClientExtensions::default();
        client.supplemental.user_mapping = Some(type_list());
        let encoded = client.get_encoding();
        assert_eq!(encoded, [0, 6, 0, 6, 0, 2, 1, 0x40]);
        let back = ClientExtensions::read_bytes(&encoded).unwrap();
        assert_eq!(back, client);
        assert_eq!(back.present_types(), [ExtensionType::UserMapping]);
        // Kept as received, malformed or not: only a peer that takes part
        // decodes it.
        let odd = [0, 5, 0, 6, 0, 1, 7];
        let back = ServerExtensions::read_bytes(&odd).unwrap();
        assert_eq!(back.supplemental.user_mapping, Some(vec![7]));
        assert_eq!(back.present_types(), [ExtensionType::UserMapping]);
        assert!(back.unknown.is_empty());
        assert_eq!(back.get_encoding(), odd);
    }
}
