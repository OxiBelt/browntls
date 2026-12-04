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
