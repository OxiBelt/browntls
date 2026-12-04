use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::enums::HandshakeType;
use crate::msgs::handshake::HandshakeMessagePayload;

fn read_list(bytes: &[u8]) -> Result<CertificateStatusRequestListV2, InvalidMessage> {
    CertificateStatusRequestListV2::read_bytes(bytes)
}

#[test]
fn offer_encodes_ocsp_multi_then_ocsp() {
    let offer = CertificateStatusRequestListV2::offer();
    let bytes = offer.get_encoding();
    assert_eq!(
        bytes,
        [
            0, 14, // certificate_status_req_list
            2, 0, 4, 0, 0, 0, 0, // ocsp_multi, empty OCSPStatusRequest
            1, 0, 4, 0, 0, 0, 0, // ocsp, empty OCSPStatusRequest
        ]
    );
    assert_eq!(read_list(&bytes).unwrap(), offer);
    assert_eq!(
        offer.status_types().collect::<Vec<_>>(),
        [
            CertificateStatusType::OCSPMulti,
            CertificateStatusType::OCSP
        ]
    );
}

#[test]
fn request_with_responders_and_extensions_round_trips() {
    // responder_id_list with two ResponderIDs, then 3 bytes of extensions.
    let request = [0, 9, 0, 2, 0xaa, 0xbb, 0, 3, 1, 2, 3, 0, 3, 0x30, 1, 0];
    let mut bytes = vec![0, 19, 2, 0, 16];
    bytes.extend_from_slice(&request);
    let list = read_list(&bytes).unwrap();
    assert_eq!(list.0[0].request.bytes(), request);
    assert_eq!(list.get_encoding(), bytes);
}

#[test]
fn unknown_status_types_are_skipped_by_their_length() {
    // An unknown type 7 whose request is not an OCSPStatusRequest, then
    // ocsp.
    let bytes = [0, 12, 7, 0, 2, 0xff, 0xff, 1, 0, 4, 0, 0, 0, 0];
    let list = read_list(&bytes).unwrap();
    assert_eq!(
        list.status_types().collect::<Vec<_>>(),
        [
            CertificateStatusType::Unknown(7),
            CertificateStatusType::OCSP
        ]
    );
    assert_eq!(list.get_encoding(), bytes);
    // Only unknown types: well formed, and nothing to answer.
    let list = read_list(&[0, 3, 0, 0, 0]).unwrap();
    assert_eq!(
        list.status_types().collect::<Vec<_>>(),
        [CertificateStatusType::Unknown(0)]
    );
}

#[test]
fn malformed_request_lists_are_refused() {
    let cases: &[(&[u8], InvalidMessage)] = &[
        // Empty certificate_status_req_list (<1..2^16-1>).
        (
            &[0, 0],
            InvalidMessage::IllegalEmptyList("CertificateStatusRequestListV2"),
        ),
        // The list length overruns the body.
        (
            &[0, 8, 2, 0, 4, 0, 0, 0, 0],
            InvalidMessage::MessageTooShort,
        ),
        // request_length overruns the list.
        (&[0, 5, 2, 0, 4, 0, 0], InvalidMessage::MessageTooShort),
        // An item cut inside its request_length.
        (&[0, 2, 2, 0], InvalidMessage::MissingData("u16")),
        // A zero-length ResponderID (<1..2^16-1>).
        (
            &[0, 9, 2, 0, 6, 0, 2, 0, 0, 0, 0],
            InvalidMessage::IllegalEmptyValue,
        ),
        // A ResponderID overrunning responder_id_list.
        (
            &[0, 10, 1, 0, 7, 0, 3, 0, 2, 1, 0, 0],
            InvalidMessage::MessageTooShort,
        ),
        // request_extensions overrunning the request.
        (
            &[0, 7, 1, 0, 4, 0, 0, 0, 1],
            InvalidMessage::MessageTooShort,
        ),
        // Bytes after request_extensions, inside request_length.
        (
            &[0, 8, 1, 0, 5, 0, 0, 0, 0, 9],
            InvalidMessage::TrailingData("OCSPStatusRequest"),
        ),
        // request_length shorter than an OCSPStatusRequest.
        (&[0, 5, 2, 0, 2, 0, 0], InvalidMessage::MissingData("u16")),
    ];
    for (bytes, error) in cases {
        assert_eq!(read_list(bytes), Err(*error), "{bytes:?}");
    }
    // Bytes after the list.
    assert_eq!(
        read_list(&[0, 7, 1, 0, 4, 0, 0, 0, 0, 0]),
        Err(InvalidMessage::TrailingData("read_bytes"))
    );
}

fn read_status(vers: ProtocolVersion, body: &[u8]) -> Result<HandshakePayload<'_>, InvalidMessage> {
    let mut r = Reader::init(body);
    let payload = read_certificate_status(vers, &mut r)?;
    r.expect_empty("CertificateStatus")?;
    Ok(payload)
}

#[test]
fn response_list_round_trips_with_empty_entries() {
    let list = OcspResponseList::new([&b"leaf"[..], &[][..], &b"ca"[..]]);
    let bytes = list.get_encoding();
    assert_eq!(
        bytes,
        [
            2, 0, 0, 15, 0, 0, 4, b'l', b'e', b'a', b'f', 0, 0, 0, 0, 0, 2, b'c', b'a'
        ]
    );
    assert_eq!(list.encoded_len(), bytes.len());
    assert_eq!(
        list.responses().collect::<Vec<_>>(),
        [Some(&b"leaf"[..]), None, Some(&b"ca"[..])]
    );
    assert_eq!(OcspResponseList::read_bytes(&bytes).unwrap(), list);
    let Ok(HandshakePayload::CertificateStatusMulti(read)) =
        read_status(ProtocolVersion::TLSv1_2, &bytes)
    else {
        panic!("not an ocsp_multi CertificateStatus");
    };
    assert_eq!(read.into_owned(), list.clone().into_owned());
    // A list whose only entry is empty is well formed.
    let only_empty = [2, 0, 0, 3, 0, 0, 0];
    let list = OcspResponseList::read_bytes(&only_empty).unwrap();
    assert_eq!(list.responses().collect::<Vec<_>>(), [None]);
}

#[test]
fn malformed_response_lists_are_refused() {
    let cases: &[(&[u8], InvalidMessage)] = &[
        // ocsp_response_list<1..2^24-1> is empty.
        (
            &[2, 0, 0, 0],
            InvalidMessage::IllegalEmptyList("OCSPResponseList"),
        ),
        // The list length overruns the message.
        (&[2, 0, 0, 9, 0, 0, 1, 7], InvalidMessage::MessageTooShort),
        // An entry overruns the list.
        (&[2, 0, 0, 4, 0, 0, 2, 7], InvalidMessage::MessageTooShort),
        // An entry cut inside its length.
        (&[2, 0, 0, 2, 0, 0], InvalidMessage::MissingData("u24")),
        // No list length.
        (&[2, 0], InvalidMessage::MissingData("u24")),
        // No status type.
        (&[], InvalidMessage::MissingData("CertificateStatusType")),
    ];
    for (bytes, error) in cases {
        assert_eq!(
            read_status(ProtocolVersion::TLSv1_2, bytes).map(|_| ()),
            Err(*error),
            "{bytes:?}"
        );
    }
    // Bytes after the list.
    assert_eq!(
        read_status(ProtocolVersion::TLSv1_2, &[2, 0, 0, 3, 0, 0, 0, 9]).map(|_| ()),
        Err(InvalidMessage::TrailingData("CertificateStatus"))
    );
    // Only the ocsp_multi type reads as a list.
    assert_eq!(
        OcspResponseList::read_bytes(&[1, 0, 0, 3, 0, 0, 0]),
        Err(InvalidMessage::InvalidCertificateStatusType)
    );
}

#[test]
fn status_types_by_version() {
    // ocsp reads as before in every version.
    for vers in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        assert!(matches!(
            read_status(vers, &[1, 0, 0, 1, 7]),
            Ok(HandshakePayload::CertificateStatus(_))
        ));
        // Unknown types stay errors.
        assert_eq!(
            read_status(vers, &[3, 0, 0, 0]).map(|_| ()),
            Err(InvalidMessage::InvalidCertificateStatusType)
        );
    }
    // TLS 1.3 has no ocsp_multi.
    assert_eq!(
        read_status(ProtocolVersion::TLSv1_3, &[2, 0, 0, 3, 0, 0, 0]).map(|_| ()),
        Err(InvalidMessage::InvalidCertificateStatusType)
    );
}

#[test]
fn whole_message_round_trips_in_tls12() {
    let list = OcspResponseList::new([&b"ee"[..], &b"ca"[..]]);
    let message = HandshakeMessagePayload(HandshakePayload::CertificateStatusMulti(list));
    let bytes = message.get_encoding();
    assert_eq!(&bytes[..4], [22, 0, 0, 14]);
    let read =
        HandshakeMessagePayload::read_version(&mut Reader::init(&bytes), ProtocolVersion::TLSv1_2)
            .unwrap();
    assert_eq!(read.0.handshake_type(), HandshakeType::CertificateStatus);
    assert_eq!(read.get_encoding(), bytes);
    let owned = read.0.into_owned();
    assert!(matches!(owned, HandshakePayload::CertificateStatusMulti(_)));
}
