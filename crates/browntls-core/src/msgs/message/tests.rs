//! Tests of the record and message types.

use super::*;

#[test]
fn chunks() {
    let data: [&[u8]; 3] = [&[1, 2], &[3], &[4, 5, 6]];
    let chunks = OutboundChunks::new(&data);
    assert_eq!(chunks.len(), 6);
    assert_eq!(chunks.to_vec(), [1, 2, 3, 4, 5, 6]);
    let (a, b) = chunks.split_at(3);
    assert_eq!(a.to_vec(), [1, 2, 3]);
    assert_eq!(b.to_vec(), [4, 5, 6]);
    let (c, d) = b.split_at(1);
    assert_eq!(c.to_vec(), [4]);
    assert_eq!(d.to_vec(), [5, 6]);
    assert!(OutboundChunks::new(&[]).is_empty());
    let (e, f) = OutboundChunks::Single(&[1, 2]).split_at(5);
    assert_eq!(e.len(), 2);
    assert!(f.is_empty());
}

#[test]
fn chunks_copy_to_slice() {
    let data: [&[u8]; 4] = [&[1, 2], &[], &[3], &[4, 5, 6]];
    let window = OutboundChunks::Multiple {
        chunks: &data,
        start: 1,
        end: 5,
    };
    let mut out = [0xaa; 6];
    assert_eq!(window.copy_to_slice(&mut out), Some(()));
    assert_eq!(out, [2, 3, 4, 5, 0xaa, 0xaa]);
    assert_eq!(window.copy_to_slice(&mut out[..3]), None);
    let mut out = [0u8; 2];
    assert_eq!(
        OutboundChunks::Single(&[7, 8]).copy_to_slice(&mut out),
        Some(())
    );
    assert_eq!(out, [7, 8]);
    // `end` past the data.
    let short = OutboundChunks::Multiple {
        chunks: &data,
        start: 0,
        end: 9,
    };
    assert_eq!(short.copy_to_slice(&mut [0u8; 9]), None);
}

#[test]
fn record_encoding() {
    let plain = PlainMessage {
        typ: ContentType::Alert,
        version: ProtocolVersion::TLSv1_2,
        payload: Payload::new(alloc::vec![1, 0]),
    };
    let bytes = plain.into_unencrypted_opaque().encode();
    assert_eq!(bytes, [0x15, 3, 3, 0, 2, 1, 0]);
    let hdr = RecordHeader::read(&bytes).unwrap();
    assert_eq!(hdr.typ, ContentType::Alert);
    assert_eq!(hdr.len, 2);
}

#[test]
fn header_validation() {
    assert_eq!(
        RecordHeader::read(&[0x16, 3]).unwrap_err(),
        MessageError::TooShortForHeader
    );
    assert_eq!(
        RecordHeader::read(&[0x99, 3, 3, 0, 1]).unwrap_err(),
        MessageError::InvalidContentType
    );
    assert_eq!(
        RecordHeader::read(&[0x16, 2, 0, 0, 1]).unwrap_err(),
        MessageError::UnknownProtocolVersion
    );
    assert_eq!(
        RecordHeader::read(&[0x16, 3, 3, 0x48, 1]).unwrap_err(),
        MessageError::MessageTooLarge
    );
    assert_eq!(
        RecordHeader::read(&[0x16, 3, 3, 0, 0]).unwrap_err(),
        MessageError::InvalidEmptyPayload
    );
    assert!(RecordHeader::read(&[0x17, 3, 3, 0, 0]).is_ok());
    assert!(RecordHeader::read(&[0x16, 3, 1, 0, 1]).is_ok());
}

#[test]
fn tls13_unpadding() {
    let mut body = [1u8, 2, 3, 0x16, 0, 0];
    let m = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut body,
    );
    let plain = m.into_tls13_unpadded_message().unwrap();
    assert_eq!(plain.typ, ContentType::Handshake);
    assert_eq!(plain.payload, [1, 2, 3]);

    let mut all_zero = [0u8; 4];
    let m = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut all_zero,
    );
    assert!(m.into_tls13_unpadded_message().is_err());

    let mut empty_handshake = [0x16u8];
    let m = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut empty_handshake,
    );
    assert!(m.into_tls13_unpadded_message().is_err());

    let mut empty_app = [0x17u8, 0, 0];
    let m = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut empty_app,
    );
    let plain = m.into_tls13_unpadded_message().unwrap();
    assert!(plain.payload.is_empty());

    let mut unknown = [1u8, 0x99];
    let m = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut unknown,
    );
    assert_eq!(
        m.into_tls13_unpadded_message().unwrap_err(),
        Error::InvalidMessage(InvalidMessage::InvalidContentType)
    );
}

#[test]
fn message_payload_parsing() {
    let alert =
        MessagePayload::new(ContentType::Alert, ProtocolVersion::TLSv1_2, &[2, 40]).unwrap();
    assert_eq!(alert.content_type(), ContentType::Alert);
    assert!(MessagePayload::new(ContentType::Alert, ProtocolVersion::TLSv1_2, &[2]).is_err());
    assert!(MessagePayload::new(ContentType::Heartbeat, ProtocolVersion::TLSv1_2, &[1]).is_err());
    // two handshake messages in one payload are not a single message
    let hs = [0x0e, 0, 0, 0, 0x0e, 0, 0, 0];
    assert_eq!(
        MessagePayload::new(ContentType::Handshake, ProtocolVersion::TLSv1_2, &hs).unwrap_err(),
        InvalidMessage::TrailingData("Handshake")
    );
    let m = Message::build_alert(AlertLevel::Warning, AlertDescription::CloseNotify);
    let plain = PlainMessage::from(m);
    assert_eq!(plain.payload(), [1, 0]);
    let ku = Message::build_key_update(KeyUpdateRequest::UpdateRequested);
    assert!(matches!(
        &ku.payload,
        MessagePayload::Handshake { parsed, .. } if parsed.typ() == crate::enums::HandshakeType::KeyUpdate
    ));
}
