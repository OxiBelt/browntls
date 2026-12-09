use super::*;
use crate::dtls::state::Settings;

fn encoded(typ: HandshakeType, len: usize) -> Vec<u8> {
    let mut bytes = alloc::vec![u8::from(typ)];
    bytes.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    bytes.resize(4 + len, 0x5a);
    bytes
}

#[test]
fn retained_output_accepts_exact_byte_limit_then_fails_closed() {
    let settings = Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    let mut dtls = Dtls::new(Side::Client, settings);
    let message = encoded(HandshakeType::Certificate, 64 * 1024);
    dtls.queue_handshake(&message);
    dtls.queue_handshake(&message);
    assert_eq!(dtls.out.retained_body_bytes, 128 * 1024);
    assert_eq!(dtls.out.messages.len(), 2);

    dtls.queue_handshake(&encoded(HandshakeType::Finished, 1));
    assert!(dtls.output_limit_exceeded);
    assert!(dtls.out.abandoned);
    assert!(dtls.out.messages.is_empty());
    assert_eq!(dtls.out.retained_body_bytes, 0);
    assert_eq!(
        dtls.write_datagram(&mut Vec::new(), Duration::ZERO),
        Err(Error::DtlsHandshakeOutputLimitExceeded)
    );
}

#[test]
fn tiny_handshake_messages_reach_the_count_limit() {
    let mut dtls = Dtls::new(Side::Client, Settings::default());
    let empty = encoded(HandshakeType::Finished, 0);
    for _ in 0..MAX_RETAINED_HANDSHAKE_MESSAGES {
        dtls.queue_handshake(&empty);
    }
    assert_eq!(dtls.out.messages.len(), MAX_RETAINED_HANDSHAKE_MESSAGES);
    assert_eq!(dtls.out.retained_body_bytes, 0);
    dtls.queue_handshake(&empty);
    assert!(dtls.output_limit_exceeded);
    assert!(dtls.out.messages.is_empty());
}

#[test]
fn partial_and_selective_acks_keep_certificate_bytes_charged() {
    let mut dtls = Dtls::new(Side::Client, Settings::default());
    let certificate_len = 32 * 1024;
    dtls.queue_handshake(&encoded(HandshakeType::Certificate, certificate_len));
    dtls.queue_handshake(&encoded(HandshakeType::Finished, 32));
    let certificate = RecordNumber { epoch: 3, seq: 1 };
    let finished = RecordNumber { epoch: 3, seq: 2 };
    dtls.out.sent.push_back(SentRecord {
        number: certificate,
        message_seq: 0,
        range: 0..1024,
        retry_scheduled: false,
    });
    dtls.out.sent.push_back(SentRecord {
        number: finished,
        message_seq: 1,
        range: 0..32,
        retry_scheduled: false,
    });
    dtls.out.retransmissions = MAX_RETRANSMISSIONS;
    dtls.on_ack([finished].into_iter());
    assert_eq!(dtls.out.retransmissions, 0);
    assert_eq!(dtls.out.retained_body_bytes, certificate_len);
    dtls.on_ack([certificate].into_iter());
    assert_eq!(dtls.out.retained_body_bytes, certificate_len);
    dtls.out.sent.push_back(SentRecord {
        number: RecordNumber { epoch: 3, seq: 3 },
        message_seq: 0,
        range: 1024..certificate_len as u32,
        retry_scheduled: false,
    });
    dtls.on_ack([RecordNumber { epoch: 3, seq: 3 }].into_iter());
    assert!(dtls.out.messages.is_empty());
    assert_eq!(dtls.out.retained_body_bytes, 0);
}

#[test]
fn settings_reject_values_outside_the_fixed_safety_range() {
    for value in [0, 128 * 1024 - 1, 4 * 1024 * 1024 + 1, usize::MAX] {
        assert_eq!(
            Settings::default()
                .with_max_retained_handshake_bytes(value)
                .unwrap_err(),
            Error::BadDtlsHandshakeOutputLimit
        );
    }
    assert!(
        Settings::default()
            .with_max_retained_handshake_bytes(4 * 1024 * 1024)
            .is_ok()
    );
}

#[test]
fn retransmission_and_implicit_release_keep_accounting_exact() {
    let mut dtls = Dtls::new(Side::Client, Settings::default());
    dtls.queue_handshake(&encoded(HandshakeType::Certificate, 2048));
    dtls.out.retransmit_flight();
    assert_eq!(dtls.out.retained_body_bytes, 2048);
    dtls.out.flight_acknowledged_implicitly(false);
    assert_eq!(dtls.out.retained_body_bytes, 0);
    dtls.queue_handshake(&encoded(HandshakeType::Finished, 32));
    assert_eq!(dtls.out.retained_body_bytes, 32);
    dtls.out.abandon();
    assert_eq!(dtls.out.retained_body_bytes, 0);
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_ccs_counts_toward_the_same_budget() {
    let mut dtls = Dtls::new(Side::Client, Settings::default());
    dtls.queue_v12_ccs();
    assert_eq!(dtls.out.retained_body_bytes, 1);
    assert_eq!(dtls.out.messages.len(), 1);
    dtls.out.flight_acknowledged_implicitly(false);
    assert_eq!(dtls.out.retained_body_bytes, 0);
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_ccs_at_either_limit_fails_closed() {
    let settings = Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    // A flight that fills the byte budget exactly leaves no room for its
    // one-byte ChangeCipherSpec.
    let mut dtls = Dtls::new(Side::Client, settings);
    dtls.queue_handshake(&encoded(HandshakeType::Certificate, 128 * 1024));
    assert!(!dtls.output_limit_exceeded);
    dtls.queue_v12_ccs();
    assert!(dtls.output_limit_exceeded);
    assert!(dtls.out.messages.is_empty());
    assert_eq!(dtls.out.retained_body_bytes, 0);

    let mut dtls = Dtls::new(Side::Client, Settings::default());
    for _ in 0..MAX_RETAINED_HANDSHAKE_MESSAGES {
        dtls.queue_handshake(&encoded(HandshakeType::Finished, 0));
    }
    dtls.queue_v12_ccs();
    assert!(dtls.output_limit_exceeded);
    assert!(dtls.out.messages.is_empty());
    // Once failed, nothing more is retained.
    dtls.queue_v12_ccs();
    assert!(dtls.out.messages.is_empty());
}

#[test]
fn tickets_leave_the_reserve_free() {
    let ticket = encoded(HandshakeType::NewSessionTicket, 100);
    let mut dtls = Dtls::new(Side::Server, Settings::default());
    let mut queued = 0;
    while dtls.has_room_for_ticket(&ticket, 0) {
        dtls.queue_handshake(&ticket);
        queued += 1;
    }
    assert_eq!(queued, MAX_TICKETS);
    assert!(!dtls.output_limit_exceeded);

    let settings = Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    let ticket = encoded(HandshakeType::NewSessionTicket, 30 * 1024);
    let mut dtls = Dtls::new(Side::Server, settings);
    while dtls.has_room_for_ticket(&ticket, 0) {
        dtls.queue_handshake(&ticket);
    }
    assert_eq!(dtls.out.retained_body_bytes, 120 * 1024);
    assert!(dtls.out.retained_body_bytes + TICKET_RESERVE_BYTES <= 128 * 1024);
}

#[test]
fn tickets_leave_room_for_a_certificate_request() {
    let settings = Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    let ticket = encoded(HandshakeType::NewSessionTicket, 15 * 1024);
    let request_len = 20 * 1024;
    let mut dtls = Dtls::new(Side::Server, settings);
    while dtls.has_room_for_ticket(&ticket, request_len) {
        dtls.queue_handshake(&ticket);
    }
    assert_eq!(dtls.out.retained_body_bytes, 6 * 15 * 1024);
    // The request fits beside the tickets, and so does the fixed reserve.
    dtls.queue_handshake(&encoded(HandshakeType::CertificateRequest, request_len));
    assert!(!dtls.output_limit_exceeded);
    assert!(dtls.out.retained_body_bytes + TICKET_RESERVE_BYTES <= 128 * 1024);
}
