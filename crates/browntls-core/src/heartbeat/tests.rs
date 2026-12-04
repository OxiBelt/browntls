use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::rand::GetRandomFailed;

#[derive(Debug)]
struct Fixed;

impl SecureRandom for Fixed {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        buf.fill(0xa5);
        Ok(())
    }
}

#[derive(Debug)]
struct Failing;

impl SecureRandom for Failing {
    fn fill(&self, _: &mut [u8]) -> Result<(), GetRandomFailed> {
        Err(GetRandomFailed)
    }
}

static FIXED: Fixed = Fixed;
static FAILING: Failing = Failing;

fn record(typ: u8, payload_length: u16, payload: &[u8], padding: usize) -> Vec<u8> {
    let mut v = vec![typ];
    v.extend_from_slice(&payload_length.to_be_bytes());
    v.extend_from_slice(payload);
    v.resize(v.len() + padding, 0x5a);
    v
}

fn state(local: HeartbeatMode, peer: HeartbeatMode) -> Heartbeat {
    Heartbeat::new(local, peer, &FIXED)
}

#[test]
fn mode_wire_values() {
    for mode in [
        HeartbeatMode::PeerAllowedToSend,
        HeartbeatMode::PeerNotAllowedToSend,
    ] {
        assert_eq!(
            HeartbeatMode::from_extension_body(&[mode.to_u8()]),
            Some(mode)
        );
    }
    assert_eq!(HeartbeatMode::PeerAllowedToSend.to_u8(), 1);
    assert_eq!(HeartbeatMode::PeerNotAllowedToSend.to_u8(), 2);
    // Unknown modes, and bodies that are not exactly one byte.
    for body in [&[][..], &[0], &[3], &[255], &[1, 1], &[2, 0]] {
        assert_eq!(HeartbeatMode::from_extension_body(body), None, "{body:?}");
    }
}

#[test]
fn reads_requests_and_responses() {
    let request = record(1, 3, b"abc", 16);
    assert_eq!(Message::read(&request), Some(Message::Request(b"abc")));
    let response = record(2, 3, b"abc", 40);
    assert_eq!(Message::read(&response), Some(Message::Response(b"abc")));
    // An empty payload is allowed.
    let empty = record(1, 0, b"", 16);
    assert_eq!(Message::read(&empty), Some(Message::Request(b"")));
}

#[test]
fn discards_malformed_messages() {
    // Too short for the header.
    for short in [&[][..], &[1], &[1, 0]] {
        assert_eq!(Message::read(short), None);
    }
    // Heartbleed: a payload_length beyond the record.
    assert_eq!(Message::read(&record(1, 0xffff, b"abc", 16)), None);
    assert_eq!(Message::read(&record(1, 4, b"abc", 0)), None);
    // A payload that fits but leaves less than 16 bytes of padding.
    assert_eq!(Message::read(&record(1, 3, b"abc", 15)), None);
    assert_eq!(Message::read(&record(2, 0, b"", 15)), None);
    // Unknown and reserved message types.
    for typ in [0, 3, 255] {
        assert_eq!(Message::read(&record(typ, 3, b"abc", 16)), None);
    }
}

#[test]
fn encodes_with_random_padding() {
    let message = encode(REQUEST, b"xyz", 20, &FIXED).unwrap();
    assert_eq!(&message[..6], &[1, 0, 3, b'x', b'y', b'z']);
    assert_eq!(&message[6..], &[0xa5; 20]);
    assert_eq!(Message::read(&message), Some(Message::Request(b"xyz")));
    assert_eq!(
        encode(REQUEST, b"", 16, &FAILING),
        Err(Error::FailedToGetRandomBytes)
    );
    assert_eq!(
        encode(REQUEST, &vec![0; 65_536], 16, &FIXED),
        Err(HeartbeatError::MessageTooLarge.into())
    );
    assert_eq!(message_len(10, 16), Some(29));
    assert_eq!(message_len(usize::MAX, 16), None);
}

#[test]
fn answers_requests_with_a_copy_and_minimal_padding() {
    let mut hb = state(
        HeartbeatMode::PeerAllowedToSend,
        HeartbeatMode::PeerAllowedToSend,
    );
    let response = hb
        .receive(&record(1, 4, b"ping", 100), false, MAX_MESSAGE_LEN)
        .unwrap();
    assert_eq!(response.len(), 3 + 4 + MIN_PADDING);
    assert_eq!(Message::read(&response), Some(Message::Response(b"ping")));
    // An answer that would not fit the records we may send is not sent.
    assert_eq!(hb.receive(&record(1, 4, b"ping", 100), false, 22), None);
    assert!(hb.receive(&record(1, 4, b"ping", 100), false, 23).is_some());
}

#[test]
fn drops_what_rfc_6520_discards() {
    let mut hb = state(
        HeartbeatMode::PeerAllowedToSend,
        HeartbeatMode::PeerAllowedToSend,
    );
    // During the handshake (§3).
    assert_eq!(
        hb.receive(&record(1, 1, b"a", 16), true, MAX_MESSAGE_LEN),
        None
    );
    // Malformed (§4).
    assert_eq!(
        hb.receive(&record(1, 2, b"a", 16), false, MAX_MESSAGE_LEN),
        None
    );
    // A response without a request in flight (§4).
    assert_eq!(
        hb.receive(&record(2, 1, b"a", 16), false, MAX_MESSAGE_LEN),
        None
    );
    assert!(hb.response.is_none());

    // peer_not_allowed_to_send: requests are dropped (§2).
    let mut hb = state(
        HeartbeatMode::PeerNotAllowedToSend,
        HeartbeatMode::PeerAllowedToSend,
    );
    assert_eq!(
        hb.receive(&record(1, 1, b"a", 16), false, MAX_MESSAGE_LEN),
        None
    );
}

#[test]
fn matches_responses_to_the_request_in_flight() {
    let mut hb = state(
        HeartbeatMode::PeerNotAllowedToSend,
        HeartbeatMode::PeerAllowedToSend,
    );
    let message = hb
        .request(b"probe", 32, MAX_MESSAGE_LEN)
        .unwrap()
        .message
        .clone();
    assert_eq!(message.len(), 3 + 5 + 32);
    assert_eq!(Message::read(&message), Some(Message::Request(b"probe")));
    // A second request while one is in flight (§3).
    assert_eq!(
        hb.request(b"again", 16, MAX_MESSAGE_LEN).err(),
        Some(HeartbeatError::RequestInFlight.into())
    );
    // A response with another payload is discarded (§4).
    assert_eq!(
        hb.receive(&record(2, 5, b"proxe", 16), false, MAX_MESSAGE_LEN),
        None
    );
    assert!(hb.in_flight.is_some());
    assert!(hb.response.is_none());
    // The matching one ends the flight, whatever its padding.
    assert_eq!(
        hb.receive(&record(2, 5, b"probe", 70), false, MAX_MESSAGE_LEN),
        None
    );
    assert!(hb.in_flight.is_none());
    assert_eq!(hb.response.as_deref(), Some(&b"probe"[..]));
    // Its repetition is not a response any more.
    hb.response = None;
    hb.receive(&record(2, 5, b"probe", 16), false, MAX_MESSAGE_LEN);
    assert!(hb.response.is_none());
}

#[test]
fn checks_requests() {
    let mut refused = state(
        HeartbeatMode::PeerAllowedToSend,
        HeartbeatMode::PeerNotAllowedToSend,
    );
    assert_eq!(
        refused.request(b"", 16, MAX_MESSAGE_LEN).err(),
        Some(HeartbeatError::PeerRefusesRequests.into())
    );
    let mut hb = state(
        HeartbeatMode::PeerAllowedToSend,
        HeartbeatMode::PeerAllowedToSend,
    );
    assert_eq!(
        hb.request(b"", 15, MAX_MESSAGE_LEN).err(),
        Some(HeartbeatError::PaddingTooShort.into())
    );
    assert_eq!(
        hb.request(&[0; 100], 16, 118).err(),
        Some(HeartbeatError::MessageTooLarge.into())
    );
    assert_eq!(
        hb.request(b"", usize::MAX, MAX_MESSAGE_LEN).err(),
        Some(HeartbeatError::MessageTooLarge.into())
    );
    assert!(hb.in_flight.is_none());
    assert_eq!(hb.request(&[0; 100], 16, 119).unwrap().message.len(), 119);
}

#[test]
fn errors_display() {
    for e in [
        HeartbeatError::NotNegotiated,
        HeartbeatError::PeerRefusesRequests,
        HeartbeatError::RequestInFlight,
        HeartbeatError::PaddingTooShort,
        HeartbeatError::MessageTooLarge,
        HeartbeatError::Closed,
        HeartbeatError::Unanswered,
    ] {
        let text = alloc::format!("{}", Error::from(e));
        assert!(text.starts_with("heartbeat: "), "{text}");
    }
    let hb = state(
        HeartbeatMode::PeerAllowedToSend,
        HeartbeatMode::PeerAllowedToSend,
    );
    assert!(alloc::format!("{hb:?}").contains("PeerAllowedToSend"));
}
