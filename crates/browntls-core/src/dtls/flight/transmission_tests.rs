//! The burst limit (RFC 9147 §5.8.3), the back-off of the datagram size
//! (RFC 9147 §4.4) and the round-trip time (RFC 9147 §5.8.2), on a bare
//! engine with fixed test keys or unprotected records.

use super::*;
use crate::dtls::state::Settings;
use crate::dtls::wire;

const T0: Duration = Duration::from_secs(10);

fn encoded(typ: HandshakeType, len: usize) -> Vec<u8> {
    let mut bytes = alloc::vec![u8::from(typ)];
    bytes.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    bytes.resize(4 + len, 0x5a);
    bytes
}

fn engine(mtu: usize) -> Dtls {
    Dtls::new(Side::Server, Settings::default().with_mtu(mtu).unwrap())
}

/// Writes every datagram due at `now`; returns their sizes and how many
/// records went out.
fn drain(dtls: &mut Dtls, now: Duration) -> (Vec<usize>, usize) {
    let before = dtls.write.last().map_or(0, |w| w.next_seq);
    let mut sizes = Vec::new();
    let mut out = Vec::new();
    while dtls.write_datagram(&mut out, now).unwrap() {
        sizes.push(out.len());
        out.clear();
    }
    assert!(!dtls.wants_write(now));
    let after = dtls.write.last().map_or(0, |w| w.next_seq);
    (sizes, (after - before) as usize)
}

/// Acknowledges every record sent so far, at `now`.
fn ack_all(dtls: &mut Dtls, now: Duration) {
    dtls.begin_input(now);
    let numbers: Vec<_> = dtls.out.sent.iter().map(|s| s.number).collect();
    dtls.on_ack(numbers.into_iter());
}

#[test]
fn a_plaintext_flight_is_not_limited() {
    // Only epoch 0 goes out: nothing the peer could acknowledge yet.
    let mut dtls = engine(256);
    dtls.queue_handshake(&encoded(HandshakeType::Certificate, 4000));
    let (_, records) = drain(&mut dtls, T0);
    assert_eq!(
        records,
        4000usize.div_ceil(256 - wire::PLAINTEXT_HEADER_LEN - wire::HANDSHAKE_HEADER_LEN)
    );
    assert!(!dtls.out.has_pending());
}

#[cfg(any(feature = "native", feature = "rustcrypto"))]
mod keyed {
    use super::*;
    use crate::crypto::tls13::OkmBlock;

    /// An engine sending under the handshake epoch (2) a `len`-byte
    /// Certificate queued while processing input at `T0`, and the number
    /// of records it takes.
    fn keyed_engine(mtu: usize, len: usize) -> (Dtls, usize) {
        #[cfg(feature = "native")]
        let suite = crate::crypto::native::cipher_suite::TLS13_AES_128_GCM_SHA256;
        #[cfg(all(not(feature = "native"), feature = "rustcrypto"))]
        let suite = crate::crypto::rustcrypto::cipher_suite::TLS13_AES_128_GCM_SHA256;
        let mut dtls = engine(mtu);
        dtls.set_write_secret(suite.tls13().unwrap(), &OkmBlock::new(&[0x42; 32]));
        let room = dtls.record_room(2, mtu).unwrap() - wire::HANDSHAKE_HEADER_LEN;
        dtls.begin_input(T0);
        dtls.queue_handshake(&encoded(HandshakeType::Certificate, len));
        let records = len.div_ceil(room);
        assert!(records > MAX_BURST);
        (dtls, records)
    }

    #[test]
    fn a_transmission_carries_at_most_ten_records() {
        let (mut dtls, total) = keyed_engine(256, 4000);
        let (_, records) = drain(&mut dtls, T0);
        assert_eq!(records, MAX_BURST);
        assert!(dtls.out.has_pending());
        // An ACK of the first part lets the next part go.
        ack_all(&mut dtls, T0 + Duration::from_millis(50));
        let (_, records) = drain(&mut dtls, T0 + Duration::from_millis(50));
        assert_eq!(records, total - MAX_BURST);
        assert!(!dtls.out.has_pending());
    }

    #[test]
    fn an_ack_restarts_the_timer() {
        let (mut dtls, _) = keyed_engine(256, 4000);
        drain(&mut dtls, T0);
        assert_eq!(dtls.next_timeout(), Some(T0 + INITIAL_TIMEOUT));
        let now = T0 + Duration::from_millis(400);
        dtls.begin_input(now);
        let first = dtls.out.sent[0].number;
        dtls.on_ack(core::iter::once(first));
        assert_eq!(dtls.next_timeout(), Some(now + INITIAL_TIMEOUT));
    }

    #[test]
    fn a_timeout_sends_what_the_burst_held_back_first() {
        let (mut dtls, total) = keyed_engine(256, 4000);
        drain(&mut dtls, T0);
        let held_back: Vec<Range<u32>> = dtls.out.messages[0].pending.clone();
        let deadline = dtls.next_timeout().unwrap();
        dtls.handle_timeout(deadline).unwrap();
        // Releasing held-back records retransmits nothing: the timer
        // neither doubles nor counts towards giving up or backing off.
        assert_eq!(dtls.out.retransmissions, 0);
        assert_eq!(dtls.out.timeout(), INITIAL_TIMEOUT);
        let first = dtls.out.sent.len();
        let (_, records) = drain(&mut dtls, deadline);
        assert_eq!(records, total - MAX_BURST);
        // The new records carried exactly what was held back.
        let carried: Vec<Range<u32>> = dtls
            .out
            .sent
            .iter()
            .skip(first)
            .map(|s| s.range.clone())
            .collect();
        assert_eq!(carried.first().unwrap().start, held_back[0].start);
        assert_eq!(carried.last().unwrap().end, held_back[0].end);
        // The next timeout retransmits everything unacknowledged.
        let deadline = dtls.next_timeout().unwrap();
        dtls.handle_timeout(deadline).unwrap();
        assert_eq!(dtls.out.retransmissions, 1);
        assert_eq!(dtls.out.timeout(), INITIAL_TIMEOUT * 2);
        let (_, records) = drain(&mut dtls, deadline);
        assert_eq!(records, MAX_BURST);
    }

    #[test]
    fn a_new_flight_answering_a_repetition_is_a_first_transmission() {
        // The input that repeats the peer's flight also completes it: our
        // new flight answers, and is not a retransmission.
        let (mut dtls, _) = keyed_engine(256, 4000);
        dtls.note_retransmission();
        dtls.end_input(true, T0);
        drain(&mut dtls, T0);
        let deadline = dtls.next_timeout().unwrap();
        dtls.handle_timeout(deadline).unwrap();
        assert_eq!(dtls.out.retransmissions, 0);
        assert_eq!(dtls.out.timeout(), INITIAL_TIMEOUT);
        drain(&mut dtls, deadline);
        let acked = deadline + Duration::from_millis(30);
        ack_all(&mut dtls, acked);
        assert_eq!(dtls.out.rtt, Some(Duration::from_millis(30)));
    }

    #[test]
    fn forged_repetitions_cannot_hold_a_flight_back_for_ever() {
        let (mut dtls, _) = keyed_engine(256, 4000);
        let mut now = T0;
        drain(&mut dtls, now);
        let mut expiries = 0;
        loop {
            // An unprotected repetition of the peer's last flight, which
            // anyone can forge, as often as it is answered: it restarts
            // the flight from its first ten records.
            dtls.begin_input(now);
            dtls.note_retransmission();
            dtls.end_input(true, now);
            drain(&mut dtls, now);
            now = dtls.next_timeout().unwrap();
            expiries += 1;
            assert!(expiries <= 2 * (MAX_RETRANSMISSIONS + 1), "never expires");
            if dtls.handle_timeout(now).is_err() {
                break;
            }
            drain(&mut dtls, now);
        }
        // Between counted expiries, at most one released the eight held
        // back records; the counted ones doubled the timer.
        assert!(now - T0 >= INITIAL_TIMEOUT * 2u32.pow(5));
    }

    #[test]
    fn queued_alerts_lift_the_burst_limit() {
        let (mut dtls, total) = keyed_engine(256, 4000);
        dtls.alerts
            .push_back((AlertLevel::Warning, AlertDescription::CloseNotify));
        let (_, records) = drain(&mut dtls, T0);
        assert_eq!(records, total + 1);
    }

    #[cfg(feature = "tls12")]
    #[test]
    fn dtls12_flights_are_not_limited() {
        let (mut dtls, total) = keyed_engine(256, 4000);
        dtls.select_version(crate::enums::ProtocolVersion::TLSv1_2);
        let (_, records) = drain(&mut dtls, T0);
        assert_eq!(records, total);
    }
}

#[test]
fn unanswered_retransmissions_back_off_the_datagram_size() {
    let mut dtls = engine(1400);
    dtls.queue_handshake(&encoded(HandshakeType::Certificate, 3000));
    let (sizes, _) = drain(&mut dtls, T0);
    assert!(sizes.iter().any(|&s| s > 1200));
    let mut largest = Vec::new();
    for _ in 0..5 {
        let deadline = dtls.next_timeout().unwrap();
        dtls.handle_timeout(deadline).unwrap();
        let (sizes, _) = drain(&mut dtls, deadline);
        largest.push(sizes.into_iter().max().unwrap());
    }
    // Two retransmissions at the full size, then one step each.
    assert!(largest[0] > 1200 && largest[1] > 1200, "{largest:?}");
    assert!(largest[2] <= 1200 && largest[2] > 548, "{largest:?}");
    assert!(largest[3] <= 548 && largest[3] > 256, "{largest:?}");
    assert!(largest[4] <= 256, "{largest:?}");
    // The configured size, and application data, are unchanged.
    assert_eq!(dtls.mtu(), 1400);
}

#[test]
fn a_client_hello_keeps_its_size() {
    let mut dtls = Dtls::new(Side::Client, Settings::default());
    dtls.queue_handshake(&encoded(HandshakeType::ClientHello, 1000));
    drain(&mut dtls, T0);
    for _ in 0..6 {
        let deadline = dtls.next_timeout().unwrap();
        dtls.handle_timeout(deadline).unwrap();
        let (sizes, records) = drain(&mut dtls, deadline);
        assert_eq!((sizes.len(), records), (1, 1));
    }
    assert_eq!(dtls.output_mtu(), 1200);
}

#[test]
fn a_datagram_too_big_refragments_at_once() {
    let mut dtls = engine(1200);
    dtls.queue_handshake(&encoded(HandshakeType::Certificate, 2000));
    let (sizes, _) = drain(&mut dtls, T0);
    assert_eq!(sizes.len(), 2);
    assert!(dtls.back_off_mtu(sizes[0]));
    dtls.out.retransmit_all();
    let (sizes, _) = drain(&mut dtls, T0);
    assert!(
        sizes.len() >= 4 && sizes.iter().all(|&s| s <= 548),
        "{sizes:?}"
    );
    // The message sequence is kept; the record numbers are new.
    assert!(dtls.out.sent.iter().all(|s| s.message_seq == 0));
    let mut numbers: Vec<_> = dtls.out.sent.iter().map(|s| s.number).collect();
    numbers.dedup();
    assert_eq!(numbers.len(), dtls.out.sent.len());
    // Acknowledging the smaller records completes the message.
    ack_all(&mut dtls, T0);
    assert!(dtls.out.messages.is_empty());
}

#[test]
fn a_clean_exchange_sets_the_timer_from_the_round_trip_time() {
    let mut dtls = engine(1200);
    assert_eq!(dtls.out.timeout(), INITIAL_TIMEOUT);
    dtls.queue_handshake(&encoded(HandshakeType::Certificate, 100));
    drain(&mut dtls, T0);
    ack_all(&mut dtls, T0 + Duration::from_millis(300));
    assert_eq!(dtls.out.rtt, Some(Duration::from_millis(300)));
    assert_eq!(dtls.out.timeout(), Duration::from_millis(450));

    // A retransmitted message gives no sample (Karn's rule), and the
    // doubled timeout is kept (RFC 9147 §5.8.2).
    dtls.queue_handshake(&encoded(HandshakeType::KeyUpdate, 1));
    let now = T0 + Duration::from_secs(1);
    drain(&mut dtls, now);
    assert_eq!(dtls.next_timeout(), Some(now + Duration::from_millis(450)));
    let deadline = dtls.next_timeout().unwrap();
    dtls.handle_timeout(deadline).unwrap();
    drain(&mut dtls, deadline);
    ack_all(&mut dtls, deadline + Duration::from_millis(5));
    assert_eq!(dtls.out.rtt, Some(Duration::from_millis(300)));
    assert_eq!(dtls.out.timeout(), Duration::from_millis(900));

    // A very short round trip keeps the timer at 100 ms.
    dtls.queue_handshake(&encoded(HandshakeType::KeyUpdate, 1));
    let now = T0 + Duration::from_secs(5);
    drain(&mut dtls, now);
    ack_all(&mut dtls, now);
    assert_eq!(dtls.out.rtt, Some(Duration::ZERO));
    assert_eq!(dtls.out.timeout(), Duration::from_millis(100));
}

#[test]
fn unprotected_answers_give_no_sample() {
    let mut dtls = engine(1200);
    dtls.queue_handshake(&encoded(HandshakeType::ServerHello, 100));
    drain(&mut dtls, T0);
    dtls.begin_input(T0 + Duration::from_millis(20));
    dtls.out.flight_acknowledged_implicitly(false);
    assert_eq!(dtls.out.rtt, None);
    assert_eq!(dtls.out.timeout(), INITIAL_TIMEOUT);
    dtls.queue_handshake(&encoded(HandshakeType::Finished, 32));
    drain(&mut dtls, T0 + Duration::from_secs(1));
    dtls.begin_input(T0 + Duration::from_millis(1020));
    dtls.out.flight_acknowledged_implicitly(true);
    assert_eq!(dtls.out.rtt, Some(Duration::from_millis(20)));
}

#[test]
fn the_initial_timeout_is_bounded() {
    let settings = Settings::default();
    assert!(
        settings
            .clone()
            .with_initial_retransmission_timeout(Duration::from_millis(99))
            .is_err()
    );
    assert!(
        settings
            .clone()
            .with_initial_retransmission_timeout(Duration::from_secs(61))
            .is_err()
    );
    let settings = settings
        .with_initial_retransmission_timeout(Duration::from_millis(400))
        .unwrap();
    let mut dtls = Dtls::new(Side::Client, settings);
    dtls.queue_handshake(&encoded(HandshakeType::ClientHello, 100));
    drain(&mut dtls, T0);
    assert_eq!(dtls.next_timeout(), Some(T0 + Duration::from_millis(400)));
}
