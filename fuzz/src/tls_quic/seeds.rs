//! Starting inputs for the `tls_quic` target: one or more per operation.

use crate::input::{put_field, put_short_field};

/// A handshake seed: native, suites, group, client ALPN, server ALPN,
/// early data, flags and damage selectors.
type HandshakeSeed = (u8, u8, u8, u8, u8, u8, u8, u8);

/// Starting inputs for `tls_quic`: one or more per operation.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    crate::init();
    let mut seeds = vec![vec![6, 0], vec![6, 1], vec![6, 2], vec![6, 3]];

    for (flags, chunk) in [(0, 64), (1, 17), (2, 97), (7, 63), (9, 31)] {
        seeds.push(vec![7, flags, chunk]);
    }
    // The other ways to start the client.
    for way in 1..6u8 {
        seeds.push(vec![7, (way << 4) | (way % 3), 40 + way]);
    }

    // 0: Initial keys for the RFC 9001 Appendix A connection ID, both
    // providers, both sides, a long and a short header.
    for (rustcrypto, side, first) in [(0u8, 0u8, 0xc3u8), (1, 1, 0x41), (0, 1, 0x40)] {
        let mut seed = vec![0, rustcrypto, rustcrypto, 0, side];
        put_short_field(&mut seed, &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        seed.push(first);
        seed.extend_from_slice(&2u64.to_be_bytes());
        put_short_field(&mut seed, &[0xff, 0x00, 0x00, 0x01]);
        put_field(&mut seed, b"CRYPTO frame payload");
        seed.extend_from_slice(&[7, 3, 1, 0x40, 9, 1]);
        seeds.push(seed);
    }

    // 1: secrets for each suite, with key updates.
    for suite in 0..5u8 {
        let mut seed = vec![1, suite & 1, suite & 1, suite];
        put_short_field(&mut seed, &[0x11; 32]);
        put_short_field(&mut seed, &[0x22; 32]);
        seed.push(3);
        seed.push(0x41);
        seed.extend_from_slice(&0x1234u64.to_be_bytes());
        put_short_field(&mut seed, b"");
        put_field(&mut seed, b"1-RTT payload");
        seeds.push(seed);
    }

    // 2: a Retry tag with the RFC 9001 §A.4 connection ID, and with other
    // suites (refused).
    for suite in 0..4u8 {
        let mut seed = vec![2, suite & 1, 0, suite];
        put_short_field(&mut seed, &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        put_field(
            &mut seed,
            &[0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67],
        );
        seed.push(5);
        seeds.push(seed);
    }

    // 3: CRYPTO_ERROR codes in and around the range.
    for code in [0x0100u64, 0x0178, 0x01ff, 0x0200, 0x00ff] {
        let mut seed = vec![3];
        seed.extend_from_slice(&code.to_be_bytes());
        seed.push(40);
        seeds.push(seed);
    }

    // 4: handshakes on both providers: plain, with a HelloRetryRequest,
    // with resumption and 0-RTT, with mismatched ALPN, with damage, and
    // with pieces of every size.
    let configs: &[HandshakeSeed] = &[
        // native, suites, group, client alpn, server alpn, early, flags, damage
        (1, 0xff, 0, 1, 1, 0x82, 1, 0),
        (0, 0xff, 0, 1, 1, 0x82, 1, 0),
        (1, 0xff, 0x81, 1, 2, 0x82, 1, 0),
        (1, 0x01, 0, 0, 0, 0, 0, 0),
        (1, 0x02, 0, 2, 2, 0x83, 7, 0),
        (0, 0x04, 0x82, 1, 1, 0, 0, 0),
        (1, 0xff, 0, 1, 3, 0, 0, 0),
        (1, 0xff, 0, 1, 0, 0, 0, 0),
        (1, 0xff, 0, 1, 1, 1, 0, 0),
        (1, 0x10, 0, 1, 1, 0, 0, 0),
        (1, 0xff, 0, 1, 1, 0, 0, 2),
        (0, 0xff, 0, 1, 1, 0x82, 3, 4),
        // Fixed v2 and compatible changes in both directions.
        (1, 0xff, 0, 1, 1, 0x82, 129, 0),
        (0, 0xff, 0, 1, 1, 64, 32, 0),
        (1, 0xff, 0, 1, 1, 64, 128, 0),
        // Extended Key Update after a full handshake on both providers.
        (1, 0xff, 0, 1, 1, 0, 64, 0),
        (0, 0xff, 0, 1, 1, 0, 64 | 32, 0),
        // 0-RTT checks that accept and refuse
        (1, 0xff, 0, 1, 1, 0x82, 1 | 8 | 16, 0),
        (0, 0xff, 0, 1, 1, 0x82, 1 | 8, 0),
        // through a `quic::Acceptor`: plain, HelloRetryRequest, resumption
        // with 0-RTT checks, an unusable early data size, mismatched ALPN
        // and damage
        (1, 0xff, 0, 1, 1, 0, 32, 0),
        (0, 0xff, 0x81, 1, 2, 0x82, 1 | 32, 0),
        (1, 0xff, 0, 1, 1, 0x82, 1 | 8 | 16 | 32, 0),
        (0, 0xff, 0, 1, 1, 0x82, 1 | 2 | 8 | 32, 0),
        (1, 0xff, 0, 1, 1, 0x81, 32, 0),
        (1, 0xff, 0, 1, 3, 0, 32, 0),
        (1, 0xff, 0, 1, 1, 0, 32, 16),
        (0, 0xff, 0, 1, 1, 0, 32, 1),
    ];
    for &(native, suites, group, calpn, salpn, early, flags, damage) in configs {
        let mut seed = vec![4, native, suites, group, calpn, salpn];
        put_short_field(&mut seed, b"\x01\x04\x80\x00\xea\x60");
        put_short_field(&mut seed, b"\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00");
        seed.extend_from_slice(&[early, flags]);
        put_short_field(&mut seed, b"resumption data");
        seed.push(damage);
        match damage {
            0 => {}
            // The ClientHello's message type, so that the acceptor refuses
            // it (and a connection refuses it the same way).
            16 => seed.extend_from_slice(&[0, 0, 0x15]),
            _ => seed.extend_from_slice(&[0, 9, 0x40]),
        }
        put_short_field(&mut seed, b"\x00\x04\x00\x00\x01\x00");
        // delivery: whole, then one byte at a time, then whole
        let delivery: &[u8] = match flags {
            7 | 33 => &[1; 64],
            _ => &[0; 8],
        };
        put_field(&mut seed, delivery);
        put_short_field(&mut seed, b"EXPORTER-test");
        put_short_field(&mut seed, b"ctx");
        seed.push(0x41);
        seed.extend_from_slice(&7u64.to_be_bytes());
        put_short_field(&mut seed, b"");
        put_field(&mut seed, b"stream data");
        seeds.push(seed);
    }

    // 5: ECH handshakes reaching every outcome (see `ech::seeds`).
    seeds.extend(super::ech::seeds());
    seeds
}

/// Replay just the QUIC API corpus independently of the complete matrix.
#[test]
fn quic_driver_seeds() {
    for seed in seeds() {
        super::run(&seed);
    }
}
