//! Fixed programs over every set-up and every action.

use crate::input::put_short_field;

/// Every action once, with arguments, in an order that keeps the
/// association usable until the closes at the end.
fn actions(faults: bool) -> Vec<u8> {
    let mut program = Vec::new();
    let send = |program: &mut Vec<u8>, op: u8, body: &[u8]| {
        program.push(op);
        put_short_field(program, body);
    };
    send(&mut program, 0, b"client datagram");
    send(&mut program, 1, b"server datagram");
    program.extend_from_slice(&[2, 3, 4]); // a lent receive, then recv_into
    send(&mut program, 0, &[0x42; 100]);
    program.extend_from_slice(&[3, 1]); // a two-byte buffer keeps it
    send(&mut program, 1, b"");
    program.extend_from_slice(&[2]); // a datagram with an empty body
    program.extend_from_slice(&[4, 5]); // KeyUpdates
    send(&mut program, 0, b"after key updates");
    program.extend_from_slice(&[3, 3]);
    program.extend_from_slice(&[8, 1, 1]); // close the client's gate
    send(&mut program, 0, b"held back");
    program.extend_from_slice(&[6, 0, 6, 1, 6, 2, 6, 3]); // polled once
    program.extend_from_slice(&[12, 1]); // client parts with unsent data
    program.extend_from_slice(&[8, 0, 1]); // reopen
    program.extend_from_slice(&[12, 0]); // server parts
    program.extend_from_slice(&[7, 0, 1]); // zero client deadline
    send(&mut program, 0, b"past its deadline");
    program.extend_from_slice(&[7, 3, 1]); // restore it
    program.extend_from_slice(&[13, 0, 14, 15, 1, 15, 0]);
    if faults {
        program.push(9);
        put_short_field(&mut program, &[0x2f, 0xfe, 0xfd, 0, 0]);
        program.push(1);
    }
    send(&mut program, 1, b"last server datagram");
    program.extend_from_slice(&[10]); // client close
    send(&mut program, 1, b"after the client closed");
    program.extend_from_slice(&[11]); // server close
    program
}

/// Inputs covering the set-ups and actions without relying on mutations.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // Flags (providers, key type, acceptor, DTLS 1.2), faults, constructor.
    for (flags, faults, constructor) in [
        (0x00, 0x00, 0),
        (0x13, 0x00, 1),
        (0x04, 0x00, 2),
        (0x18, 0x00, 3),
        (0x21, 0x00, 0),
        (0x32, 0x00, 1),
        (0x00, 0x55, 0),
        (0x10, 0xe7, 2),
        (0x01, 0x3a, 3),
        // Live OCSP lookups: good, asked again, refused, on a bad link.
        (0x00, 0x00, 0x84),
        (0x21, 0x00, 0x8b),
        (0x10, 0x00, 0x81),
        (0x02, 0x55, 0x88),
    ] {
        let mut seed = vec![flags, faults, constructor];
        seed.extend(actions(faults != 0));
        seeds.push(seed);
    }
    // 0-RTT: early data datagrams, coalescing, then a few actions.
    for (flags, faults, constructor, count, coalesce) in [
        (0x40, 0x00, 0, 3, 0),
        (0x41, 0x00, 2, 1, 1),
        (0x42, 0x15, 1, 2, 0),
        (0x40, 0x00, 3, 0, 1),
    ] {
        let mut seed = vec![flags, faults, constructor, count];
        for i in 0..count {
            put_short_field(&mut seed, format!("early {i}").as_bytes());
        }
        seed.push(coalesce);
        seed.extend_from_slice(&[14, 12, 0, 0, 3, b'x', b'y', b'z', 3, 4]);
        seeds.push(seed);
    }
    // Links that refuse datagrams over 260 bytes as too big (MTU 1200):
    // full short fields are refused both ways, and each side goes on.
    let mut seed = vec![0x00, 0x00, 0];
    seed.extend_from_slice(&[13, 5]);
    for (op, body) in [(0, [0x42; 255]), (1, [0x24; 255])] {
        seed.push(op);
        put_short_field(&mut seed, &body);
    }
    for (op, body) in [(0, &b"after"[..]), (1, b"back")] {
        seed.push(op);
        put_short_field(&mut seed, body);
    }
    seed.extend_from_slice(&[3, 4, 2, 4, 5]); // receives, KeyUpdates
    seeds.push(seed);
    // After an exchange both ways (the client's timeout settles at 100 ms),
    // a client KeyUpdate unacknowledged for 100 s (ten receives of the
    // client), then acknowledged by the server while nobody polls the
    // client, past its last retransmission timer: the final receives must
    // read that ACK before the expired timer gives up.
    let mut seed = vec![0x00, 0x00, 0];
    for (op, body) in [(0, &b"ping"[..]), (1, b"pong")] {
        seed.push(op);
        put_short_field(&mut seed, body);
    }
    seed.extend_from_slice(&[2, 3, 4, 4]);
    seed.extend_from_slice(&[2; 10]);
    seed.push(1);
    put_short_field(&mut seed, b"while the client idles");
    seed.extend_from_slice(&[3, 4]);
    seeds.push(seed.clone());
    // The same, but a client send comes first, polled once: it cannot read
    // past the unread datagram to the ACK, so it acts on the timer and the
    // connection gives up, as the driver documents.
    seed.extend_from_slice(&[6, 0]);
    seeds.push(seed);
    // Loopback UDP, borrowed and owned client sockets.
    for flags in [0x80, 0x93] {
        let mut seed = vec![flags];
        for body in [&b"over loopback"[..], b"", &[7; 200]] {
            put_short_field(&mut seed, body);
        }
        seeds.push(seed);
    }
    seeds
}
