//! Fixed API programs; all cryptography and transport remain genuine.

use crate::input::put_short_field;

/// Inputs covering all constructors and actions without relying on mutations.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    // Cross-provider connections, every key type, small-MTU fragmentation,
    // all constructors, and each terminal action. Bit 4 tests rejected
    // sockets/configuration before the genuine session starts.
    let mut seeds: Vec<_> = [
        (0, 0x10, 2, 11),
        (1, 3, 0, 12),
        (2, 5, 1, 13),
        (3, 10, 2, 14),
    ]
    .into_iter()
    .map(|(constructor, flags, mtu, terminal)| {
        let mut seed = vec![constructor, flags, mtu];
        for (op, data) in [
            (0, b"one client record".as_slice()),
            (1, b"one server record".as_slice()),
            (2, b"retained across a short buffer".as_slice()),
            (0, b"".as_slice()),
            (1, b"".as_slice()),
            (15, b"queued separately".as_slice()),
        ] {
            seed.push(op);
            put_short_field(&mut seed, data);
        }
        seed.extend_from_slice(&[
            3, 0, // zero API deadlines
            3, 2, // positive elapsed deadlines, then reset to None
            4, // poll and cancel idle receive and event futures
            5, 0, // traffic key refresh through the server's connection
            5, 1, // ... through the server's own call
            5, 2, // ... through the client's own call
            6, // established accessors and matching exporters
            7, 0, 0,  // clamp limits to one; retain established peer
            8,  // both oversized send rejections, then usable traffic
            9,  // unknown-address queries and operation rejection
            10, // repeated complete_handshake on an established client
            terminal,
        ]);
        seed
    })
    .collect();
    seeds.extend(session_seeds());
    // Both selection policies and both receiving-CID directions.
    for constructor in 0..4 {
        seeds.push(vec![constructor, 0x40, 2]);
    }
    // Spare CIDs for the replacement socket, without and with client IDs.
    for constructor in [1, 2] {
        seeds.push(vec![constructor, 0x50, 2]);
    }
    seeds.extend(pha_seeds());
    seeds.extend(ech_seeds());
    seeds.extend(ech_split_seeds());
    seeds.extend(early_seeds());
    seeds
}

/// Replayed by both the fuzzer and the reusable session contract test.
pub(super) fn session_seeds() -> Vec<Vec<u8>> {
    [
        (0, 0x30, 2, &[8][..]),       // remote close, other peer survives
        (1, 0x23, 0, &[7, 0x19][..]), // stop admissions, close second peer
        (2, 0x25, 0, &[10][..]),      // cancel driver with live handles
        (3, 0x2a, 1, &[11][..]),      // drop handle, then driver shutdown
        (0, 0x21, 1, &[7][..]),       // idle checks after listener drop
        (0, 0x30, 2, &[13; 9][..]),   // more KeyUpdates than requests allowed
    ]
    .into_iter()
    .map(|(constructor, flags, mtu, tail)| {
        let mut seed = vec![constructor, flags, mtu];
        for (op, data) in [
            (0, b"session input".as_slice()),
            (1, b"session output".as_slice()),
            (2, &[0x6b; 255][..]),
        ] {
            seed.push(op);
            put_short_field(&mut seed, data);
        }
        seed.extend_from_slice(&[
            13, // a KeyUpdate and data, then empty datagrams both ways
            3,  // cancel receive/accept, then resume
            4,  // cancel queued send and queued/capacity-blocked close
            5,  // reject above the session byte cap, then usable traffic
            6,  // second authenticated peer (at most two per input)
            15, // exercise both distinct sessions
            12, // address and Debug accessors
            14, // cancel a queued close, then prove the session is open
        ]);
        seed.extend_from_slice(tail);
        seed
    })
    .collect()
}

/// Post-handshake client authentication: one to three requests on either
/// provider, and a client that does not offer; each with exported
/// authenticators, tampered with in two of them. In the last, live OCSP
/// lookups on either provider.
pub(super) fn pha_seeds() -> Vec<Vec<u8>> {
    [
        (0, 0x80),
        (1, 0x81),
        (2, 0x80),
        (0, 0x91),
        (1, 0x88),
        (0, 0x99),
        (1, 0x82),
        (2, 0x83),
    ]
    .into_iter()
    .map(|(constructor, flags)| vec![constructor, flags, 0])
    .collect()
}

/// Encrypted Client Hello (see `ech.rs`): the offer (none, accepted,
/// stale, GREASE) as the constructor, then the ECH retry limit, the
/// handshake limit, flooding clients and flags (a pending handshake, a
/// retransmitted first ClientHello, a lowered retry limit, an expiring
/// retry). Accepted offers flood past the retry limit next to a pending
/// handshake, also on RustCrypto; one replaces the pending handshake at
/// the handshake limit; stale keys, GREASE and no offer keep nothing.
pub(super) fn ech_seeds() -> Vec<Vec<u8>> {
    [
        (1, 0xa0, [2, 1, 4, 0x0f]),
        (1, 0xa1, [3, 0, 2, 0x03]),
        (2, 0xa0, [1, 2, 0, 0x02]),
        (3, 0xa1, [4, 1, 1, 0x01]),
        (0, 0xa0, [0, 0, 0, 0x00]),
    ]
    .into_iter()
    .map(|(offer, flags, ech)| {
        let mut seed = vec![offer, flags, 0];
        seed.extend_from_slice(&ech);
        seed
    })
    .collect()
}

/// ECH split mode (see `ech_split.rs`): split limits, queue limits, then
/// operations. Forwards relayed to the back-end server and cancelled,
/// local clients through `into_driver` and `into_parts`, first
/// ClientHellos of every offer, kept forwards that time out, a forward
/// replaced at the limit, and junk, on both providers. Then, with the
/// smallest limits, ten forwards and ten local clients: each completes at
/// once, as one queued transmission burst keeps every flight whole. With
/// connection ID routing, copies of a client's ID from another address and
/// moves to a new socket, with room for paths and without, also after the
/// back-end server changed keys, and under the new-path rate limits. And
/// one protected relay session driven directly.
pub(super) fn ech_split_seeds() -> Vec<Vec<u8>> {
    let seeds: [(u8, &[u8]); 8] = [
        (
            0xa2,
            &[
                3, 3, 3, 1, 7, 3, 3, 3, 1, 0, 0, 2, 0, 1, 2, 1, 2, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0, 3,
                3, 3, 4, 1, 5, 0x16,
            ],
        ),
        (
            0xa3,
            &[
                0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 1, 0, 1, 1, 3, 0, 1, 1, 4, 0, 0, 0, 5, 0x16,
            ],
        ),
        // Routed (flag bit 2), three paths: a forward whose client's ID
        // is copied from another address and that moves, then one that
        // only moves.
        (
            0xa6,
            &[3, 3, 3, 7, 7, 2, 3, 3, 3, 1, 0, 0, 3, 0, 1, 1, 1, 0, 2, 2],
        ),
        // Routed, one path: the move finds no room.
        (0xa7, &[3, 3, 3, 7, 7, 0, 3, 3, 3, 1, 0, 1, 2, 3]),
        // Routed after a key change (flag bit 3): a move.
        (0xae, &[3, 3, 3, 7, 7, 2, 3, 3, 3, 1, 1, 0, 2, 2]),
        // Routed, copies then a move under rate limits: one path a day
        // per forward, then one new path a second in all.
        (0xa6, &[3, 3, 3, 7, 7, 14, 3, 3, 3, 1, 0, 0, 3, 0, 1]),
        (0xa7, &[3, 3, 3, 7, 7, 18, 3, 3, 3, 1, 1, 1, 3, 1, 2]),
        // A protected relay session driven directly (flag bit 4).
        (0xb2, &[]),
    ];
    let smallest = |flags: u8, op: u8| {
        let mut seed = vec![0, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for _ in 0..10 {
            seed.extend_from_slice(&[op, 0, 0]);
        }
        seed
    };
    seeds
        .into_iter()
        .map(|(flags, ops)| {
            let mut seed = vec![0, flags, 0];
            seed.extend_from_slice(ops);
            seed
        })
        .chain([smallest(0xa2, 1), smallest(0xa3, 2)])
        .collect()
}

/// 0-RTT (see `early.rs`): the mode (the setting and the ticket's address,
/// no setting, another address, stateless tickets) as the constructor,
/// then early datagrams and flags (the session listener, an abandoned
/// low-level handshake, its early data in the ClientHello's datagram).
/// Each mode through the event server and the sessions, on both providers,
/// and abandoned handshakes with and without early data, also sharing the
/// ClientHello's datagram.
pub(super) fn early_seeds() -> Vec<Vec<u8>> {
    [
        (0, 0xc0, [2, 0]),
        (0, 0xc1, [1, 1]),
        (1, 0xc0, [1, 0]),
        (1, 0xc1, [2, 1]),
        (2, 0xc1, [1, 0]),
        (2, 0xc0, [1, 1]),
        (3, 0xc0, [1, 0]),
        (3, 0xc1, [1, 1]),
        (0, 0xc1, [2, 2]),
        (0, 0xc0, [0, 2]),
        (1, 0xc0, [1, 2]),
        (0, 0xc0, [2, 6]),
        (1, 0xc1, [2, 6]),
    ]
    .into_iter()
    .map(|(mode, flags, early)| {
        let mut seed = vec![mode, flags, 0];
        seed.extend_from_slice(&early);
        seed
    })
    .collect()
}
