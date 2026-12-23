//! Seeds of `tls_tokio_pool`: together they reach every public function of
//! `browntls_tokio::pool` and the pool options of the streams.

use super::messages::MessageOp;
use super::{END, QueryOp};

/// Query operations: a full queue, turns by priority, a query that leaves
/// before and after its grant.
fn queries(flags: u8, waiting: u8) -> Vec<u8> {
    let mut out = vec![flags, waiting];
    let acquire = |out: &mut Vec<u8>, priority: i8| {
        out.extend_from_slice(&[QueryOp::Acquire as u8, priority as u8]);
    };
    acquire(&mut out, 0);
    for priority in [3, -7, 3, 100, -128] {
        acquire(&mut out, priority);
    }
    out.extend_from_slice(&[QueryOp::Leave as u8, 1]);
    out.extend_from_slice(&[QueryOp::Release as u8, 0]);
    for slot in 0..4 {
        out.extend_from_slice(&[QueryOp::Poll as u8, slot]);
    }
    out.extend_from_slice(&[QueryOp::Leave as u8, 0]);
    for _ in 0..4 {
        out.extend_from_slice(&[QueryOp::Release as u8, 0]);
        out.extend_from_slice(&[QueryOp::Poll as u8, 0]);
        out.extend_from_slice(&[QueryOp::Poll as u8, 1]);
    }
    out.push(END);
    out
}

/// Message operations (`messages.rs`): contexts taken, used, given back
/// and cleared; queries that seal and open, damaged, with a short key,
/// while a permit is held and after.
fn messages(contexts: u8, flags: u8, waiting: u8, own: u8) -> Vec<u8> {
    let mut out = vec![contexts, flags, waiting, own];
    let op = |out: &mut Vec<u8>, op: MessageOp, args: &[u8]| {
        out.push(op as u8);
        out.extend_from_slice(args);
    };
    for (algorithm, key) in [(0, 0), (2, 1), (3, 0x80), (4, 2), (1, 3), (2, 1)] {
        op(&mut out, MessageOp::Take, &[algorithm, key]);
    }
    for index in 0..4 {
        op(
            &mut out,
            MessageOp::Use,
            &[index, index * 40, 9, index * 5 + 1],
        );
    }
    op(&mut out, MessageOp::Give, &[1]);
    op(&mut out, MessageOp::Give, &[0]);
    op(&mut out, MessageOp::Take, &[2, 1]);
    op(&mut out, MessageOp::Clear, &[]);
    op(&mut out, MessageOp::Give, &[0]);
    // Queries at once, then while every permit is held.
    op(&mut out, MessageOp::Query, &[0, 0, 0, 3, 10]);
    op(&mut out, MessageOp::Query, &[2, 1, 1, 0xf0, 20]);
    op(&mut out, MessageOp::Await, &[0, 0]);
    op(&mut out, MessageOp::Await, &[0, 0]);
    op(&mut out, MessageOp::Hold, &[]);
    op(&mut out, MessageOp::Hold, &[]);
    op(&mut out, MessageOp::Query, &[3, 2, 0x13, 1, 0]);
    op(&mut out, MessageOp::Query, &[4, 3, 0, 9, 200]);
    op(&mut out, MessageOp::Query, &[1, 0, 4, 2, 5]);
    op(&mut out, MessageOp::Query, &[0, 1, 1, 7, 1]);
    op(&mut out, MessageOp::Await, &[1, 0]);
    op(&mut out, MessageOp::Await, &[2, 1]);
    op(&mut out, MessageOp::Release, &[0]);
    op(&mut out, MessageOp::Query, &[2, 2, 0, 0x80, 2]);
    out.push(END);
    out
}

/// Stream operations (`streams.rs`): writes and reads in turns, with permits
/// held and given back, new priorities and pools.
fn streams(mode: u8) -> Vec<u8> {
    // One permit, two waiting at most; priorities 5 and -2.
    let mut out = vec![mode, 0, 2, 5, 0xfe];
    let op = |out: &mut Vec<u8>, op: u8, side: u8, args: &[u8]| {
        out.push(op);
        out.push(side);
        out.extend_from_slice(args);
    };
    for side in 0..2 {
        op(&mut out, 0, side, &[40]);
        op(&mut out, 2, side, &[]);
        op(&mut out, 1, 1 - side, &[side]);
    }
    // A permit held: the streams wait, then go on.
    op(&mut out, 3, 0, &[]);
    op(&mut out, 0, 0, &[3]);
    op(&mut out, 1, 1, &[0]);
    op(&mut out, 0, 1, &[7]);
    op(&mut out, 0, 0, &[1]);
    op(&mut out, 5, 0, &[0x40]);
    op(&mut out, 4, 0, &[]);
    op(&mut out, 0, 0, &[3]);
    op(&mut out, 2, 0, &[]);
    op(&mut out, 1, 1, &[1]);
    // Out of the pool and back.
    op(&mut out, 6, 1, &[0, 0]);
    op(&mut out, 5, 1, &[1]);
    op(&mut out, 6, 1, &[1, 9]);
    op(&mut out, 0, 1, &[20]);
    op(&mut out, 2, 1, &[]);
    op(&mut out, 1, 0, &[0]);
    op(&mut out, 6, 0, &[0, 0]);
    op(&mut out, 0, 0, &[9]);
    op(&mut out, 6, 0, &[1, 0xf9]);
    op(&mut out, 0, 0, &[4]);
    op(&mut out, 2, 0, &[]);
    op(&mut out, 1, 1, &[0]);
    out
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let cases = [
        (0, 4, 0, [1, 0, 9, 0]),
        (4, 2, 3 | 8, [2, 1, 1, 1]),
        (1, 0, 5 | 8 | 0x10, [0, 4, 0, 0]),
        (2, 1, 6 | 8 | 0x30, [4, 0, 2, 1]),
        (0, 9, 7, [3, 5, 9, 0]),
    ];
    for (flags, waiting, mode, [contexts, pool, max, own]) in cases {
        seeds.push(
            [
                queries(flags, waiting),
                messages(contexts, pool, max, own),
                streams(mode),
            ]
            .concat(),
        );
    }
    seeds
}
