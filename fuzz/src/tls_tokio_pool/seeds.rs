//! Seeds of `tls_tokio_pool`: together they reach every public function of
//! `browntls_tokio::pool` and the pool options of the streams.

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
    for (flags, waiting, mode) in [(0, 4, 0), (4, 2, 3), (1, 0, 5), (2, 1, 6), (0, 9, 7)] {
        seeds.push([queries(flags, waiting), streams(mode)].concat());
    }
    seeds
}
