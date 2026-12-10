//! Merkle tree computation and the leaves of XMSS (WOTS+ public keys,
//! FIPS 205 Algorithms 5 and 6) and FORS (Algorithms 14 and 15), four
//! leaves at a time.
//!
//! [`merkle`] replaces the recursive `xmss_node` and `fors_node` of FIPS
//! 205 (Algorithms 9 and 15) by one pass over the leaves that yields the
//! root and the authentication path of a chosen leaf together (the
//! `AUTH` of Algorithms 10 and 16). Signing computes the WOTS+ signature
//! and the FORS private value of the signed leaf while generating it, so a
//! signature needs each tree computed once, and the tree root is the input
//! of the next layer without the `xmss_pkFromSig` of Algorithm 12.

use super::adrs::{self, Adrs};
use super::hasher::{Hasher, Node};
use super::params::{MAX_LEN, MAX_N, Params, W};

/// Leaves computed per block before their subtree is merged into the
/// stack: 16 (or all leaves of a smaller tree). Inside a block the lower
/// levels are hashed four nodes at a time.
const BLOCK_LOG: u32 = 4;

/// `base_2b(X, b, out_len)` (FIPS 205 Algorithm 4): `out.len()` integers of
/// `b` bits from the big-endian bit string `x`. `x` must hold at least
/// `ceil(b out.len() / 8)` bytes and `b <= 16`.
pub(super) fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let mut bytes = x.iter();
    let mut bits = 0u32;
    let mut total = 0u32;
    for o in out.iter_mut() {
        while bits < b {
            total = (total << 8) | u32::from(bytes.next().copied().unwrap_or(0));
            bits += 8;
        }
        bits -= b;
        *o = (total >> bits) & ((1 << b) - 1);
        total &= (1 << bits) - 1;
    }
}

/// The `len` base-`w` digits WOTS+ signs for the `n`-byte message `m`:
/// `len1` digits of `m` followed by the `len2 = 3` digits of the checksum
/// (FIPS 205 Algorithm 7, lines 1 to 8).
pub(super) fn wots_digits(p: &Params, m: &[u8], out: &mut [u8; MAX_LEN]) {
    let len1 = p.len1();
    let mut csum = 0u32;
    for (i, &byte) in m[..p.n].iter().enumerate() {
        let (hi, lo) = (byte >> 4, byte & 15);
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        csum += 2 * (W - 1) - u32::from(hi) - u32::from(lo);
    }
    // csum < 2^12: `csum << 4` as two bytes, read as three digits, is the
    // three nibbles of `csum`.
    for (k, o) in out[len1..len1 + 3].iter_mut().enumerate() {
        // A nibble fits a u8.
        #[allow(clippy::cast_possible_truncation)]
        {
            *o = ((csum >> (8 - 4 * k)) & 15) as u8;
        }
    }
}

/// A Merkle tree to compute: its height, the global index of its first
/// leaf (FORS trees share one index space, Algorithm 15), the address of
/// its inner nodes (type `TREE` or `FORS_TREE`; height and index are set
/// per node) and the leaf whose authentication path is wanted.
pub(super) struct Tree {
    pub(super) height: u32,
    pub(super) offset: u32,
    pub(super) node_adrs: Adrs,
    pub(super) target: Option<u32>,
}

/// Computes the root of `tree` into `root` and, if it has a target leaf,
/// writes that leaf's authentication path (`height` nodes of `n` bytes,
/// lowest first) to `auth`. `leaves(hs, first, out)` must compute leaves
/// `first .. first + 4` (local indices) into `out`.
pub(super) fn merkle<H: Hasher>(
    hs: &mut H,
    n: usize,
    tree: &Tree,
    auth: &mut [u8],
    mut leaves: impl FnMut(&mut H, u32, &mut [Node; 4]),
    root: &mut Node,
) {
    let height = tree.height;
    debug_assert!(height >= 2);
    let block_log = height.min(BLOCK_LOG);
    let block = 1u32 << block_log;
    // The sibling of the target's ancestor at level `z`.
    let sibling = |z: u32| tree.target.map(|t| (t >> z) ^ 1);
    let mut record = |z: u32, index: u32, node: &Node| {
        if z < height && sibling(z) == Some(index) {
            let at = z as usize * n;
            auth[at..at + n].copy_from_slice(&node[..n]);
        }
    };
    let node_adrs = |z: u32, index: u32| {
        let mut a = tree.node_adrs;
        a.set_tree_height(z);
        a.set_tree_index((tree.offset >> z) + index);
        a
    };

    let mut buf = [[0u8; MAX_N]; 1 << BLOCK_LOG];
    // Subtree roots waiting for their sibling: (node, level, index).
    let mut stack = [([0u8; MAX_N], 0u32, 0u32); 16];
    let mut sp = 0;
    let mut four = [[0u8; MAX_N]; 4];
    for start in (0..1u32 << height).step_by(block as usize) {
        for q in (0..block).step_by(4) {
            leaves(hs, start + q, &mut four);
            buf[q as usize..q as usize + 4].copy_from_slice(&four);
        }
        for (q, node) in buf[..block as usize].iter().enumerate() {
            // `q < 16`.
            #[allow(clippy::cast_possible_truncation)]
            record(0, start + q as u32, node);
        }
        for z in 1..=block_log {
            let count = (block >> z) as usize;
            let base = start >> z;
            if count >= 4 {
                for j in (0..count).step_by(4) {
                    // `j + l < 16`.
                    #[allow(clippy::cast_possible_truncation)]
                    let adrs = core::array::from_fn(|l| node_adrs(z, base + (j + l) as u32));
                    let l = core::array::from_fn(|l| &buf[2 * (j + l)][..n]);
                    let r = core::array::from_fn(|l| &buf[2 * (j + l) + 1][..n]);
                    hs.h_x4(&adrs, l, r, &mut four);
                    buf[j..j + 4].copy_from_slice(&four);
                }
            } else {
                for j in 0..count {
                    #[allow(clippy::cast_possible_truncation)]
                    let adrs = node_adrs(z, base + j as u32);
                    let (l, r) = (buf[2 * j], buf[2 * j + 1]);
                    hs.h(&adrs, &l[..n], &r[..n], &mut buf[j]);
                }
            }
            for (j, node) in buf[..count].iter().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                record(z, base + j as u32, node);
            }
        }
        stack[sp] = (buf[0], block_log, start >> block_log);
        sp += 1;
        while sp >= 2 && stack[sp - 1].1 == stack[sp - 2].1 {
            let (r, z, _) = stack[sp - 1];
            let (l, _, li) = stack[sp - 2];
            let index = li >> 1;
            let mut parent = [0u8; MAX_N];
            hs.h(&node_adrs(z + 1, index), &l[..n], &r[..n], &mut parent);
            record(z + 1, index, &parent);
            sp -= 1;
            stack[sp - 1] = (parent, z + 1, index);
        }
    }
    debug_assert!(sp == 1 && stack[0].1 == height);
    *root = stack[0].0;
}

/// The WOTS+ signature to extract while computing the leaves of an XMSS
/// tree: the leaf that signs, the digits it signs and where the `len`
/// chain values go.
pub(super) struct WotsCapture<'a> {
    pub(super) leaf: u32,
    pub(super) digits: &'a [u8; MAX_LEN],
    pub(super) sig: &'a mut [u8],
}

/// Space for the chain ends of four WOTS+ public keys.
pub(super) type WotsBuf = [[u8; MAX_LEN * MAX_N]; 4];

/// WOTS+ public keys `first .. first + 4` of the XMSS tree at `base`
/// (layer and tree address set), compressed with `T_len` into `out`
/// (`wots_pkGen`, Algorithm 6, four at a time). If `capture` names one of
/// these leaves, its signature of `capture.digits` (`wots_sign`, Algorithm
/// 7) is written on the way: chain `i` of that leaf passes the value to
/// sign after `digits[i]` steps.
pub(super) fn wots_leaves_x4<H: Hasher>(
    hs: &mut H,
    p: &Params,
    base: &Adrs,
    first: u32,
    capture: Option<&mut WotsCapture<'_>>,
    ends: &mut WotsBuf,
    out: &mut [Node; 4],
) {
    let (n, len) = (p.n, p.len());
    // `l < 4`.
    #[allow(clippy::cast_possible_truncation)]
    let keypair = |l: usize| first + l as u32;
    let mut prf_adrs: [Adrs; 4] =
        core::array::from_fn(|l| base.with_type_keypair(adrs::WOTS_PRF, keypair(l)));
    let mut adrs: [Adrs; 4] =
        core::array::from_fn(|l| base.with_type_keypair(adrs::WOTS_HASH, keypair(l)));
    let capture = capture.and_then(|c| {
        let lane = c.leaf.checked_sub(first).filter(|&d| d < 4)?;
        Some((lane as usize, c))
    });
    let (cap_lane, mut cap) = match capture {
        Some((lane, c)) => (lane, Some(c)),
        None => (0, None),
    };
    let mut x = [[0u8; MAX_N]; 4];
    for i in 0..len {
        // `i < len <= 67`.
        #[allow(clippy::cast_possible_truncation)]
        let chain = i as u32;
        for a in &mut prf_adrs {
            a.set_chain(chain);
        }
        hs.prf_x4(&prf_adrs, &mut x);
        for a in &mut adrs {
            a.set_chain(chain);
        }
        let digit = cap.as_ref().map(|c| u32::from(c.digits[i]));
        for j in 0..W - 1 {
            if digit == Some(j)
                && let Some(c) = cap.as_mut()
            {
                c.sig[i * n..(i + 1) * n].copy_from_slice(&x[cap_lane][..n]);
            }
            for a in &mut adrs {
                a.set_hash(j);
            }
            hs.f_x4(&adrs, &mut x);
        }
        if digit == Some(W - 1)
            && let Some(c) = cap.as_mut()
        {
            c.sig[i * n..(i + 1) * n].copy_from_slice(&x[cap_lane][..n]);
        }
        for (e, v) in ends.iter_mut().zip(&x) {
            e[i * n..(i + 1) * n].copy_from_slice(&v[..n]);
        }
    }
    let pk_adrs: [Adrs; 4] =
        core::array::from_fn(|l| base.with_type_keypair(adrs::WOTS_PK, keypair(l)));
    let data = core::array::from_fn(|l| &ends[l][..len * n]);
    hs.t_x4(&pk_adrs, data, out);
}

/// FORS leaves `first .. first + 4` of the tree whose first leaf has the
/// global index `offset` (`fors_skGen` and the leaf case of `fors_node`,
/// Algorithms 14 and 15, four at a time). `fors_adrs` has type
/// `FORS_TREE` and the key pair address. If `capture` names one of these
/// leaves (local index), its private value is written to the given slice.
pub(super) fn fors_leaves_x4<H: Hasher>(
    hs: &mut H,
    n: usize,
    fors_adrs: &Adrs,
    offset: u32,
    first: u32,
    capture: Option<(u32, &mut [u8])>,
    out: &mut [Node; 4],
) {
    // `l < 4`.
    #[allow(clippy::cast_possible_truncation)]
    let index = |l: usize| offset + first + l as u32;
    let prf_adrs: [Adrs; 4] = core::array::from_fn(|l| {
        let mut a = fors_adrs.with_type_keypair(adrs::FORS_PRF, fors_adrs.keypair());
        a.set_tree_index(index(l));
        a
    });
    hs.prf_x4(&prf_adrs, out);
    if let Some((leaf, sk)) = capture
        && let Some(lane) = leaf.checked_sub(first).filter(|&d| d < 4)
    {
        sk.copy_from_slice(&out[lane as usize][..n]);
    }
    let adrs: [Adrs; 4] = core::array::from_fn(|l| {
        let mut a = *fors_adrs;
        a.set_tree_height(0);
        a.set_tree_index(index(l));
        a
    });
    hs.f_x4(&adrs, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_2b_matches_bit_string() {
        let x = [0b1011_0011, 0b0101_1100, 0xff, 0x00];
        let mut out = [0u32; 5];
        base_2b(&x, 6, &mut out);
        assert_eq!(out, [0b101100, 0b110101, 0b110011, 0b111111, 0]);
        let mut out = [0u32; 2];
        base_2b(&x, 12, &mut out);
        assert_eq!(out, [0xb35, 0xcff]);
        let mut out = [0u32; 8];
        base_2b(&x, 4, &mut out);
        assert_eq!(out, [0xb, 3, 5, 0xc, 0xf, 0xf, 0, 0]);
    }
}
