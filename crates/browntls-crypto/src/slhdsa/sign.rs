//! FORS (FIPS 205 §8), the hypertree (§7) and the internal algorithms
//! `slh_keygen_internal`, `slh_sign_internal` and `slh_verify_internal`
//! (Algorithms 18 to 20) on raw byte strings.

use super::adrs::{self, Adrs};
use super::hasher::{Hasher, Node};
use super::params::{Family, MAX_K, MAX_LEN, MAX_M, MAX_N, Params};
use super::tree::{
    Tree, WotsBuf, WotsCapture, base_2b, fors_leaves_x4, merkle, wots_digits, wots_leaves_x4,
};
use super::{sha2, shake};
use crate::Error;

/// The parts of a digest (FIPS 205 Algorithm 19, lines 7 to 12): the FORS
/// message `md`, the tree index and the leaf index.
fn split_digest<'a>(p: &Params, digest: &'a [u8]) -> (&'a [u8], u64, u32) {
    let (md, rest) = digest.split_at(p.md_len());
    let (tree, rest) = rest.split_at(p.tree_idx_len());
    let leaf = &rest[..p.leaf_idx_len()];
    let to_int = |b: &[u8]| b.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
    let tree_bits = p.h - p.hp;
    let idx_tree = if tree_bits >= 64 {
        to_int(tree)
    } else {
        to_int(tree) & ((1u64 << tree_bits) - 1)
    };
    // `h' < 32`.
    #[allow(clippy::cast_possible_truncation)]
    let idx_leaf = (to_int(leaf) & ((1u64 << p.hp) - 1)) as u32;
    (md, idx_tree, idx_leaf)
}

/// `H_msg` of the parameter set's family (`out` is `m` bytes).
fn h_msg(p: &Params, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]) {
    match p.family {
        Family::Shake => shake::h_msg(r, pk_seed, pk_root, msg, out),
        Family::Sha2Cat1 | Family::Sha2Cat35 => sha2::h_msg(p, r, pk_seed, pk_root, msg, out),
    }
}

/// `PRF_msg` of the parameter set's family (`out` is `n` bytes).
fn prf_msg(p: &Params, sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]], out: &mut [u8]) {
    match p.family {
        Family::Shake => shake::prf_msg(sk_prf, opt_rand, msg, out),
        Family::Sha2Cat1 | Family::Sha2Cat35 => sha2::prf_msg(p, sk_prf, opt_rand, msg, out),
    }
}

/// The address of XMSS tree `tree` of hypertree layer `layer`.
fn layer_adrs(layer: u32, tree: u64) -> Adrs {
    let mut a = Adrs::default();
    a.set_layer(layer);
    a.set_tree(tree);
    a
}

/// `PK.root`: the root of the top XMSS tree (`slh_keygen_internal`,
/// Algorithm 18, line 3), for `n`-byte seeds.
pub(super) fn keygen<H: Hasher>(p: &Params, sk_seed: &[u8], pk_seed: &[u8], root: &mut [u8]) {
    let mut hs = H::new(p, pk_seed, Some(sk_seed));
    let base = layer_adrs(p.d - 1, 0);
    let tree = Tree {
        height: p.hp,
        offset: 0,
        node_adrs: base.with_type_keypair(adrs::TREE, 0),
        target: None,
    };
    let mut ends: WotsBuf = [[0; MAX_LEN * MAX_N]; 4];
    let mut node = [0u8; MAX_N];
    merkle(
        &mut hs,
        p.n,
        &tree,
        &mut [],
        |hs, first, out| wots_leaves_x4(hs, p, &base, first, None, &mut ends, out),
        &mut node,
    );
    root.copy_from_slice(&node[..p.n]);
}

/// `fors_sign` (Algorithm 16) of `md` into `sig` (`k (a + 1) n` bytes),
/// and the FORS public key (`fors_pkFromSig`, Algorithm 17, from the tree
/// roots computed on the way) into `pk`.
fn fors_sign<H: Hasher>(
    hs: &mut H,
    p: &Params,
    md: &[u8],
    fors_adrs: &Adrs,
    sig: &mut [u8],
    pk: &mut Node,
) {
    let (n, a, k) = (p.n, p.a, p.k);
    let mut indices = [0u32; MAX_K];
    base_2b(md, a, &mut indices[..k]);
    let mut roots = [0u8; MAX_K * MAX_N];
    let tree_len = (a as usize + 1) * n;
    for (i, chunk) in sig[..k * tree_len].chunks_exact_mut(tree_len).enumerate() {
        let (sk, auth) = chunk.split_at_mut(n);
        // `i < k <= 35` and `a <= 14`.
        #[allow(clippy::cast_possible_truncation)]
        let offset = (i as u32) << a;
        let tree = Tree {
            height: a,
            offset,
            node_adrs: *fors_adrs,
            target: Some(indices[i]),
        };
        let target = indices[i];
        let mut root = [0u8; MAX_N];
        merkle(
            hs,
            n,
            &tree,
            auth,
            |hs, first, out| {
                fors_leaves_x4(
                    hs,
                    n,
                    fors_adrs,
                    offset,
                    first,
                    Some((target, &mut *sk)),
                    out,
                );
            },
            &mut root,
        );
        roots[i * n..(i + 1) * n].copy_from_slice(&root[..n]);
    }
    let pk_adrs = fors_adrs.with_type_keypair(adrs::FORS_ROOTS, fors_adrs.keypair());
    hs.t(&pk_adrs, &roots[..k * n], pk);
}

/// `fors_pkFromSig` (Algorithm 17), four trees at a time.
fn fors_pk_from_sig<H: Hasher>(
    hs: &mut H,
    p: &Params,
    sig: &[u8],
    md: &[u8],
    fors_adrs: &Adrs,
    pk: &mut Node,
) {
    let (n, a, k) = (p.n, p.a, p.k);
    let mut indices = [0u32; MAX_K];
    base_2b(md, a, &mut indices[..k]);
    let tree_len = (a as usize + 1) * n;
    let mut roots = [0u8; MAX_K * MAX_N];
    for group in (0..k).step_by(4) {
        // Lanes past the last tree repeat it; their results are dropped.
        let tree = |l: usize| (group + l).min(k - 1);
        // `t < k <= 35` and `a <= 14`.
        #[allow(clippy::cast_possible_truncation)]
        let leaf = |l: usize| ((tree(l) as u32) << a) + indices[tree(l)];
        let part = |l: usize| &sig[tree(l) * tree_len..(tree(l) + 1) * tree_len];
        let mut node: [Node; 4] = core::array::from_fn(|l| {
            let mut x = [0u8; MAX_N];
            x[..n].copy_from_slice(&part(l)[..n]);
            x
        });
        let mut adrs: [Adrs; 4] = [*fors_adrs; 4];
        for (l, ad) in adrs.iter_mut().enumerate() {
            ad.set_tree_height(0);
            ad.set_tree_index(leaf(l));
        }
        hs.f_x4(&adrs, &mut node);
        for j in 0..a {
            let auth = |l: usize| &part(l)[n + j as usize * n..n + (j as usize + 1) * n];
            let mut lhs = [&[][..]; 4];
            let mut rhs = [&[][..]; 4];
            for (l, ad) in adrs.iter_mut().enumerate() {
                ad.set_tree_height(j + 1);
                ad.set_tree_index(leaf(l) >> (j + 1));
                if (leaf(l) >> j) & 1 == 0 {
                    (lhs[l], rhs[l]) = (&node[l][..n], auth(l));
                } else {
                    (lhs[l], rhs[l]) = (auth(l), &node[l][..n]);
                }
            }
            let mut next = [[0u8; MAX_N]; 4];
            hs.h_x4(&adrs, lhs, rhs, &mut next);
            node = next;
        }
        for (l, v) in node.iter().enumerate().take((k - group).min(4)) {
            let t = group + l;
            roots[t * n..(t + 1) * n].copy_from_slice(&v[..n]);
        }
    }
    let pk_adrs = fors_adrs.with_type_keypair(adrs::FORS_ROOTS, fors_adrs.keypair());
    hs.t(&pk_adrs, &roots[..k * n], pk);
}

/// `ht_sign` (Algorithm 12) of `msg` into `sig` (`d (len + h') n` bytes).
/// Returns the root of the top tree, which equals `PK.root` for a
/// consistent key.
fn ht_sign<H: Hasher>(
    hs: &mut H,
    p: &Params,
    msg: &Node,
    mut idx_tree: u64,
    mut idx_leaf: u32,
    sig: &mut [u8],
    ends: &mut WotsBuf,
) -> Node {
    let n = p.n;
    let mut node = *msg;
    let wots_len = p.len() * n;
    for (layer, xsig) in (0..p.d).zip(sig.chunks_exact_mut(p.xmss_sig_len())) {
        let base = layer_adrs(layer, idx_tree);
        let (wsig, auth) = xsig.split_at_mut(wots_len);
        let mut digits = [0u8; MAX_LEN];
        wots_digits(p, &node, &mut digits);
        let mut capture = WotsCapture {
            leaf: idx_leaf,
            digits: &digits,
            sig: wsig,
        };
        let tree = Tree {
            height: p.hp,
            offset: 0,
            node_adrs: base.with_type_keypair(adrs::TREE, 0),
            target: Some(idx_leaf),
        };
        merkle(
            hs,
            n,
            &tree,
            auth,
            |hs, first, out| wots_leaves_x4(hs, p, &base, first, Some(&mut capture), ends, out),
            &mut node,
        );
        // `h' < 32`.
        #[allow(clippy::cast_possible_truncation)]
        {
            idx_leaf = (idx_tree & ((1 << p.hp) - 1)) as u32;
        }
        idx_tree >>= p.hp;
    }
    node
}

/// `wots_pkFromSig` (Algorithm 8): the chains are completed four at a
/// time, a lane taking the next unfinished chain as soon as its own ends.
fn wots_pk_from_sig<H: Hasher>(
    hs: &mut H,
    p: &Params,
    base: &Adrs,
    leaf: u32,
    sig: &[u8],
    msg: &Node,
    pk: &mut Node,
) {
    let (n, len) = (p.n, p.len());
    let mut digits = [0u8; MAX_LEN];
    wots_digits(p, msg, &mut digits);
    let mut ends = [0u8; MAX_LEN * MAX_N];
    let mut adrs = [base.with_type_keypair(adrs::WOTS_HASH, leaf); 4];
    let mut x = [[0u8; MAX_N]; 4];
    // Per lane: (chain, next hash address), or None when idle.
    let mut lanes: [Option<(usize, u32)>; 4] = [None; 4];
    let mut next = 0;
    loop {
        for (l, lane) in lanes.iter_mut().enumerate() {
            while lane.is_none() && next < len {
                let (i, d) = (next, u32::from(digits[next]));
                next += 1;
                let value = &sig[i * n..(i + 1) * n];
                if d == super::params::W - 1 {
                    ends[i * n..(i + 1) * n].copy_from_slice(value);
                } else {
                    x[l][..n].copy_from_slice(value);
                    *lane = Some((i, d));
                }
            }
        }
        if lanes.iter().all(Option::is_none) {
            break;
        }
        for (a, lane) in adrs.iter_mut().zip(&lanes) {
            if let Some((i, j)) = *lane {
                // `i < len <= 67`.
                #[allow(clippy::cast_possible_truncation)]
                a.set_chain(i as u32);
                a.set_hash(j);
            }
        }
        hs.f_x4(&adrs, &mut x);
        for (lane, v) in lanes.iter_mut().zip(&x) {
            if let Some((i, j)) = *lane {
                if j + 1 == super::params::W - 1 {
                    ends[i * n..(i + 1) * n].copy_from_slice(&v[..n]);
                    *lane = None;
                } else {
                    *lane = Some((i, j + 1));
                }
            }
        }
    }
    let pk_adrs = base.with_type_keypair(adrs::WOTS_PK, leaf);
    hs.t(&pk_adrs, &ends[..len * n], pk);
}

/// `ht_verify` (Algorithm 13) without the final comparison: the root the
/// signature `sig` of `msg` leads to.
fn ht_root<H: Hasher>(
    hs: &mut H,
    p: &Params,
    msg: &Node,
    mut idx_tree: u64,
    mut idx_leaf: u32,
    sig: &[u8],
) -> Node {
    let n = p.n;
    let wots_len = p.len() * n;
    let mut node = *msg;
    for (layer, xsig) in (0..p.d).zip(sig.chunks_exact(p.xmss_sig_len())) {
        let base = layer_adrs(layer, idx_tree);
        let (wsig, auth) = xsig.split_at(wots_len);
        let mut leaf = [0u8; MAX_N];
        wots_pk_from_sig(hs, p, &base, idx_leaf, wsig, &node, &mut leaf);
        // `xmss_pkFromSig` (Algorithm 11).
        let mut a = base.with_type_keypair(adrs::TREE, 0);
        node = leaf;
        for (z, sib) in (0..p.hp).zip(auth.chunks_exact(n)) {
            a.set_tree_height(z + 1);
            a.set_tree_index(idx_leaf >> (z + 1));
            let cur = node;
            if (idx_leaf >> z) & 1 == 0 {
                hs.h(&a, &cur[..n], sib, &mut node);
            } else {
                hs.h(&a, sib, &cur[..n], &mut node);
            }
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            idx_leaf = (idx_tree & ((1 << p.hp) - 1)) as u32;
        }
        idx_tree >>= p.hp;
    }
    node
}

/// `slh_sign_internal` (Algorithm 19) of the message `msg` (the
/// concatenation of its parts) with the private key `sk` (`4 n` bytes) and
/// `opt_rand` (`n` bytes) into `sig` (exactly the signature length).
///
/// # Errors
///
/// [`Error::InvalidKey`] if the top tree root does not equal the key's
/// `PK.root` (an inconsistent key, or a fault during signing); `sig` is
/// then zeroed.
pub(super) fn sign<H: Hasher>(
    p: &Params,
    msg: &[&[u8]],
    sk: &[u8],
    opt_rand: &[u8],
    sig: &mut [u8],
) -> Result<(), Error> {
    let n = p.n;
    let (sk_seed, rest) = sk.split_at(n);
    let (sk_prf, rest) = rest.split_at(n);
    let (pk_seed, pk_root) = rest.split_at(n);
    let (r, rest) = sig.split_at_mut(n);
    let (fors_sig, ht_sig) = rest.split_at_mut(p.fors_sig_len());
    prf_msg(p, sk_prf, opt_rand, msg, r);
    let mut digest = [0u8; MAX_M];
    h_msg(p, r, pk_seed, pk_root, msg, &mut digest[..p.m]);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest[..p.m]);

    let mut hs = H::new(p, pk_seed, Some(sk_seed));
    let fors_adrs = layer_adrs(0, idx_tree).with_type_keypair(adrs::FORS_TREE, idx_leaf);
    let mut fors_pk = [0u8; MAX_N];
    fors_sign(&mut hs, p, md, &fors_adrs, fors_sig, &mut fors_pk);
    let mut ends: WotsBuf = [[0; MAX_LEN * MAX_N]; 4];
    let root = ht_sign(&mut hs, p, &fors_pk, idx_tree, idx_leaf, ht_sig, &mut ends);
    // Both roots are public.
    if root[..n] != *pk_root {
        crate::zeroize::zeroize_bytes(sig);
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// `slh_verify_internal` (Algorithm 20) for a signature and public key of
/// the exact lengths.
pub(super) fn verify<H: Hasher>(p: &Params, msg: &[&[u8]], sig: &[u8], pk: &[u8]) -> bool {
    let n = p.n;
    let (pk_seed, pk_root) = pk.split_at(n);
    let (r, rest) = sig.split_at(n);
    let (fors_sig, ht_sig) = rest.split_at(p.fors_sig_len());
    let mut digest = [0u8; MAX_M];
    h_msg(p, r, pk_seed, pk_root, msg, &mut digest[..p.m]);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest[..p.m]);

    let mut hs = H::new(p, pk_seed, None);
    let fors_adrs = layer_adrs(0, idx_tree).with_type_keypair(adrs::FORS_TREE, idx_leaf);
    let mut fors_pk = [0u8; MAX_N];
    fors_pk_from_sig(&mut hs, p, fors_sig, md, &fors_adrs, &mut fors_pk);
    let root = ht_root(&mut hs, p, &fors_pk, idx_tree, idx_leaf, ht_sig);
    root[..n] == *pk_root
}
