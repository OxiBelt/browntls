//! The SHAKE instantiation (FIPS 205 §11.1): every function is SHAKE256
//! over the concatenation of its inputs.
//!
//! The tweakable hash inputs `PK.seed || ADRS || M` are whole 64-bit
//! Keccak lanes (`n` is 16, 24 or 32 and `ADRS` 32 bytes), so they are
//! absorbed lane by lane straight into the state, without a byte buffer:
//! `F`, `H` and `PRF` fit one 136-byte block and cost one permutation.
//! The batched forms absorb four inputs into the lane-major state of the
//! four-way Keccak-f\[1600\] backends ([`crate::hash::sha3::keccak_f1600_x4`]
//! and its AVX2, AVX-512VL, Advanced SIMD, SHA3 and RVV implementations)
//! and cost one batched permutation per block. The backends are selected
//! once per operation.

use super::adrs::Adrs;
use super::hasher::{Hasher, Node};
use super::params::Params;
use crate::hash::{KeccakBackend, KeccakX4Backend, Shake256};
use crate::zeroize::zeroize_u64;

/// SHAKE256 rate in lanes (136 bytes).
const RATE_LANES: usize = 17;
/// SHAKE domain separation and first padding bit, in the low byte of the
/// lane following the input.
const DS: u64 = 0x1f;
/// Last padding bit, in the top byte of the last lane of the block.
const PAD_END: u64 = 0x80 << 56;

/// Four Keccak states in lane-major order (`s[lane][instance]`).
type StateX4 = [[u64; 4]; 25];

/// The little-endian lanes of `bytes` (a multiple of 8 bytes long).
fn lanes(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    debug_assert!(bytes.len().is_multiple_of(8));
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
}

/// Writes the first `out.len()` bytes (a multiple of 8) of the state whose
/// lane `i` is `lane(i)` to `out`.
fn squeeze(out: &mut [u8], lane: impl Fn(usize) -> u64) {
    for (i, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = lane(i).to_le_bytes();
    }
}

/// The SHAKE tweakable hash functions of one operation.
pub(super) struct Shake {
    n: usize,
    /// `PK.seed` as `n / 8` lanes.
    seed: [u64; 4],
    /// `SK.seed` as `n / 8` lanes.
    sk: [u64; 4],
    b1: KeccakBackend,
    b4: KeccakX4Backend,
    /// The state of the latest scalar call (may hold `SK.seed`).
    st: [u64; 25],
    /// The states of the latest batched call.
    st4: StateX4,
}

impl Drop for Shake {
    fn drop(&mut self) {
        zeroize_u64(&mut self.sk);
        zeroize_u64(&mut self.st);
        zeroize_u64(self.st4.as_flattened_mut());
    }
}

/// SHAKE256 of the lanes of `input` into the first `n` bytes of `out`, on
/// the scalar state `st`.
fn absorb_squeeze(
    st: &mut [u64; 25],
    b: KeccakBackend,
    n: usize,
    input: impl Iterator<Item = u64>,
    out: &mut [u8],
) {
    *st = [0; 25];
    let mut pos = 0;
    for v in input {
        st[pos] ^= v;
        pos += 1;
        if pos == RATE_LANES {
            b.permute(st);
            pos = 0;
        }
    }
    st[pos] ^= DS;
    st[RATE_LANES - 1] ^= PAD_END;
    b.permute(st);
    squeeze(&mut out[..n], |i| st[i]);
}

/// Four SHAKE256 computations on inputs with the same number of lanes, on
/// the batched state `st`.
fn absorb_squeeze_x4<I: Iterator<Item = u64>>(
    st: &mut StateX4,
    b: KeccakX4Backend,
    n: usize,
    inputs: [I; 4],
    out: &mut [Node; 4],
) {
    *st = [[0; 4]; 25];
    let [i0, mut i1, mut i2, mut i3] = inputs;
    let mut pos = 0;
    for v0 in i0 {
        // The inputs have equal lengths, so the others have a lane too.
        let lane = [
            v0,
            i1.next().unwrap_or(0),
            i2.next().unwrap_or(0),
            i3.next().unwrap_or(0),
        ];
        for (s, v) in st[pos].iter_mut().zip(lane) {
            *s ^= v;
        }
        pos += 1;
        if pos == RATE_LANES {
            b.permute(st);
            pos = 0;
        }
    }
    debug_assert!(i1.next().is_none() && i2.next().is_none() && i3.next().is_none());
    for j in 0..4 {
        st[pos][j] ^= DS;
        st[RATE_LANES - 1][j] ^= PAD_END;
    }
    b.permute(st);
    for (j, o) in out.iter_mut().enumerate() {
        squeeze(&mut o[..n], |i| st[i][j]);
    }
}

/// The lanes of `PK.seed || adrs || data`.
fn input<'a>(
    seed: &'a [u64],
    adrs: &Adrs,
    data: impl Iterator<Item = u64> + 'a,
) -> impl Iterator<Item = u64> + 'a {
    seed.iter().copied().chain(adrs.lanes()).chain(data)
}

/// The first `k` lanes of `x`.
fn node_lanes(x: &Node, k: usize) -> [u64; 4] {
    let mut v = [0u64; 4];
    for (v, c) in v.iter_mut().zip(x[..8 * k].as_chunks::<8>().0) {
        *v = u64::from_le_bytes(*c);
    }
    v
}

impl Hasher for Shake {
    fn new(p: &Params, pk_seed: &[u8], sk_seed: Option<&[u8]>) -> Self {
        let mut seed = [0u64; 4];
        for (s, v) in seed.iter_mut().zip(lanes(pk_seed)) {
            *s = v;
        }
        // `SK.seed` is copied into the hasher itself, which wipes it on
        // drop, rather than into a local.
        let mut h = Self {
            n: p.n,
            seed,
            sk: [0; 4],
            b1: crate::accel::select::<KeccakBackend>(),
            b4: crate::accel::select::<KeccakX4Backend>(),
            st: [0; 25],
            st4: [[0; 4]; 25],
        };
        if let Some(sk_seed) = sk_seed {
            for (s, v) in h.sk.iter_mut().zip(lanes(sk_seed)) {
                *s = v;
            }
        }
        h
    }

    fn f(&mut self, adrs: &Adrs, x: &mut Node) {
        let k = self.n / 8;
        // `x` may be a secret WOTS+ chain value or FORS private value.
        let mut m = node_lanes(x, k);
        absorb_squeeze(
            &mut self.st,
            self.b1,
            self.n,
            input(&self.seed[..k], adrs, m[..k].iter().copied()),
            x,
        );
        zeroize_u64(&mut m);
    }

    fn h(&mut self, adrs: &Adrs, l: &[u8], r: &[u8], out: &mut Node) {
        let k = self.n / 8;
        let data = lanes(l).chain(lanes(r));
        absorb_squeeze(
            &mut self.st,
            self.b1,
            self.n,
            input(&self.seed[..k], adrs, data),
            out,
        );
    }

    fn prf(&mut self, adrs: &Adrs, out: &mut Node) {
        let k = self.n / 8;
        let data = self.sk[..k].iter().copied();
        absorb_squeeze(
            &mut self.st,
            self.b1,
            self.n,
            input(&self.seed[..k], adrs, data),
            out,
        );
    }

    fn t(&mut self, adrs: &Adrs, data: &[u8], out: &mut Node) {
        let k = self.n / 8;
        let data = lanes(data);
        absorb_squeeze(
            &mut self.st,
            self.b1,
            self.n,
            input(&self.seed[..k], adrs, data),
            out,
        );
    }

    fn f_x4(&mut self, adrs: &[Adrs; 4], x: &mut [Node; 4]) {
        let k = self.n / 8;
        // As in `f`, the lanes may hold secret values.
        let mut m: [[u64; 4]; 4] = core::array::from_fn(|j| node_lanes(&x[j], k));
        let seed = &self.seed[..k];
        let inputs: [_; 4] =
            core::array::from_fn(|j| input(seed, &adrs[j], m[j][..k].iter().copied()));
        absorb_squeeze_x4(&mut self.st4, self.b4, self.n, inputs, x);
        zeroize_u64(m.as_flattened_mut());
    }

    fn h_x4(&mut self, adrs: &[Adrs; 4], l: [&[u8]; 4], r: [&[u8]; 4], out: &mut [Node; 4]) {
        let k = self.n / 8;
        let seed = &self.seed[..k];
        let inputs: [_; 4] =
            core::array::from_fn(|j| input(seed, &adrs[j], lanes(l[j]).chain(lanes(r[j]))));
        absorb_squeeze_x4(&mut self.st4, self.b4, self.n, inputs, out);
    }

    fn prf_x4(&mut self, adrs: &[Adrs; 4], out: &mut [Node; 4]) {
        let k = self.n / 8;
        let (seed, sk) = (&self.seed[..k], &self.sk[..k]);
        let inputs: [_; 4] = core::array::from_fn(|j| input(seed, &adrs[j], sk.iter().copied()));
        absorb_squeeze_x4(&mut self.st4, self.b4, self.n, inputs, out);
    }

    fn t_x4(&mut self, adrs: &[Adrs; 4], data: [&[u8]; 4], out: &mut [Node; 4]) {
        let k = self.n / 8;
        let seed = &self.seed[..k];
        let inputs: [_; 4] = core::array::from_fn(|j| input(seed, &adrs[j], lanes(data[j])));
        absorb_squeeze_x4(&mut self.st4, self.b4, self.n, inputs, out);
    }
}

/// SHAKE256 over the concatenation of `parts` into `out`.
fn shake256(parts: &[&[u8]], msg: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::new();
    for p in parts.iter().chain(msg) {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

/// `H_msg(R, PK.seed, PK.root, M) = SHAKE256(R || PK.seed || PK.root || M,
/// 8m)`.
pub(super) fn h_msg(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]) {
    shake256(&[r, pk_seed, pk_root], msg, out);
}

/// `PRF_msg(SK.prf, opt_rand, M) = SHAKE256(SK.prf || opt_rand || M, 8n)`.
pub(super) fn prf_msg(sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]], out: &mut [u8]) {
    shake256(&[sk_prf, opt_rand], msg, out);
}
