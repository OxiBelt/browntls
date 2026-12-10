//! The SHA2 instantiation (FIPS 205 §11.2): `F` and `PRF` on SHA-256; `H`
//! and `T_l` on SHA-256 at security category 1 and on SHA-512 at
//! categories 3 and 5; `H_msg` as MGF1 over SHA-256 or SHA-512 and
//! `PRF_msg` as HMAC-SHA-256 or HMAC-SHA-512.
//!
//! Every tweakable hash input starts with `PK.seed` padded with zeros to a
//! full block (64 bytes for SHA-256, 128 for SHA-512). The chaining values
//! after that block are computed once per operation, so `F`, `PRF` and `H`
//! cost exactly one compression each: the rest of their input (the 22-byte
//! compressed address and at most 64 bytes) always fits one block together
//! with the padding. The compression backends are selected once per
//! operation.

use super::adrs::Adrs;
use super::hasher::{Hasher, Node};
use super::params::{Family, MAX_N, Params};
use crate::hash::{HashFunction, MdHash, Sha256, Sha256Backend, Sha512, Sha512Backend};
use crate::hmac::Hmac;
use crate::zeroize::{zeroize_bytes, zeroize_u32, zeroize_u64};

/// The SHA2 tweakable hash functions of one operation.
pub(super) struct Sha2 {
    n: usize,
    /// Security category 3 or 5: `H` and `T_l` on SHA-512.
    cat35: bool,
    b256: Sha256Backend,
    b512: Sha512Backend,
    /// SHA-256 chaining value after `PK.seed || toByte(0, 64 - n)`.
    mid256: [u32; 8],
    /// SHA-512 chaining value after `PK.seed || toByte(0, 128 - n)`
    /// (categories 3 and 5 only).
    mid512: [u64; 8],
    /// SHA-256 chaining value of the latest call (may hold `PRF` output).
    st256: [u32; 8],
    /// SHA-512 chaining value of the latest call.
    st512: [u64; 8],
    /// The final block of the latest call (may hold `SK.seed`).
    block: [u8; 128],
    sk_seed: Node,
}

impl Drop for Sha2 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
        zeroize_bytes(&mut self.block);
        zeroize_u32(&mut self.st256);
        zeroize_u64(&mut self.st512);
    }
}

impl Sha2 {
    /// Starts the final block of a tweakable hash call: `ADRSc` followed
    /// by zeros. The caller writes the rest of the input from byte 22.
    fn begin(&mut self, adrs: &Adrs) {
        self.block.fill(0);
        self.block[..22].copy_from_slice(&adrs.compressed());
    }

    /// Pads the SHA-256 block holding `at` input bytes (a message of
    /// `64 + at` bytes), compresses it from `mid256` and writes the first
    /// `n` bytes of the digest to `out`.
    fn finish256(&mut self, at: usize, out: &mut [u8]) {
        debug_assert!(at + 9 <= 64);
        let block = &mut self.block[..64];
        block[at] = 0x80;
        let bits = ((64 + at) as u64) * 8;
        block[56..].copy_from_slice(&bits.to_be_bytes());
        self.st256 = self.mid256;
        self.b256.compress(&mut self.st256, block);
        // Big-endian 32-bit words; `n` is a multiple of 8.
        for (chunk, w) in out[..self.n].chunks_mut(4).zip(self.st256) {
            chunk.copy_from_slice(&w.to_be_bytes());
        }
    }

    /// As [`Self::finish256`] with SHA-512 from `mid512` (a message of
    /// `128 + at` bytes).
    fn finish512(&mut self, at: usize, out: &mut [u8]) {
        debug_assert!(at + 17 <= 128);
        self.block[at] = 0x80;
        let bits = ((128 + at) as u128) * 8;
        self.block[112..].copy_from_slice(&bits.to_be_bytes());
        self.st512 = self.mid512;
        self.b512.compress(&mut self.st512, &self.block);
        for (chunk, w) in out[..self.n].chunks_mut(8).zip(self.st512) {
            chunk.copy_from_slice(&w.to_be_bytes());
        }
    }
}

impl Hasher for Sha2 {
    fn new(p: &Params, pk_seed: &[u8], sk_seed: Option<&[u8]>) -> Self {
        let n = p.n;
        let b256 = crate::accel::select::<Sha256Backend>();
        let b512 = crate::accel::select::<Sha512Backend>();
        let mut block = [0u8; 128];
        block[..n].copy_from_slice(pk_seed);
        let mut mid256 = <Sha256 as MdHash>::IV;
        b256.compress(&mut mid256, &block[..64]);
        let cat35 = p.family == Family::Sha2Cat35;
        let mut mid512 = <Sha512 as MdHash>::IV;
        if cat35 {
            b512.compress(&mut mid512, &block);
        }
        // `SK.seed` is copied into the hasher itself, which wipes it on
        // drop, rather than into a local.
        let mut h = Self {
            n,
            cat35,
            b256,
            b512,
            mid256,
            mid512,
            st256: [0; 8],
            st512: [0; 8],
            block: [0; 128],
            sk_seed: [0; MAX_N],
        };
        if let Some(s) = sk_seed {
            h.sk_seed[..n].copy_from_slice(s);
        }
        h
    }

    fn f(&mut self, adrs: &Adrs, x: &mut Node) {
        let n = self.n;
        self.begin(adrs);
        self.block[22..22 + n].copy_from_slice(&x[..n]);
        self.finish256(22 + n, x);
    }

    fn h(&mut self, adrs: &Adrs, l: &[u8], r: &[u8], out: &mut Node) {
        let n = self.n;
        self.begin(adrs);
        self.block[22..22 + n].copy_from_slice(l);
        self.block[22 + n..22 + 2 * n].copy_from_slice(r);
        if self.cat35 {
            self.finish512(22 + 2 * n, out);
        } else {
            self.finish256(22 + 2 * n, out);
        }
    }

    fn prf(&mut self, adrs: &Adrs, out: &mut Node) {
        let n = self.n;
        self.begin(adrs);
        self.block[22..22 + n].copy_from_slice(&self.sk_seed[..n]);
        self.finish256(22 + n, out);
    }

    fn t(&mut self, adrs: &Adrs, data: &[u8], out: &mut Node) {
        let n = self.n;
        if self.cat35 {
            let mut h = <Sha512 as MdHash>::from_state(self.mid512, 128);
            h.update(&adrs.compressed());
            h.update(data);
            out[..n].copy_from_slice(&h.finalize()[..n]);
        } else {
            let mut h = <Sha256 as MdHash>::from_state(self.mid256, 64);
            h.update(&adrs.compressed());
            h.update(data);
            out[..n].copy_from_slice(&h.finalize()[..n]);
        }
    }
}

/// MGF1 (RFC 8017 B.2.1) with hash `D` over `seed`, filling `out`.
fn mgf1<D: HashFunction>(seed: &[&[u8]], out: &mut [u8]) {
    for (counter, chunk) in (0u32..).zip(out.chunks_mut(D::OUTPUT_LEN)) {
        let mut d = D::new();
        for s in seed {
            d.update(s);
        }
        d.update(&counter.to_be_bytes());
        chunk.copy_from_slice(&d.finalize().as_ref()[..chunk.len()]);
    }
}

/// `H_msg(R, PK.seed, PK.root, M)` with hash `D`: `MGF1-D(R || PK.seed ||
/// D(R || PK.seed || PK.root || M), m)`.
fn h_msg_with<D: HashFunction>(
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    msg: &[&[u8]],
    out: &mut [u8],
) {
    let mut d = D::new();
    d.update(r);
    d.update(pk_seed);
    d.update(pk_root);
    for part in msg {
        d.update(part);
    }
    let inner = d.finalize();
    mgf1::<D>(&[r, pk_seed, inner.as_ref()], out);
}

/// `H_msg` of the SHA2 sets (`out` is `m` bytes).
pub(super) fn h_msg(
    p: &Params,
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    msg: &[&[u8]],
    out: &mut [u8],
) {
    if p.family == Family::Sha2Cat35 {
        h_msg_with::<Sha512>(r, pk_seed, pk_root, msg, out);
    } else {
        h_msg_with::<Sha256>(r, pk_seed, pk_root, msg, out);
    }
}

/// `PRF_msg(SK.prf, opt_rand, M)`: `Trunc_n(HMAC-SHA-x(SK.prf, opt_rand ||
/// M))` (`out` is `n` bytes).
pub(super) fn prf_msg(p: &Params, sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]], out: &mut [u8]) {
    fn run<D: HashFunction>(key: &[u8], opt_rand: &[u8], msg: &[&[u8]], out: &mut [u8]) {
        let mut mac = Hmac::<D>::new(key);
        mac.update(opt_rand);
        for part in msg {
            mac.update(part);
        }
        let mut tag = mac.finalize();
        out.copy_from_slice(&tag.as_ref()[..out.len()]);
        zeroize_bytes(tag.as_mut());
    }
    if p.family == Family::Sha2Cat35 {
        run::<Sha512>(sk_prf, opt_rand, msg, out);
    } else {
        run::<Sha256>(sk_prf, opt_rand, msg, out);
    }
}
