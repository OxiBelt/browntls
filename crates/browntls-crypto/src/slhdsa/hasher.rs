//! The tweakable hash functions `F`, `H`, `PRF` and `T_l` (FIPS 205 §4.1)
//! behind one trait, with four-way batched forms.
//!
//! The tree code (WOTS+, XMSS, FORS, the hypertree) is generic over
//! [`Hasher`] and is instantiated twice, for [`super::sha2::Sha2`] and
//! [`super::shake::Shake`]. The parameter set enters as run-time
//! [`Params`]: `n` only changes slice lengths, never the control flow of a
//! hash call, so instantiating the tree code for each of the twelve sets
//! (or each `n`) would multiply the code size for no measurable gain.
//!
//! Every value of `n` bytes lives in a [`Node`] of [`MAX_N`] bytes of which
//! the first `n` are used.

use super::adrs::Adrs;
use super::params::{MAX_N, Params};

/// An `n`-byte hash value in a buffer sized for the largest `n`.
pub(super) type Node = [u8; MAX_N];

/// The keyed tweakable hash functions of one operation: `PK.seed` and, for
/// signing and key generation, `SK.seed` are fixed when the hasher is
/// created. Implementations wipe the secret seed and their working state
/// on drop.
///
/// The `_x4` methods compute four independent calls. Their default bodies
/// make four scalar calls; a hasher with a batched primitive (four-way
/// Keccak) overrides them, and the tests check that both give the same
/// results.
pub(super) trait Hasher {
    /// A hasher for `PK.seed` and, when the operation needs `PRF`,
    /// `SK.seed` (both `n` bytes). Without `SK.seed`, [`Self::prf`] must
    /// not be called.
    fn new(p: &Params, pk_seed: &[u8], sk_seed: Option<&[u8]>) -> Self;

    /// `x = F(PK.seed, adrs, x)`.
    fn f(&mut self, adrs: &Adrs, x: &mut Node);

    /// `out = H(PK.seed, adrs, l || r)` for `n`-byte `l` and `r`.
    fn h(&mut self, adrs: &Adrs, l: &[u8], r: &[u8], out: &mut Node);

    /// `out = PRF(PK.seed, SK.seed, adrs)`.
    fn prf(&mut self, adrs: &Adrs, out: &mut Node);

    /// `out = T_l(PK.seed, adrs, data)` for `data` of `l n` bytes.
    fn t(&mut self, adrs: &Adrs, data: &[u8], out: &mut Node);

    /// Four calls of [`Self::f`].
    fn f_x4(&mut self, adrs: &[Adrs; 4], x: &mut [Node; 4]) {
        for (a, x) in adrs.iter().zip(x.iter_mut()) {
            self.f(a, x);
        }
    }

    /// Four calls of [`Self::h`].
    fn h_x4(&mut self, adrs: &[Adrs; 4], l: [&[u8]; 4], r: [&[u8]; 4], out: &mut [Node; 4]) {
        for (i, o) in out.iter_mut().enumerate() {
            self.h(&adrs[i], l[i], r[i], o);
        }
    }

    /// Four calls of [`Self::prf`].
    fn prf_x4(&mut self, adrs: &[Adrs; 4], out: &mut [Node; 4]) {
        for (a, o) in adrs.iter().zip(out.iter_mut()) {
            self.prf(a, o);
        }
    }

    /// Four calls of [`Self::t`] on inputs of equal length.
    fn t_x4(&mut self, adrs: &[Adrs; 4], data: [&[u8]; 4], out: &mut [Node; 4]) {
        for (i, o) in out.iter_mut().enumerate() {
            self.t(&adrs[i], data[i], o);
        }
    }
}

/// A hasher that computes the batched forms with four scalar calls of `H`:
/// the reference the tests compare batched implementations with.
#[cfg(test)]
pub(super) struct Scalar<H>(pub(super) H);

#[cfg(test)]
impl<H: Hasher> Hasher for Scalar<H> {
    fn new(p: &Params, pk_seed: &[u8], sk_seed: Option<&[u8]>) -> Self {
        Self(H::new(p, pk_seed, sk_seed))
    }

    fn f(&mut self, adrs: &Adrs, x: &mut Node) {
        self.0.f(adrs, x);
    }

    fn h(&mut self, adrs: &Adrs, l: &[u8], r: &[u8], out: &mut Node) {
        self.0.h(adrs, l, r, out);
    }

    fn prf(&mut self, adrs: &Adrs, out: &mut Node) {
        self.0.prf(adrs, out);
    }

    fn t(&mut self, adrs: &Adrs, data: &[u8], out: &mut Node) {
        self.0.t(adrs, data, out);
    }
}
