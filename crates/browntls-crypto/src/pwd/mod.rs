//! The dragonfly key exchange of TLS-PWD (RFC 8492) on the NIST curves
//! P-256, P-384 and P-521: password bases, password elements, commits,
//! the shared secret, and username protection with AES-SIV
//! ([`protect_username`], [`ProtectionKey`]).
//!
//! The steps follow RFC 8492:
//!
//! 1. [`salted_base`]: `base = HMAC-SHA256(salt, username | password)`
//!    (§3.4).
//! 2. [`PasswordElement::derive`]: the hunting-and-pecking loop (§4.4.1)
//!    with the suite's hash `H` (HMAC with an all-zero key) and the TLS 1.2
//!    PRF of the same hash. It always runs at least [`MIN_ITERATIONS`]
//!    rounds, blinds the quadratic residuosity test, and selects the first
//!    candidate without branching on it (see the constant-time notes of the
//!    `nist::dragonfly` module).
//! 3. [`Commit::generate`]: two random scalars `private` and `mask`,
//!    `scalar = private + mask mod q` (never 0 or 1) and
//!    `Element = -(mask PE)` (§4.4.4).
//! 4. [`Commit::shared_secret`]: validates the peer's scalar
//!    (`1 < scalar < q`) and element (an uncompressed point on the curve),
//!    refuses a peer commit equal to our own (a reflection, §4.5.1.3.2),
//!    and computes `z = F(private (Element_peer + scalar_peer PE))` (§4.6).
//!
//! The model in `tests/data/rfc8492/generate.py`, written from the RFC,
//! reproduces RFC 8492 Appendix A as corrected by erratum 5727; the tests
//! check this module against the vectors it writes for the NIST curves.
//!
//! Secret values (the base, the element, `private`) are wiped on drop. The
//! commit's scalar and element are public.

mod protect;

#[doc(hidden)]
pub use protect::protect_username_with_secret;
pub use protect::{ProtectionKey, protect_username, protected_len};

use crate::Error;
use crate::hash::{HashAlgorithm, Sha256, Sha384};
use crate::hmac::Hmac;
use crate::nist::curve::Affine;
use crate::nist::{dragonfly, p256, p384, p521};
use crate::rand::SecureRandom;
use crate::zeroize::{Zeroizing, zeroize_bytes, zeroize_u64};

type A256 = p256::ArithBackends;
type A384 = p384::ArithBackends;
type A521 = p521::ArithBackends;

/// The length of a base (RFC 8492 §3.4).
pub const BASE_LEN: usize = dragonfly::BASE_LEN;
/// The minimum number of hunting-and-pecking rounds: 40, the value of the
/// security parameter `m` that RFC 8492 recommends. The RFC's loop
/// (§4.4.1, `while ((found == 0) || (counter <= m))`) runs `m + 1`
/// rounds at least; browntls runs `m`. Only the first candidate found
/// counts, so the element is the same either way; the difference is one
/// round of timing, which depends on the password only when no element
/// is found in the first 40 (probability about 2^-40).
pub const MIN_ITERATIONS: u8 = 40;
/// The longest field element or scalar, in bytes (P-521).
pub const MAX_FIELD_LEN: usize = dragonfly::MAX_FIELD_LEN;
/// The longest uncompressed element, in bytes (P-521).
pub const MAX_ELEMENT_LEN: usize = 1 + 2 * MAX_FIELD_LEN;

/// A curve TLS-PWD runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    /// NIST P-256 (secp256r1), which RFC 8492 §3.2.1 makes mandatory.
    P256,
    /// NIST P-384 (secp384r1).
    P384,
    /// NIST P-521 (secp521r1).
    P521,
}

impl Curve {
    /// The length of a field element and of a scalar, in bytes.
    #[must_use]
    pub const fn field_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// The length of an uncompressed element (`04 || x || y`).
    #[must_use]
    pub const fn element_len(self) -> usize {
        1 + 2 * self.field_len()
    }
}

/// `base = HMAC-SHA256(salt, username | password)` (RFC 8492 §3.4), in a
/// buffer wiped on drop.
#[must_use]
pub fn salted_base(salt: &[u8], username: &[u8], password: &[u8]) -> Zeroizing<[u8; BASE_LEN]> {
    let mut mac = Hmac::<Sha256>::new(salt);
    mac.update(username);
    mac.update(password);
    Zeroizing(mac.finalize())
}

/// An affine point of one of the curves.
#[derive(Clone, Copy)]
enum Point {
    P256(Affine<4>),
    P384(Affine<6>),
    P521(Affine<9>),
}

impl Point {
    fn curve(&self) -> Curve {
        match self {
            Self::P256(_) => Curve::P256,
            Self::P384(_) => Curve::P384,
            Self::P521(_) => Curve::P521,
        }
    }

    fn wipe(&mut self) {
        match self {
            Self::P256(a) => wipe_affine(a),
            Self::P384(a) => wipe_affine(a),
            Self::P521(a) => wipe_affine(a),
        }
    }
}

fn wipe_affine<const N: usize>(a: &mut Affine<N>) {
    zeroize_u64(&mut a.x);
    zeroize_u64(&mut a.y);
}

/// A scalar of one of the curves in internal form, wiped on drop.
enum Secret {
    P256([u64; 4]),
    P384([u64; 6]),
    P521([u64; 9]),
}

impl Drop for Secret {
    fn drop(&mut self) {
        match self {
            Self::P256(s) => zeroize_u64(s),
            Self::P384(s) => zeroize_u64(s),
            Self::P521(s) => zeroize_u64(s),
        }
    }
}

/// The password element (PE) of a base, a context and a suite hash: a
/// secret point, wiped on drop.
pub struct PasswordElement {
    point: Point,
    rounds: u8,
}

fn hunt<A: crate::nist::arith::Arith<N>, const N: usize>(
    hash: HashAlgorithm,
    base: &[u8; BASE_LEN],
    context: &[u8],
    rng: &dyn SecureRandom,
) -> Result<dragonfly::Hunt<N>, Error> {
    match hash {
        HashAlgorithm::Sha256 => {
            dragonfly::password_element::<A, Sha256, N>(base, context, MIN_ITERATIONS, rng)
        }
        HashAlgorithm::Sha384 => {
            dragonfly::password_element::<A, Sha384, N>(base, context, MIN_ITERATIONS, rng)
        }
        _ => Err(Error::Unsupported),
    }
}

impl PasswordElement {
    /// Runs the hunting-and-pecking loop of RFC 8492 §4.4.1 on `curve` with
    /// `hash` (SHA-256 or SHA-384, the hash of the cipher suite) over
    /// `base` and `context` (the ClientHello and ServerHello randoms in
    /// TLS 1.2). `rng` blinds the residuosity tests and replaces the base
    /// once the element is found; the result does not depend on it.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for another hash, [`Error::RandomFailure`]
    /// if `rng` fails.
    pub fn derive(
        curve: Curve,
        hash: HashAlgorithm,
        base: &[u8; BASE_LEN],
        context: &[u8],
        rng: &dyn SecureRandom,
    ) -> Result<Self, Error> {
        let (point, rounds) = match curve {
            Curve::P256 => {
                let h = hunt::<A256, 4>(hash, base, context, rng)?;
                (Point::P256(h.pe), h.rounds)
            }
            Curve::P384 => {
                let h = hunt::<A384, 6>(hash, base, context, rng)?;
                (Point::P384(h.pe), h.rounds)
            }
            Curve::P521 => {
                let h = hunt::<A521, 9>(hash, base, context, rng)?;
                (Point::P521(h.pe), h.rounds)
            }
        };
        Ok(Self { point, rounds })
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> Curve {
        self.point.curve()
    }

    /// The number of hunting-and-pecking rounds the derivation ran:
    /// [`MIN_ITERATIONS`] unless the element needed more (about one
    /// password in 2^40), whatever round found it.
    #[must_use]
    pub fn rounds(&self) -> u8 {
        self.rounds
    }
}

impl Drop for PasswordElement {
    fn drop(&mut self) {
        self.point.wipe();
    }
}

impl core::fmt::Debug for PasswordElement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasswordElement")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}

/// One side's commit (RFC 8492 §4.4.4): the public scalar and element,
/// and the secret `private` and password element needed to complete the
/// exchange (wiped on drop).
pub struct Commit {
    pe: Point,
    private: Secret,
    scalar: [u8; MAX_FIELD_LEN],
    element: [u8; MAX_ELEMENT_LEN],
}

/// Commits with the generic code and encodes the public values.
fn commit_with<A: crate::nist::arith::Arith<N>, const N: usize>(
    pe: &Affine<N>,
    private: &[u64; N],
    mask: &[u64; N],
    scalar_out: &mut [u8; MAX_FIELD_LEN],
    element_out: &mut [u8; MAX_ELEMENT_LEN],
) -> Result<(), Error> {
    let c = dragonfly::commit::<A, N>(pe, private, mask)?;
    let len = <A::Soft as crate::nist::curve::Curve<N>>::FIELD_LEN;
    crate::nist::arith::scalar::to_bytes::<A, N>(&c.scalar, &mut scalar_out[..len]);
    crate::nist::arith::point::encode::<A, N>(
        &c.element,
        crate::nist::arith::point::FINITE,
        false,
        element_out,
    );
    Ok(())
}

fn random_scalar<A: crate::nist::arith::Arith<N>, const N: usize>(
    rng: &dyn SecureRandom,
) -> Result<[u64; N], Error> {
    crate::nist::arith::scalar::generate::<A, N>(rng)
}

fn parse_scalar<A: crate::nist::arith::Arith<N>, const N: usize>(
    bytes: &[u8],
) -> Result<[u64; N], Error> {
    let len = <A::Soft as crate::nist::curve::Curve<N>>::FIELD_LEN;
    if bytes.len() != len {
        return Err(Error::InvalidLength);
    }
    crate::nist::arith::scalar::from_bytes::<A, N>(bytes)
}

/// Draws `private` and `mask` until the scalar is above one, or uses the
/// given ones (`fixed`), and commits.
fn commit_on<A: crate::nist::arith::Arith<N>, const N: usize>(
    pe: &Affine<N>,
    fixed: Option<(&[u8], &[u8])>,
    rng: &dyn SecureRandom,
    scalar_out: &mut [u8; MAX_FIELD_LEN],
    element_out: &mut [u8; MAX_ELEMENT_LEN],
) -> Result<[u64; N], Error> {
    if let Some((private, mask)) = fixed {
        let p = parse_scalar::<A, N>(private)?;
        let mut m = parse_scalar::<A, N>(mask)?;
        let r = commit_with::<A, N>(pe, &p, &m, scalar_out, element_out);
        zeroize_u64(&mut m);
        return r.map(|()| p);
    }
    // A scalar of 0 or 1 has probability about 2/q per draw.
    for _ in 0..8 {
        let p = random_scalar::<A, N>(rng)?;
        let mut m = random_scalar::<A, N>(rng)?;
        let r = commit_with::<A, N>(pe, &p, &m, scalar_out, element_out);
        zeroize_u64(&mut m);
        match r {
            Ok(()) => return Ok(p),
            Err(Error::InvalidKey) => {}
            Err(e) => return Err(e),
        }
    }
    Err(Error::RandomFailure)
}

impl Commit {
    fn new(
        pe: &PasswordElement,
        fixed: Option<(&[u8], &[u8])>,
        rng: &dyn SecureRandom,
    ) -> Result<Self, Error> {
        let mut scalar = [0u8; MAX_FIELD_LEN];
        let mut element = [0u8; MAX_ELEMENT_LEN];
        let private = match &pe.point {
            Point::P256(a) => Secret::P256(commit_on::<A256, 4>(
                a,
                fixed,
                rng,
                &mut scalar,
                &mut element,
            )?),
            Point::P384(a) => Secret::P384(commit_on::<A384, 6>(
                a,
                fixed,
                rng,
                &mut scalar,
                &mut element,
            )?),
            Point::P521(a) => Secret::P521(commit_on::<A521, 9>(
                a,
                fixed,
                rng,
                &mut scalar,
                &mut element,
            )?),
        };
        Ok(Self {
            pe: pe.point,
            private,
            scalar,
            element,
        })
    }

    /// Draws `private` and `mask` from `rng` and commits on `pe`.
    ///
    /// # Errors
    ///
    /// [`Error::RandomFailure`] if `rng` fails.
    pub fn generate(pe: &PasswordElement, rng: &dyn SecureRandom) -> Result<Self, Error> {
        Self::new(pe, None, rng)
    }

    /// Commits with the given `private` and `mask` (big-endian, exactly
    /// [`Curve::field_len`] bytes, below `q`): for known-answer tests only.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] or [`Error::InvalidEncoding`] for a value
    /// of the wrong length or not below `q`, [`Error::InvalidKey`] when
    /// the scalar would be 0 or 1.
    #[doc(hidden)]
    pub fn from_private_and_mask(
        pe: &PasswordElement,
        private: &[u8],
        mask: &[u8],
    ) -> Result<Self, Error> {
        Self::new(pe, Some((private, mask)), &crate::rand::FixedRng::new(&[]))
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> Curve {
        self.pe.curve()
    }

    /// The scalar, big-endian in [`Curve::field_len`] bytes.
    #[must_use]
    pub fn scalar(&self) -> &[u8] {
        &self.scalar[..self.curve().field_len()]
    }

    /// The element, uncompressed (`04 || x || y`).
    #[must_use]
    pub fn element(&self) -> &[u8] {
        &self.element[..self.curve().element_len()]
    }

    /// Validates the peer's commit and writes the shared secret `z`
    /// (RFC 8492 §4.6), big-endian in [`Curve::field_len`] bytes with any
    /// leading zeros, to the start of `out`; returns that length.
    ///
    /// The peer's scalar is big-endian, 1 to [`Curve::field_len`] bytes
    /// (leading zeros allowed), and must satisfy `1 < scalar < q`; the
    /// element must be an uncompressed point on the curve. A commit equal
    /// to ours in its scalar or its element is refused as a reflection.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a scalar or `out` of the wrong length,
    /// [`Error::InvalidEncoding`] for an element that is not an
    /// uncompressed point of the curve's size, [`Error::InvalidKey`] for an
    /// out-of-range scalar, a point off the curve or a reflection, and
    /// [`Error::KeyAgreementFailed`] if the secret point is the identity.
    pub fn shared_secret(
        &self,
        peer_scalar: &[u8],
        peer_element: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let len = self.curve().field_len();
        if out.len() < len {
            return Err(Error::InvalidLength);
        }
        // Reflection: compare the peer's values, normalised to our
        // encoding, with ours. Both are public.
        let stripped = &peer_scalar[peer_scalar.len() - strip_len(peer_scalar)..];
        let ours = self.scalar();
        let ours_stripped = &ours[ours.len() - strip_len(ours)..];
        if stripped == ours_stripped || peer_element == self.element() {
            return Err(Error::InvalidKey);
        }
        let out = &mut out[..len];
        match (&self.pe, &self.private) {
            (Point::P256(pe), Secret::P256(private)) => {
                shared_on::<A256, 4>(pe, private, peer_scalar, peer_element, out)?;
            }
            (Point::P384(pe), Secret::P384(private)) => {
                shared_on::<A384, 6>(pe, private, peer_scalar, peer_element, out)?;
            }
            (Point::P521(pe), Secret::P521(private)) => {
                shared_on::<A521, 9>(pe, private, peer_scalar, peer_element, out)?;
            }
            _ => return Err(Error::InvalidKey),
        }
        Ok(len)
    }
}

/// The length of `bytes` without its leading zeros.
fn strip_len(bytes: &[u8]) -> usize {
    bytes.len() - bytes.iter().take_while(|b| **b == 0).count()
}

fn shared_on<A: crate::nist::arith::Arith<N>, const N: usize>(
    pe: &Affine<N>,
    private: &[u64; N],
    peer_scalar: &[u8],
    peer_element: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut s = dragonfly::peer_scalar::<A, N>(peer_scalar)?;
    let e = dragonfly::peer_element::<A, N>(peer_element)?;
    let r = dragonfly::shared_secret::<A, N>(pe, private, &s, &e, out);
    zeroize_u64(&mut s);
    if r.is_err() {
        zeroize_bytes(out);
    }
    r
}

impl Drop for Commit {
    fn drop(&mut self) {
        self.pe.wipe();
    }
}

impl core::fmt::Debug for Commit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Commit")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
