//! The dragonfly arithmetic of TLS-PWD (RFC 8492 §4.4, §4.6) on the NIST
//! curves, generic over the curve's arithmetic backends; the public API is
//! [`crate::pwd`].
//!
//! Everything that depends on the password runs in constant time: the
//! hunting-and-pecking loop always runs at least `min_iterations` rounds
//! (RFC 8492 recommends 40, §7), each round hashes, expands and reduces in
//! time that depends only on the curve, tests quadratic residuosity on a
//! blinded value (§4.4.1: the value times a random square, times a random
//! residue or non-residue chosen by a random bit), and keeps the first
//! candidate with masked selections rather than branches. Only a password
//! whose element takes more rounds than the minimum (probability about
//! 2^-40 for 40 rounds) makes the loop longer, as the RFC accepts.

use crate::Error;
use crate::ct::conditional_copy;
use crate::hash::{HashFunction, Output};
use crate::hmac::Hmac;
use crate::nist::arith::{Arith, choice, field, on_backend, point, public, scalar};
use crate::nist::curve::{Affine, Curve, Fe, a_is_minus_3, fe_pow_pubexp};
use crate::nist::mont;
use crate::rand::SecureRandom;
use crate::zeroize::{Zeroizing, zeroize_bytes, zeroize_u64};

/// The PRF label of the hunting-and-pecking loop (RFC 8492 §4.4).
const LABEL: &[u8] = b"TLS-PWD Hunting And Pecking";
/// The length of a base (SHA-256 or HMAC-SHA256 output, RFC 8492 §3.4).
pub(crate) const BASE_LEN: usize = 32;
/// The longest field element, in bytes (P-521).
pub(crate) const MAX_FIELD_LEN: usize = 66;
/// The longest `pwd-tmp`: `len(p) + 64` bits of P-521, in bytes.
const MAX_TMP_LEN: usize = (521usize + 64).div_ceil(8);
/// The highest value of the one-octet counter.
const MAX_COUNTER: u8 = u8::MAX;

/// A hash output wiped on drop (`Output` is not `Zeroize`).
struct WipeOnDrop<T: AsMut<[u8]>>(T);

impl<T: AsMut<[u8]>> Drop for WipeOnDrop<T> {
    fn drop(&mut self) {
        zeroize_bytes(self.0.as_mut());
    }
}

/// `p - 1`, the modulus of `pwd-value`'s reduction.
fn p_minus_1<C: Curve<N>, const N: usize>() -> [u64; N] {
    let mut one = [0u64; N];
    one[0] = 1;
    mont::sub(&C::P, &one).0
}

/// The first `nbits` bits of `bytes` (big-endian) modulo `m`, in time that
/// depends only on `nbits`: one shift and one masked subtraction per bit.
fn reduce_bits<const N: usize>(bytes: &[u8], nbits: usize, m: &[u64; N]) -> [u64; N] {
    let mut r = [0u64; N];
    for i in 0..nbits {
        let mut carry = u64::from((bytes[i / 8] >> (7 - i % 8)) & 1);
        for limb in &mut r {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        // r < m before the shift, so 2r + bit < 2m: one subtraction
        // suffices, and a carry out of the top limb means r >= m.
        let (t, borrow) = mont::sub(&r, m);
        let take = mont::barrier((carry | (borrow ^ 1)).wrapping_neg());
        r = mont::select(take, &t, &r);
    }
    r
}

/// The canonical value `v < p` in Montgomery form.
fn to_field<A: Arith<N>, const N: usize>(v: &[u64; N]) -> Fe<N> {
    let c = <A::Soft as Curve<N>>::P;
    mont::to_mont(
        v,
        &c,
        <A::Soft as Curve<N>>::P_INV,
        &<A::Soft as Curve<N>>::R2,
    )
}

/// `(bytes mod (p - 1)) + 1` as a field element: a value in `[1, p - 1]`.
fn value_from_bits<A: Arith<N>, const N: usize>(bytes: &[u8], nbits: usize) -> Fe<N> {
    let mut v = reduce_bits(bytes, nbits, &p_minus_1::<A::Soft, N>());
    let mut one = [0u64; N];
    one[0] = 1;
    v = mont::add(&v, &one).0;
    let f = to_field::<A, N>(&v);
    zeroize_u64(&mut v);
    f
}

/// A uniformly random field element in `[1, p - 1]` (64 extra bits make
/// the reduction's bias negligible).
fn random_nonzero<A: Arith<N>, const N: usize>(rng: &dyn SecureRandom) -> Result<Fe<N>, Error> {
    let len = <A::Soft as Curve<N>>::FIELD_LEN + 8;
    let mut buf = [0u8; MAX_FIELD_LEN + 8];
    rng.fill(&mut buf[..len])?;
    let v = value_from_bits::<A, N>(&buf[..len], 8 * len);
    zeroize_bytes(&mut buf);
    Ok(v)
}

/// `x^3 - 3x + b`: TLS-PWD runs on the NIST curves only, which all have
/// `a = -3` (asserted at compile time).
fn curve_rhs<A: Arith<N>, const N: usize>(x: &Fe<N>) -> Fe<N> {
    const { assert!(a_is_minus_3::<A::Soft, N>()) };
    let x3 = field::mul::<A, N>(&field::square::<A, N>(x), x);
    let three_x = field::add::<A, N>(&field::add::<A, N>(x, x), x);
    field::add::<A, N>(
        &field::sub::<A, N>(&x3, &three_x),
        &<A::Soft as Curve<N>>::B,
    )
}

fn legendre_with<C: Curve<N>, const N: usize>(a: &Fe<N>) -> Fe<N> {
    // (p - 1) / 2, a public exponent.
    let exp = mont::shr_small(&p_minus_1::<C, N>(), 1);
    fe_pow_pubexp::<C, N>(a, &exp)
}

/// The Legendre symbol `a^((p - 1) / 2)` as a field element (one, minus
/// one or zero), in constant time in `a`.
fn legendre<A: Arith<N>, const N: usize>(a: &Fe<N>) -> Fe<N> {
    on_backend!(A, legendre_with(a))
}

fn is_one<A: Arith<N>, const N: usize>(a: &Fe<N>) -> u64 {
    mont::eq(a, &<A::Soft as Curve<N>>::ONE)
}

fn is_minus_one<A: Arith<N>, const N: usize>(a: &Fe<N>) -> u64 {
    mont::eq(a, &field::neg::<A, N>(&<A::Soft as Curve<N>>::ONE))
}

/// A random quadratic residue (`want_residue`) or non-residue: random
/// values unrelated to the password, so the loop may be variable time.
fn random_with_symbol<A: Arith<N>, const N: usize>(
    rng: &dyn SecureRandom,
    want_residue: bool,
) -> Result<Fe<N>, Error> {
    // Half of all values qualify; 256 draws fail with probability 2^-256.
    for _ in 0..256 {
        let v = random_nonzero::<A, N>(rng)?;
        let l = legendre::<A, N>(&v);
        let hit = if want_residue {
            is_one::<A, N>(&l)
        } else {
            is_minus_one::<A, N>(&l)
        };
        if public(hit) {
            return Ok(v);
        }
    }
    Err(Error::RandomFailure)
}

/// Whether `v` is a quadratic residue, by the blinded test of RFC 8492
/// §4.4.1: `v r^2` times `qr` (for odd `r`) or `qnr` (for even `r`) is a
/// residue or a non-residue respectively exactly when `v` is a residue.
/// The answer is an all-ones or zero mask; nothing branches on it.
fn is_residue_blinded<A: Arith<N>, const N: usize>(
    v: &Fe<N>,
    qr: &Fe<N>,
    qnr: &Fe<N>,
    rng: &dyn SecureRandom,
) -> Result<u64, Error> {
    let r = random_nonzero::<A, N>(rng)?;
    let odd = mont::barrier(field::is_odd::<A, N>(&r).mask());
    let mut num = Zeroizing(field::mul::<A, N>(v, &field::square::<A, N>(&r)));
    *num = field::mul::<A, N>(&num, &mont::select(odd, qr, qnr));
    let l = legendre::<A, N>(&num);
    Ok(mont::barrier(
        (odd & is_one::<A, N>(&l)) | (!odd & is_minus_one::<A, N>(&l)),
    ))
}

/// The result of the hunting-and-pecking loop.
pub(crate) struct Hunt<const N: usize> {
    /// The password element.
    pub(crate) pe: Affine<N>,
    /// The number of rounds run (public: `min_iterations` unless the
    /// element took longer).
    pub(crate) rounds: u8,
}

/// Derives the password element of RFC 8492 §4.4.1 (Figure 3) from `base`
/// and `context` with the hash `H` (both for `H` and the TLS 1.2 PRF).
///
/// # Errors
///
/// [`Error::RandomFailure`] if `rng` fails, and [`Error::InvalidKey`] in
/// the (probability about 2^-255) case that 255 rounds find no element.
pub(crate) fn password_element<A: Arith<N>, H: HashFunction, const N: usize>(
    base: &[u8; BASE_LEN],
    context: &[u8],
    min_iterations: u8,
    rng: &dyn SecureRandom,
) -> Result<Hunt<N>, Error> {
    let len = <A::Soft as Curve<N>>::FIELD_LEN;
    let bits = <A::Soft as Curve<N>>::BITS;
    let nbits = bits + 64;
    let tmp_len = nbits.div_ceil(8);
    let mut p_bytes = [0u8; MAX_FIELD_LEN];
    mont::to_be_bytes(&<A::Soft as Curve<N>>::P, &mut p_bytes[..len]);

    // Every secret below is wiped when it goes out of scope, on the early
    // returns of a failing `rng` too.
    let qr = Zeroizing(random_with_symbol::<A, N>(rng, true)?);
    let qnr = Zeroizing(random_with_symbol::<A, N>(rng, false)?);

    let mut current = Zeroizing(*base);
    let mut found = 0u64;
    let mut x = Zeroizing([0u64; N]);
    let mut save = WipeOnDrop(H::Output::zeroed());
    let mut tmp = Zeroizing([0u8; MAX_TMP_LEN]);
    let mut counter = 0u8;
    loop {
        // Run at least `min_iterations` rounds; past them, stop as soon
        // as an element exists (a public event by then).
        if counter >= min_iterations.max(1) && public(found) {
            break;
        }
        if counter == MAX_COUNTER {
            return Err(Error::InvalidKey);
        }
        counter += 1;
        // pwd-seed = H(base | counter | p), H = HMAC with a zero key.
        let mut mac = Hmac::<H>::new(&[]);
        mac.update(&*current);
        mac.update(&[counter]);
        mac.update(&p_bytes[..len]);
        let seed = WipeOnDrop(mac.finalize());
        crate::tls12_prf::prf::<H>(&mut tmp[..tmp_len], seed.0.as_ref(), LABEL, &[context]);
        // The first n bits (n = len(p) + 64). For P-521 the PRF output
        // has 7 bits more and this keeps its top 585 bits, the literal
        // reading (as FIPS 186-4 B.5.1 and hostap's EAP-pwd take bits);
        // no other TLS-PWD implementation with P-521 exists to confirm it.
        let val = Zeroizing(value_from_bits::<A, N>(&tmp[..tmp_len], nbits));
        let rhs = Zeroizing(curve_rhs::<A, N>(&val));
        let residue = is_residue_blinded::<A, N>(&rhs, &qr, &qnr, rng)?;
        let take = mont::barrier(residue & !found);
        *x = mont::select(take, &val, &x);
        conditional_copy(choice(take), save.0.as_mut(), seed.0.as_ref());
        found |= take;
        // Once found, later rounds hash a random base instead.
        let mut random = Zeroizing([0u8; BASE_LEN]);
        rng.fill(&mut *random)?;
        conditional_copy(choice(found), &mut *current, &*random);
    }

    // y = sqrt(x^3 - 3x + b), the root whose low bit matches the seed's.
    let rhs = Zeroizing(curve_rhs::<A, N>(&x));
    let Some(y) = field::sqrt::<A, N>(&rhs) else {
        return Err(Error::InvalidKey);
    };
    let y = Zeroizing(y);
    let neg_y = Zeroizing(field::neg::<A, N>(&y));
    let save_odd = u64::from(save.0.as_ref()[H::OUTPUT_LEN - 1] & 1);
    let y_odd = field::is_odd::<A, N>(&y).mask() & 1;
    let same = mont::barrier(mont::zero_mask_u64(save_odd ^ y_odd));
    // The caller owns (and wipes) the element.
    let pe = Affine {
        x: *x,
        y: mont::select(same, &y, &neg_y),
    };
    Ok(Hunt {
        pe,
        rounds: counter,
    })
}

/// A commit (RFC 8492 §4.4.4): `scalar = (private + mask) mod q` and
/// `Element = -(mask PE)`, both in internal form.
pub(crate) struct Commit<const N: usize> {
    pub(crate) scalar: [u64; N],
    pub(crate) element: Affine<N>,
}

/// Computes the commit of `private` and `mask` (scalars in Montgomery
/// form) on `pe`.
///
/// # Errors
///
/// [`Error::InvalidKey`] when the scalar would be zero or one, which the
/// caller answers by drawing new values (§4.4.4).
pub(crate) fn commit<A: Arith<N>, const N: usize>(
    pe: &Affine<N>,
    private: &[u64; N],
    mask: &[u64; N],
) -> Result<Commit<N>, Error> {
    let s = Zeroizing(scalar::add::<A, N>(private, mask));
    let one = scalar::from_u64::<A, N>(1);
    if public(mont::is_zero(&s) | mont::eq(&s, &one)) {
        return Err(Error::InvalidKey);
    }
    let pe = point::from_affine::<A, N>(pe, point::FINITE);
    let mut m = point::mul::<A, N>(&pe, mask);
    m = point::neg::<A, N>(&m);
    let (element, inf) = point::to_affine::<A, N>(&m);
    point::wipe::<A, N>(&mut m);
    // mask is in [1, q - 1] and PE has order q: never the identity.
    if public(inf) {
        return Err(Error::InvalidKey);
    }
    Ok(Commit {
        scalar: *s,
        element,
    })
}

/// Decodes a peer's scalar: big-endian, at most `FIELD_LEN` bytes, with
/// `1 < scalar < q` (RFC 8492 §4.5.1.2.2, §4.5.1.3.2).
pub(crate) fn peer_scalar<A: Arith<N>, const N: usize>(bytes: &[u8]) -> Result<[u64; N], Error> {
    let len = <A::Soft as Curve<N>>::FIELD_LEN;
    if bytes.is_empty() || bytes.len() > len {
        return Err(Error::InvalidLength);
    }
    let mut padded = [0u8; MAX_FIELD_LEN];
    padded[len - bytes.len()..len].copy_from_slice(bytes);
    let s = scalar::from_bytes::<A, N>(&padded[..len]);
    zeroize_bytes(&mut padded);
    let s = s?;
    let one = scalar::from_u64::<A, N>(1);
    if public(mont::is_zero(&s) | mont::eq(&s, &one)) {
        return Err(Error::InvalidKey);
    }
    Ok(s)
}

/// Decodes a peer's element: an uncompressed SEC 1 point on the curve
/// (not the identity, which has no uncompressed form).
pub(crate) fn peer_element<A: Arith<N>, const N: usize>(bytes: &[u8]) -> Result<Affine<N>, Error> {
    let len = <A::Soft as Curve<N>>::FIELD_LEN;
    if bytes.len() != 1 + 2 * len || bytes[0] != 4 {
        return Err(Error::InvalidEncoding);
    }
    let (a, inf) = point::decode::<A, N>(bytes)?;
    if public(inf) {
        return Err(Error::InvalidKey);
    }
    Ok(a)
}

/// `z = F(private (peer_element + peer_scalar PE))` (RFC 8492 §4.6),
/// written big-endian to `out` (`FIELD_LEN` bytes, leading zeros kept).
///
/// # Errors
///
/// [`Error::KeyAgreementFailed`] if the point is the identity.
pub(crate) fn shared_secret<A: Arith<N>, const N: usize>(
    pe: &Affine<N>,
    private: &[u64; N],
    peer_scalar: &[u64; N],
    peer_element: &Affine<N>,
    out: &mut [u8],
) -> Result<(), Error> {
    let pe = point::from_affine::<A, N>(pe, point::FINITE);
    let mut t = point::mul::<A, N>(&pe, peer_scalar);
    t = point::add::<A, N>(&t, &point::from_affine::<A, N>(peer_element, point::FINITE));
    let mut k = point::mul::<A, N>(&t, private);
    point::wipe::<A, N>(&mut t);
    let (mut ka, inf) = point::to_affine::<A, N>(&k);
    point::wipe::<A, N>(&mut k);
    let result = if public(inf) {
        Err(Error::KeyAgreementFailed)
    } else {
        field::to_bytes::<A, N>(&ka.x, out);
        Ok(())
    };
    zeroize_u64(&mut ka.x);
    zeroize_u64(&mut ka.y);
    result
}

/// The point with x-coordinate `x` (big-endian, exactly `FIELD_LEN`
/// bytes, below `p`) and either root for y, if one exists: the compact
/// representation of RFC 8492 §4.3.2 (public data, variable time).
pub(crate) fn lift_x<A: Arith<N>, const N: usize>(x: &[u8]) -> Result<Affine<N>, Error> {
    let x = field::from_bytes::<A, N>(x)?;
    let y = field::sqrt::<A, N>(&curve_rhs::<A, N>(&x)).ok_or(Error::InvalidKey)?;
    point::from_coordinates::<A, N>(&x, &y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduce_bits_matches_naive() {
        // m = 2^130 - 5 over three limbs; compare with u128 arithmetic for
        // values that fit.
        let m: [u64; 3] = [u64::MAX - 4, u64::MAX, 3];
        for seed in 0u64..200 {
            let bytes = (u128::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835))
                .to_be_bytes();
            let r = reduce_bits(&bytes, 128, &m);
            let v = u128::from_be_bytes(bytes);
            // m > 2^128 > v, so v mod m = v.
            assert_eq!(r[0], v as u64);
            assert_eq!(r[1], (v >> 64) as u64);
            assert_eq!(r[2], 0);
        }
        // A small modulus: 1000 bits of ones mod 7 (2^1000 - 1 mod 7 = 0
        // as 3 | 1000 is false: 2^1000 = 2^(3*333+1) = 2 mod 7, so 1).
        let ones = [0xffu8; 125];
        let r = reduce_bits(&ones, 1000, &[7u64]);
        assert_eq!(r, [1]);
        let r = reduce_bits(&ones, 999, &[7u64]);
        // 2^999 - 1 = 2^(3*333) - 1 = 0 mod 7.
        assert_eq!(r, [0]);
    }
}
