//! Username protection (RFC 8492 §4.3): a static-ephemeral Diffie-Hellman
//! exchange in compact representation (x-coordinates only), HKDF without a
//! salt, and AES-SIV with no associated data and no nonce.
//!
//! | Curve | HKDF hash | AES-SIV key | Protected name |
//! |---|---|---|---|
//! | P-256 | SHA-256 | 256 bits (two AES-128 keys) | `x(C)` (32 bytes) `|| V || C` |
//! | P-521 | SHA-512 | 512 bits (two AES-256 keys) | `x(C)` (66 bytes) `|| V || C` |
//!
//! P-384 would need AES-SIV with AES-192 (§4.3: SIV-192 for
//! `256 < len(p) <= 384`), which this crate does not implement: it is
//! refused with [`Error::Unsupported`]. RFC 8492 makes P-256 mandatory for
//! username protection.
//!
//! The server's point reconstruction validates the client's x-coordinate
//! (below `p`, on the curve), which with the curves' prime order rules out
//! invalid-curve and small-subgroup attacks on the static key (§7).

use super::{A256, A521, Curve, MAX_ELEMENT_LEN, MAX_FIELD_LEN, Secret};
use crate::Error;
use crate::hash::{HashFunction, Sha256, Sha512};
use crate::hkdf::Hkdf;
use crate::nist::arith::{Arith, point, public, scalar};
use crate::nist::curve::Curve as NistCurve;
use crate::nist::{dragonfly, mont};
use crate::rand::SecureRandom;
use crate::siv::{AesSiv, TAG_LEN};
use crate::zeroize::{zeroize_bytes, zeroize_u64};

/// The length of a protected name for a plaintext (the padded user name)
/// of `plaintext_len` bytes: the x-coordinate, the synthetic IV and the
/// ciphertext.
#[must_use]
pub const fn protected_len(curve: Curve, plaintext_len: usize) -> usize {
    curve.field_len() + TAG_LEN + plaintext_len
}

fn check_curve(curve: Curve) -> Result<(), Error> {
    match curve {
        Curve::P256 | Curve::P521 => Ok(()),
        Curve::P384 => Err(Error::Unsupported),
    }
}

/// `k = HKDF-Expand(HKDF-Extract(NULL, x), "", l)` and the AES-SIV key it
/// gives.
fn kdf<H: HashFunction>(x: &[u8], key_len: usize) -> Result<AesSiv, Error> {
    let mut k = [0u8; 64];
    let r = Hkdf::<H>::extract(None, x)
        .expand(&[], &mut k[..key_len])
        .and_then(|()| AesSiv::new(&k[..key_len]));
    zeroize_bytes(&mut k);
    r
}

fn siv_for(curve: Curve, x: &[u8]) -> Result<AesSiv, Error> {
    match curve {
        Curve::P256 => kdf::<Sha256>(x, 32),
        Curve::P521 => kdf::<Sha512>(x, 64),
        Curve::P384 => Err(Error::Unsupported),
    }
}

/// `c G` and `x(c S)` for the client's secret `c`.
fn client_dh<A: Arith<N>, const N: usize>(
    server_public: &[u8],
    c: &[u64; N],
    c_x: &mut [u8],
    z_x: &mut [u8],
) -> Result<(), Error> {
    let s = dragonfly::peer_element::<A, N>(server_public)?;
    let cg = point::mul_by_generator::<A, N>(c);
    let (cg, _) = point::to_affine::<A, N>(&cg);
    crate::nist::arith::field::to_bytes::<A, N>(&cg.x, c_x);
    let s = point::from_affine::<A, N>(&s, point::FINITE);
    let mut z = point::mul::<A, N>(&s, c);
    let (mut za, inf) = point::to_affine::<A, N>(&z);
    point::wipe::<A, N>(&mut z);
    crate::nist::arith::field::to_bytes::<A, N>(&za.x, z_x);
    zeroize_u64(&mut za.x);
    zeroize_u64(&mut za.y);
    if public(inf) {
        return Err(Error::KeyAgreementFailed);
    }
    Ok(())
}

/// A client secret `c` with `1 < c < q - 1` (§4.3.1).
fn client_secret<A: Arith<N>, const N: usize>(
    fixed: Option<&[u8]>,
    rng: &dyn SecureRandom,
) -> Result<[u64; N], Error> {
    let one = scalar::from_u64::<A, N>(1);
    for _ in 0..8 {
        let mut c = match fixed {
            Some(bytes) => {
                let len = <A::Soft as NistCurve<N>>::FIELD_LEN;
                if bytes.len() != len {
                    return Err(Error::InvalidLength);
                }
                scalar::from_bytes::<A, N>(bytes)?
            }
            None => scalar::generate::<A, N>(rng)?,
        };
        let minus = scalar::neg::<A, N>(&c);
        if !public(mont::eq(&c, &one) | mont::eq(&minus, &one) | mont::is_zero(&c)) {
            return Ok(c);
        }
        zeroize_u64(&mut c);
        if fixed.is_some() {
            return Err(Error::InvalidKey);
        }
    }
    Err(Error::RandomFailure)
}

fn protect_on<A: Arith<N>, const N: usize>(
    curve: Curve,
    server_public: &[u8],
    fixed: Option<&[u8]>,
    plaintext: &[u8],
    rng: &dyn SecureRandom,
    out: &mut [u8],
) -> Result<usize, Error> {
    let len = curve.field_len();
    let total = protected_len(curve, plaintext.len());
    if out.len() < total {
        return Err(Error::InvalidLength);
    }
    let mut c = client_secret::<A, N>(fixed, rng)?;
    let mut z = [0u8; MAX_FIELD_LEN];
    let r = client_dh::<A, N>(server_public, &c, &mut out[..len], &mut z[..len]);
    zeroize_u64(&mut c);
    let siv = r.and_then(|()| siv_for(curve, &z[..len]));
    zeroize_bytes(&mut z);
    let siv = siv?;
    let (tag, body) = out[len..total].split_at_mut(TAG_LEN);
    body.copy_from_slice(plaintext);
    let v = siv.seal_in_place(&[], body)?;
    tag.copy_from_slice(&v);
    Ok(total)
}

fn protect(
    curve: Curve,
    server_public: &[u8],
    fixed: Option<&[u8]>,
    plaintext: &[u8],
    rng: &dyn SecureRandom,
    out: &mut [u8],
) -> Result<usize, Error> {
    check_curve(curve)?;
    match curve {
        Curve::P256 => protect_on::<A256, 4>(curve, server_public, fixed, plaintext, rng, out),
        _ => protect_on::<A521, 9>(curve, server_public, fixed, plaintext, rng, out),
    }
}

/// Protects a user name for a server whose protection key on `curve` is
/// `server_public` (uncompressed SEC 1): writes `x(C) || V || C`
/// (RFC 8492 §4.3.1) to the start of `out` and returns its length,
/// [`protected_len`]. `plaintext` is the user name with any padding the
/// caller adds (§4.3.1 recommends padding with zero bytes to at least
/// 128 bytes).
///
/// # Errors
///
/// [`Error::Unsupported`] for P-384, [`Error::InvalidEncoding`] or
/// [`Error::InvalidKey`] for a public key that is not an uncompressed
/// point of the curve, [`Error::InvalidLength`] when `out` is too short,
/// [`Error::RandomFailure`] if `rng` fails.
pub fn protect_username(
    curve: Curve,
    server_public: &[u8],
    plaintext: &[u8],
    rng: &dyn SecureRandom,
    out: &mut [u8],
) -> Result<usize, Error> {
    protect(curve, server_public, None, plaintext, rng, out)
}

/// [`protect_username`] with the client's secret `c` given (big-endian,
/// exactly the field length): for known-answer tests only.
///
/// # Errors
///
/// As [`protect_username`], and [`Error::InvalidKey`] for a `c` outside
/// `(1, q - 1)`.
#[doc(hidden)]
pub fn protect_username_with_secret(
    curve: Curve,
    server_public: &[u8],
    client_secret: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    protect(
        curve,
        server_public,
        Some(client_secret),
        plaintext,
        &crate::rand::FixedRng::new(&[]),
        out,
    )
}

/// A server's username-protection key pair (RFC 8492 §4.3): a static
/// secret, wiped on drop, on P-256 or P-521. The public key is
/// provisioned to clients with their credentials.
pub struct ProtectionKey {
    secret: Secret,
    public: [u8; MAX_ELEMENT_LEN],
}

fn public_of<A: Arith<N>, const N: usize>(s: &[u64; N], out: &mut [u8; MAX_ELEMENT_LEN]) {
    let p = point::mul_by_generator::<A, N>(s);
    let (a, inf) = point::to_affine::<A, N>(&p);
    point::encode::<A, N>(&a, inf, false, out);
}

impl ProtectionKey {
    fn from_secret(secret: Secret) -> Self {
        let mut public = [0u8; MAX_ELEMENT_LEN];
        match &secret {
            Secret::P256(s) => public_of::<A256, 4>(s, &mut public),
            Secret::P384(s) => public_of::<super::A384, 6>(s, &mut public),
            Secret::P521(s) => public_of::<A521, 9>(s, &mut public),
        }
        Self { secret, public }
    }

    /// Draws a key pair on `curve`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for P-384, [`Error::RandomFailure`] if `rng`
    /// fails.
    pub fn generate(curve: Curve, rng: &dyn SecureRandom) -> Result<Self, Error> {
        check_curve(curve)?;
        let secret = match curve {
            Curve::P256 => Secret::P256(scalar::generate::<A256, 4>(rng)?),
            _ => Secret::P521(scalar::generate::<A521, 9>(rng)?),
        };
        Ok(Self::from_secret(secret))
    }

    /// A stored key: the secret scalar, big-endian in exactly the field
    /// length, in `[1, q - 1]`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for P-384, [`Error::InvalidLength`],
    /// [`Error::InvalidEncoding`] or [`Error::InvalidKey`] for another
    /// length, a value not below `q`, or zero.
    pub fn from_secret_bytes(curve: Curve, secret: &[u8]) -> Result<Self, Error> {
        check_curve(curve)?;
        if secret.len() != curve.field_len() {
            return Err(Error::InvalidLength);
        }
        let secret = match curve {
            Curve::P256 => Secret::P256(scalar::from_bytes::<A256, 4>(secret)?),
            _ => Secret::P521(scalar::from_bytes::<A521, 9>(secret)?),
        };
        let zero = match &secret {
            Secret::P256(s) => mont::is_zero(s),
            Secret::P384(s) => mont::is_zero(s),
            Secret::P521(s) => mont::is_zero(s),
        };
        if public(zero) {
            return Err(Error::InvalidKey);
        }
        Ok(Self::from_secret(secret))
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> Curve {
        match self.secret {
            Secret::P256(_) => Curve::P256,
            Secret::P384(_) => Curve::P384,
            Secret::P521(_) => Curve::P521,
        }
    }

    /// The public key, uncompressed (`04 || x || y`).
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public[..self.curve().element_len()]
    }

    /// Recovers the plaintext (the user name with the client's padding) of
    /// a protected name (RFC 8492 §4.3.2) into the start of `out` and
    /// returns its length.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for a protected name shorter than the
    /// x-coordinate and the IV or an `out` too short for the plaintext,
    /// [`Error::InvalidEncoding`] or [`Error::InvalidKey`] for an
    /// x-coordinate that is not below `p` or not on the curve, and
    /// [`Error::DecryptFailed`] when AES-SIV fails. RFC 8492 treats every
    /// failure as an unknown user.
    pub fn recover(&self, protected: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let curve = self.curve();
        let len = curve.field_len();
        if protected.len() < len + TAG_LEN {
            return Err(Error::InvalidLength);
        }
        let (x, rest) = protected.split_at(len);
        let (v, body) = rest.split_at(TAG_LEN);
        if out.len() < body.len() {
            return Err(Error::InvalidLength);
        }
        let mut z = [0u8; MAX_FIELD_LEN];
        let r = match &self.secret {
            Secret::P256(s) => server_dh::<A256, 4>(x, s, &mut z[..len]),
            Secret::P521(s) => server_dh::<A521, 9>(x, s, &mut z[..len]),
            Secret::P384(_) => Err(Error::Unsupported),
        };
        let siv = r.and_then(|()| siv_for(curve, &z[..len]));
        zeroize_bytes(&mut z);
        let siv = siv?;
        let out = &mut out[..body.len()];
        out.copy_from_slice(body);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(v);
        siv.open_in_place(&[], &tag, out)?;
        Ok(out.len())
    }
}

/// `x(s C)` for the client's x-coordinate (§4.3.2).
fn server_dh<A: Arith<N>, const N: usize>(
    x: &[u8],
    s: &[u64; N],
    z_x: &mut [u8],
) -> Result<(), Error> {
    let c = dragonfly::lift_x::<A, N>(x)?;
    let c = point::from_affine::<A, N>(&c, point::FINITE);
    let mut z = point::mul::<A, N>(&c, s);
    let (mut za, inf) = point::to_affine::<A, N>(&z);
    point::wipe::<A, N>(&mut z);
    crate::nist::arith::field::to_bytes::<A, N>(&za.x, z_x);
    zeroize_u64(&mut za.x);
    zeroize_u64(&mut za.y);
    if public(inf) {
        return Err(Error::KeyAgreementFailed);
    }
    Ok(())
}

impl core::fmt::Debug for ProtectionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProtectionKey")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}
