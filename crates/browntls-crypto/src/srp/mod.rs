//! SRP-6a over the RFC 5054 groups, as the TLS SRP cipher suites use it
//! (RFC 5054 §2.4 to §2.6).
//!
//! # Groups
//!
//! Only the RFC 5054 Appendix A groups of at least 2048 bits are offered
//! ([`Group`]): the 1024- and 1536-bit groups fall below the 112-bit floor
//! of RFC 9325 §4.1. Each modulus `N` is a safe prime and `g` a primitive
//! root (RFC 5054 §2.5.3, Appendix A); every one is a whole number of 64-bit
//! limbs with a non-zero top limb. A client accepts a server's `(N, g)` only
//! when [`Group::from_params`] recognises it, which RFC 5054 §2.5.3 allows
//! ("parameters from this appendix") and §3.2 recommends.
//!
//! # Computations
//!
//! With `H = SHA-1`, `PAD()` the big-endian encoding left-padded to the
//! length of `N`, and `|` concatenation (RFC 5054 §2.1, §2.4, §2.6):
//!
//! ```text
//! x = H(s | H(I | ":" | P))        v = g^x % N         k = H(N | PAD(g))
//! A = g^a % N                      B = (k*v + g^b) % N  u = H(PAD(A) | PAD(B))
//! client: S = (B - k*g^x) ^ (a + u*x) % N
//! server: S = (A * v^u) ^ b % N
//! ```
//!
//! The premaster secret is `S` as an integer: big-endian without leading
//! zero bytes (the "implicit conversion" of RFC 5054 §2.1). SHA-1 is used
//! here as RFC 5054 §3.4 describes, for `x`, `k` and `u`, never for a
//! signature (RFC 9155).
//!
//! # Checks
//!
//! A peer's public value is accepted with at most [`Group::element_len`]
//! bytes (leading zeros allowed) and a value in `[1, N)`; zero is refused
//! as RFC 5054 §2.5.3 (`B % N = 0`) and §2.5.4 (`A % N = 0`) require, and a
//! value of `N` or more, which no honest peer sends, is refused rather
//! than reduced.
//! A scrambling parameter `u = 0` and a shared value `S = 0` are refused
//! too ([`Error::KeyAgreementFailed`]); neither happens with honest peers.
//!
//! # Private exponents
//!
//! `a` and `b` are [`Group::exponent_bits`] uniformly random bits: 256 bits
//! for the 2048-bit group, then as for the RFC 7919 groups of the same size
//! ([`crate::ffdhe`]), always at least the 256 random bits of RFC 5054
//! §3.1. No bit is forced: the exponentiation runs over every limb of the
//! exponent whatever its value.
//!
//! # Timing
//!
//! Every exponentiation whose exponent or base is secret (`g^x`, `g^b`,
//! `v^u`, the client's `(a + u x)` and the server's `b`) uses the
//! constant-time fixed-window exponentiation of the RSA arithmetic over all
//! the exponent's limbs, whose count depends only on the group. Modular
//! additions and subtractions are branch-free. The data-dependent
//! decisions are on public values (the length of a peer value, whether it
//! is zero or below `N`, `u = 0`), on whether
//! a verifier is below `N`, and on `S = 0`; only the accept or reject
//! outcome of those is declassified. The length of the premaster secret
//! (how many leading zero bytes `S` has) is revealed by the TLS key
//! schedule that hashes it; both `a` and `b` are fresh per handshake, so
//! the Raccoon attack on reused Diffie-Hellman secrets does not apply. The
//! SHA-1 computations run in time that depends on the input lengths only.
//!
//! # Memory
//!
//! Nothing is heap allocated. Secret exponents, the verifier, every secret
//! big-number temporary and the SHA-1 states that hash the password are
//! zeroised after use or on drop. The SHA-1 compression function's own
//! stack temporaries (its message schedule) are not wiped, as in the other
//! hash functions of this crate.
//!
//! ```
//! use browntls_crypto::rand::OsRng;
//! use browntls_crypto::srp::{Client, Group, Server, verifier};
//!
//! let group = Group::Srp2048;
//! let (user, password, salt) = (b"alice", b"password123", [7u8; 16]);
//! let mut v = [0u8; 256];
//! verifier(group, user, password, &salt, &mut v)?;
//!
//! let server = Server::generate(group, &v, &OsRng)?;
//! let client = Client::generate(group, &OsRng)?;
//! let (mut a_pub, mut b_pub) = ([0u8; 256], [0u8; 256]);
//! client.public_key(&mut a_pub)?;
//! server.public_key(&mut b_pub)?;
//! let (mut s1, mut s2) = ([0u8; 256], [0u8; 256]);
//! let n1 = client.premaster_secret(&b_pub, user, password, &salt, &mut s1)?;
//! let n2 = server.premaster_secret(&a_pub, &mut s2)?;
//! assert_eq!(&s1[256 - n1..], &s2[256 - n2..]);
//! # Ok::<(), browntls_crypto::Error>(())
//! ```

mod groups;

use crate::Error;
use crate::hash::{HashFunction, Sha1};
use crate::rand::SecureRandom;
use crate::rsa::bigint::mont::{Kernel, Mont};
use crate::rsa::bigint::{self, HALF_LIMBS, MAX_LIMBS};
use crate::zeroize::Zeroize;

/// Length in bytes of the largest group's elements (8192 bits).
pub const MAX_ELEMENT_LEN: usize = 1024;

/// Length in bytes of `x`, `k` and `u` (SHA-1 outputs).
const HASH_LEN: usize = 20;
/// Limbs holding a SHA-1 output.
const HASH_LIMBS: usize = 3;
/// Limbs of the longest private exponent (the 8192-bit group's 448 bits).
const MAX_EXPONENT_LIMBS: usize = 7;
/// Limbs of the client's combined exponent `a + u x`: the larger of `a`
/// and the 320-bit product `u x`, plus a carry limb.
const MAX_CLIENT_EXPONENT_LIMBS: usize = MAX_EXPONENT_LIMBS + 1;

/// An RFC 5054 Appendix A group of at least 2048 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Group {
    /// The 2048-bit group (RFC 5054 Appendix A.3), `g = 2`.
    Srp2048,
    /// The 3072-bit group (RFC 5054 Appendix A.4), `g = 5`.
    Srp3072,
    /// The 4096-bit group (RFC 5054 Appendix A.5), `g = 5`.
    Srp4096,
    /// The 6144-bit group (RFC 5054 Appendix A.6), `g = 5`.
    Srp6144,
    /// The 8192-bit group (RFC 5054 Appendix A.7), `g = 19`.
    Srp8192,
    /// The 1024-bit group (RFC 5054 Appendix A.1), for the Appendix B
    /// test vectors only.
    #[cfg(test)]
    Srp1024,
}

impl Group {
    /// Every group, smallest first.
    pub const ALL: [Self; 5] = [
        Self::Srp2048,
        Self::Srp3072,
        Self::Srp4096,
        Self::Srp6144,
        Self::Srp8192,
    ];

    /// Size of the prime `N` in bits.
    #[must_use]
    pub const fn prime_bits(self) -> usize {
        match self {
            Self::Srp2048 => 2048,
            Self::Srp3072 => 3072,
            Self::Srp4096 => 4096,
            Self::Srp6144 => 6144,
            Self::Srp8192 => 8192,
            #[cfg(test)]
            Self::Srp1024 => 1024,
        }
    }

    /// Length in bytes of `N`, and so of `PAD()`ded values.
    #[must_use]
    pub const fn element_len(self) -> usize {
        self.prime_bits() / 8
    }

    /// The prime `N`, big-endian, as printed in RFC 5054 Appendix A (its
    /// first byte is not zero).
    #[must_use]
    pub fn prime_be(self) -> &'static [u8] {
        match self {
            Self::Srp2048 => &groups::SRP2048,
            Self::Srp3072 => &groups::SRP3072,
            Self::Srp4096 => &groups::SRP4096,
            Self::Srp6144 => &groups::SRP6144,
            Self::Srp8192 => &groups::SRP8192,
            #[cfg(test)]
            Self::Srp1024 => &groups::SRP1024,
        }
    }

    /// The generator `g`.
    #[must_use]
    pub const fn generator(self) -> u8 {
        match self {
            Self::Srp2048 => 2,
            Self::Srp3072 | Self::Srp4096 | Self::Srp6144 => 5,
            Self::Srp8192 => 19,
            #[cfg(test)]
            Self::Srp1024 => 2,
        }
    }

    /// The group whose prime and generator are `prime` and `generator`
    /// (big-endian; leading zero bytes are ignored), or `None` for any
    /// other parameters, including the 1024- and 1536-bit RFC 5054 groups.
    #[must_use]
    pub fn from_params(prime: &[u8], generator: &[u8]) -> Option<Self> {
        let prime = strip_leading_zeros(prime);
        let generator = strip_leading_zeros(generator);
        Self::ALL
            .into_iter()
            .find(|g| g.prime_be() == prime && generator == [g.generator()])
    }

    /// Length in bits of a private exponent `a` or `b`.
    #[must_use]
    pub const fn exponent_bits(self) -> usize {
        64 * self.exponent_limbs()
    }

    /// Number of 64-bit limbs of `N`.
    const fn limbs(self) -> usize {
        self.prime_bits() / 64
    }

    /// Number of 64-bit limbs of a private exponent.
    const fn exponent_limbs(self) -> usize {
        match self {
            Self::Srp2048 => 4,
            Self::Srp3072 => 5,
            Self::Srp4096 | Self::Srp6144 => 6,
            Self::Srp8192 => 7,
            #[cfg(test)]
            Self::Srp1024 => 4,
        }
    }

    /// Number of 64-bit limbs of the client's exponent `a + u x`.
    const fn client_exponent_limbs(self) -> usize {
        let a = self.exponent_limbs();
        let ux = 2 * HASH_LIMBS;
        (if a > ux { a } else { ux }) + 1
    }

    /// `k = H(N | PAD(g))` (RFC 5054 §2.5.3).
    fn multiplier(self) -> [u8; HASH_LEN] {
        let mut h = Sha1::new();
        h.update(self.prime_be());
        let mut g = [0u8; MAX_ELEMENT_LEN];
        let n = self.element_len();
        g[n - 1] = self.generator();
        h.update(&g[..n]);
        h.finalize()
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    &bytes[zeros..]
}

/// `x = H(s | H(I | ":" | P))` (RFC 5054 §2.4).
fn private_key_x(salt: &[u8], username: &[u8], password: &[u8]) -> [u8; HASH_LEN] {
    // Both states hold secrets (the password, then `H(I | ":" | P)`):
    // they are wiped once finished.
    let mut inner = Sha1::new();
    inner.update(username);
    inner.update(b":");
    inner.update(password);
    let mut ip = inner.finalize_wiped();
    let mut outer = Sha1::new();
    outer.update(salt);
    outer.update(&ip);
    ip.zeroize();
    outer.finalize_wiped()
}

/// `u = H(PAD(A) | PAD(B))` (RFC 5054 §2.6), from padded encodings.
fn scrambler(a_pub: &[u8], b_pub: &[u8]) -> [u8; HASH_LEN] {
    let mut h = Sha1::new();
    h.update(a_pub);
    h.update(b_pub);
    h.finalize()
}

/// Computes the verifier `v = g^x % N` for `username`, `password` and
/// `salt` (RFC 5054 §2.4) into `out`, which must be exactly
/// [`Group::element_len`] bytes (big-endian, left-padded).
///
/// The user name and password are used as given: RFC 5054 §2.3 has them
/// prepared with SASLprep, which is the caller's to apply.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] if `out` has the wrong length.
pub fn verifier(
    group: Group,
    username: &[u8],
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    verifier_with(group, username, password, salt, out, Kernel::detect())
}

fn verifier_with(
    group: Group,
    username: &[u8],
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
    kernel: Kernel,
) -> Result<(), Error> {
    if out.len() != group.element_len() {
        return Err(Error::InvalidLength);
    }
    let mut x = private_key_x(salt, username, password);
    let result = with_arith(group, kernel, |arith| {
        let len = arith.len();
        let mut x_l = hash_limbs(&x)?;
        let mut v = [0u64; MAX_LIMBS];
        arith.pow_g(&x_l, &mut v[..len]);
        x_l.zeroize();
        bigint::to_be_bytes(&v[..len], out);
        v.zeroize();
        Ok(())
    });
    x.zeroize();
    result
}

/// The client side of one SRP exchange: the secret `a` and the public
/// `A = g^a % N`. The exponent is zeroised on drop.
pub struct Client {
    group: Group,
    a: [u64; MAX_EXPONENT_LIMBS],
    a_pub: [u8; MAX_ELEMENT_LEN],
}

impl Client {
    /// Draws `a` as [`Group::exponent_bits`] random bits and computes `A`
    /// (one exponentiation).
    ///
    /// # Errors
    ///
    /// Returns [`Error::RandomFailure`] if the random source fails (or
    /// yields a zero exponent).
    pub fn generate(group: Group, rng: &dyn SecureRandom) -> Result<Self, Error> {
        let a = random_exponent(group, rng)?;
        Self::new(group, a, Kernel::detect())
    }

    /// Imports the secret exponent `a`: at most
    /// [`Group::exponent_bits`] bits, big-endian, not zero.
    ///
    /// Intended for known-answer tests; exchanges should use
    /// [`Self::generate`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKey`] for a zero or too long exponent.
    pub fn from_exponent_be(group: Group, exponent: &[u8]) -> Result<Self, Error> {
        let a = import_exponent(group, exponent)?;
        Self::new(group, a, Kernel::detect())
    }

    fn new(group: Group, a: [u64; MAX_EXPONENT_LIMBS], kernel: Kernel) -> Result<Self, Error> {
        let mut client = Self {
            group,
            a,
            a_pub: [0; MAX_ELEMENT_LEN],
        };
        let n = group.element_len();
        with_arith(group, kernel, |arith| {
            let len = arith.len();
            let mut y = [0u64; MAX_LIMBS];
            arith.pow_g(&client.a[..group.exponent_limbs()], &mut y[..len]);
            bigint::to_be_bytes(&y[..len], &mut client.a_pub[..n]);
            Ok(())
        })?;
        Ok(client)
    }

    /// The client's group.
    #[must_use]
    pub fn group(&self) -> Group {
        self.group
    }

    /// Writes `PAD(A)` into `out`, which must be exactly
    /// [`Group::element_len`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `out` has the wrong length.
    pub fn public_key(&self, out: &mut [u8]) -> Result<(), Error> {
        let n = self.group.element_len();
        if out.len() != n {
            return Err(Error::InvalidLength);
        }
        out.copy_from_slice(&self.a_pub[..n]);
        Ok(())
    }

    /// Computes the premaster secret `S = (B - k g^x)^(a + u x) % N` from
    /// the server's `B` and the user's credentials (RFC 5054 §2.6).
    ///
    /// `out` must be exactly [`Group::element_len`] bytes; it receives `S`
    /// left-padded, and the returned length `len` says that the premaster
    /// secret is `out[out.len() - len..]` (no leading zero byte).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `out` has the wrong length,
    /// [`Error::InvalidKey`] for a `B` longer than `N`, zero, or not below
    /// `N`, and [`Error::KeyAgreementFailed`] if `u` or `S` is
    /// zero. `out` is zero on error.
    pub fn premaster_secret(
        &self,
        server_public: &[u8],
        username: &[u8],
        password: &[u8],
        salt: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.premaster_secret_with(
            server_public,
            username,
            password,
            salt,
            out,
            Kernel::detect(),
        )
    }

    fn premaster_secret_with(
        &self,
        server_public: &[u8],
        username: &[u8],
        password: &[u8],
        salt: &[u8],
        out: &mut [u8],
        kernel: Kernel,
    ) -> Result<usize, Error> {
        let group = self.group;
        let n = group.element_len();
        if out.len() != n {
            return Err(Error::InvalidLength);
        }
        out.fill(0);
        let mut b_pub = [0u8; MAX_ELEMENT_LEN];
        let mut x = private_key_x(salt, username, password);
        let result = with_arith(group, kernel, |arith| {
            let len = arith.len();
            let mut b = [0u64; MAX_LIMBS];
            arith.load_peer(server_public, &mut b[..len])?;
            bigint::to_be_bytes(&b[..len], &mut b_pub[..n]);
            let u = scrambler(&self.a_pub[..n], &b_pub[..n]);
            if u.iter().all(|&byte| byte == 0) {
                return Err(Error::KeyAgreementFailed);
            }

            // base = B - k g^x (mod N), in Montgomery form.
            let mut x_l = hash_limbs(&x)?;
            let mut gx = [0u64; MAX_LIMBS];
            arith.pow_g_mont(&x_l, &mut gx[..len]);
            let mut k = [0u64; MAX_LIMBS];
            bigint::from_be_bytes(&mut k[..len], &group.multiplier())?;
            let mut base = [0u64; MAX_LIMBS];
            arith.mul_plain(&mut base[..len], &gx[..len], &k[..len]);
            let mut b_m = [0u64; MAX_LIMBS];
            arith.to_mont(&mut b_m[..len], &b[..len]);
            bigint::mod_sub(&mut gx[..len], &b_m[..len], &base[..len], arith.modulus());

            // e = a + u x, over a length that depends on the group only.
            let mut e = [0u64; MAX_CLIENT_EXPONENT_LIMBS];
            let e_len = group.client_exponent_limbs();
            let u_l = hash_limbs(&u)?;
            bigint::mul(&mut e[..2 * HASH_LIMBS], &u_l, &x_l);
            let mut a = [0u64; MAX_CLIENT_EXPONENT_LIMBS];
            a[..group.exponent_limbs()].copy_from_slice(&self.a[..group.exponent_limbs()]);
            bigint::add_assign(&mut e[..e_len], &a[..e_len]);

            let mut s = [0u64; MAX_LIMBS];
            arith.exp_mont(&mut base[..len], &gx[..len], &e[..e_len]);
            arith.demont(&mut s[..len], &base[..len]);
            let result = finish_secret(&s[..len], out);
            for buf in [&mut gx, &mut base, &mut b_m, &mut s] {
                buf.zeroize();
            }
            e.zeroize();
            a.zeroize();
            x_l.zeroize();
            result
        });
        x.zeroize();
        if result.is_err() {
            out.fill(0);
        }
        result
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.a.zeroize();
    }
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("srp::Client")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// The server side of one SRP exchange: the user's verifier `v`, the
/// secret `b` and the public `B = (k v + g^b) % N`. The verifier and the
/// exponent are zeroised on drop.
pub struct Server {
    group: Group,
    v: [u64; MAX_LIMBS],
    b: [u64; MAX_EXPONENT_LIMBS],
    b_pub: [u8; MAX_ELEMENT_LEN],
}

impl Server {
    /// Draws `b` as [`Client::generate`] draws `a` and computes `B` for
    /// `verifier` (big-endian, at most [`Group::element_len`] bytes).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKey`] if the verifier is not in `[1, N)`,
    /// [`Error::RandomFailure`] if the random source fails.
    pub fn generate(group: Group, verifier: &[u8], rng: &dyn SecureRandom) -> Result<Self, Error> {
        let b = random_exponent(group, rng)?;
        Self::new(group, verifier, b, Kernel::detect())
    }

    /// Imports the secret exponent `b` as [`Client::from_exponent_be`]
    /// imports `a`.
    ///
    /// Intended for known-answer tests; exchanges should use
    /// [`Self::generate`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKey`] for a zero or too long exponent, or a
    /// verifier not in `[1, N)`.
    pub fn from_exponent_be(group: Group, verifier: &[u8], exponent: &[u8]) -> Result<Self, Error> {
        let b = import_exponent(group, exponent)?;
        Self::new(group, verifier, b, Kernel::detect())
    }

    fn new(
        group: Group,
        verifier: &[u8],
        b: [u64; MAX_EXPONENT_LIMBS],
        kernel: Kernel,
    ) -> Result<Self, Error> {
        let mut server = Self {
            group,
            v: [0; MAX_LIMBS],
            b,
            b_pub: [0; MAX_ELEMENT_LEN],
        };
        let n = group.element_len();
        with_arith(group, kernel, |arith| {
            let len = arith.len();
            if verifier.len() > n {
                return Err(Error::InvalidKey);
            }
            bigint::from_be_bytes(&mut server.v[..len], verifier)?;
            // Only whether the verifier is usable is declassified.
            let in_range = bigint::ct_lt(&server.v[..len], arith.modulus())
                .and(!bigint::is_zero(&server.v[..len]));
            if !in_range.declassify() {
                return Err(Error::InvalidKey);
            }
            // B = k v + g^b (mod N), in Montgomery form, then out of it.
            let mut gb = [0u64; MAX_LIMBS];
            arith.pow_g_mont(&server.b[..group.exponent_limbs()], &mut gb[..len]);
            let mut k = [0u64; MAX_LIMBS];
            bigint::from_be_bytes(&mut k[..len], &group.multiplier())?;
            let mut v_m = [0u64; MAX_LIMBS];
            arith.to_mont(&mut v_m[..len], &server.v[..len]);
            let mut kv = [0u64; MAX_LIMBS];
            arith.mul_plain(&mut kv[..len], &v_m[..len], &k[..len]);
            let mut sum = [0u64; MAX_LIMBS];
            bigint::mod_add(&mut sum[..len], &kv[..len], &gb[..len], arith.modulus());
            let mut y = [0u64; MAX_LIMBS];
            arith.demont(&mut y[..len], &sum[..len]);
            bigint::to_be_bytes(&y[..len], &mut server.b_pub[..n]);
            for buf in [&mut gb, &mut v_m, &mut kv, &mut sum] {
                buf.zeroize();
            }
            Ok(())
        })?;
        Ok(server)
    }

    /// The server's group.
    #[must_use]
    pub fn group(&self) -> Group {
        self.group
    }

    /// Writes `PAD(B)` into `out`, which must be exactly
    /// [`Group::element_len`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `out` has the wrong length.
    pub fn public_key(&self, out: &mut [u8]) -> Result<(), Error> {
        let n = self.group.element_len();
        if out.len() != n {
            return Err(Error::InvalidLength);
        }
        out.copy_from_slice(&self.b_pub[..n]);
        Ok(())
    }

    /// Computes the premaster secret `S = (A v^u)^b % N` from the client's
    /// `A` (RFC 5054 §2.6), into `out` as [`Client::premaster_secret`]
    /// does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] if `out` has the wrong length,
    /// [`Error::InvalidKey`] for an `A` longer than `N`, zero, or not below
    /// `N`, and [`Error::KeyAgreementFailed`] if `u` or `S` is
    /// zero. `out` is zero on error.
    pub fn premaster_secret(&self, client_public: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.premaster_secret_with(client_public, out, Kernel::detect())
    }

    fn premaster_secret_with(
        &self,
        client_public: &[u8],
        out: &mut [u8],
        kernel: Kernel,
    ) -> Result<usize, Error> {
        let group = self.group;
        let n = group.element_len();
        if out.len() != n {
            return Err(Error::InvalidLength);
        }
        out.fill(0);
        let result = with_arith(group, kernel, |arith| {
            let len = arith.len();
            let mut a = [0u64; MAX_LIMBS];
            arith.load_peer(client_public, &mut a[..len])?;
            let mut a_pub = [0u8; MAX_ELEMENT_LEN];
            bigint::to_be_bytes(&a[..len], &mut a_pub[..n]);
            let u = scrambler(&a_pub[..n], &self.b_pub[..n]);
            if u.iter().all(|&byte| byte == 0) {
                return Err(Error::KeyAgreementFailed);
            }
            let u_l = hash_limbs(&u)?;

            // base = A v^u (mod N), in Montgomery form.
            let mut v_m = [0u64; MAX_LIMBS];
            arith.to_mont(&mut v_m[..len], &self.v[..len]);
            let mut vu = [0u64; MAX_LIMBS];
            arith.exp_mont(&mut vu[..len], &v_m[..len], &u_l);
            let mut a_m = [0u64; MAX_LIMBS];
            arith.to_mont(&mut a_m[..len], &a[..len]);
            let mut base = [0u64; MAX_LIMBS];
            arith.mul_mont(&mut base[..len], &a_m[..len], &vu[..len]);

            let mut s = [0u64; MAX_LIMBS];
            arith.exp_mont(
                &mut vu[..len],
                &base[..len],
                &self.b[..group.exponent_limbs()],
            );
            arith.demont(&mut s[..len], &vu[..len]);
            let result = finish_secret(&s[..len], out);
            for buf in [&mut v_m, &mut vu, &mut base, &mut s] {
                buf.zeroize();
            }
            result
        });
        if result.is_err() {
            out.fill(0);
        }
        result
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.v.zeroize();
        self.b.zeroize();
    }
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("srp::Server")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// Draws a private exponent of the group's length, every bit random
/// (RFC 5054 §3.1: at least 256 random bits).
fn random_exponent(
    group: Group,
    rng: &dyn SecureRandom,
) -> Result<[u64; MAX_EXPONENT_LIMBS], Error> {
    let limbs = group.exponent_limbs();
    let mut bytes = [0u8; MAX_EXPONENT_LIMBS * 8];
    let mut x = [0u64; MAX_EXPONENT_LIMBS];
    let result = rng
        .fill(&mut bytes[..limbs * 8])
        .and_then(|()| bigint::from_be_bytes(&mut x[..limbs], &bytes[..limbs * 8]));
    bytes.zeroize();
    if let Err(err) = result {
        x.zeroize();
        return Err(err);
    }
    // Zero has probability 2^-256 or less: a sign of a broken generator.
    // Only the decision is declassified.
    if bigint::is_zero(&x[..limbs]).declassify() {
        return Err(Error::RandomFailure);
    }
    Ok(x)
}

/// Imports a non-zero private exponent of at most the group's length.
fn import_exponent(group: Group, exponent: &[u8]) -> Result<[u64; MAX_EXPONENT_LIMBS], Error> {
    let limbs = group.exponent_limbs();
    let mut x = [0u64; MAX_EXPONENT_LIMBS];
    if bigint::from_be_bytes(&mut x[..limbs], exponent).is_err() {
        return Err(Error::InvalidKey);
    }
    // Only the accept / reject decision is declassified.
    if bigint::is_zero(&x[..limbs]).declassify() {
        return Err(Error::InvalidKey);
    }
    Ok(x)
}

/// Writes `s` (fully reduced, not zero) left-padded into `out` and returns
/// the length of its encoding without leading zero bytes.
fn finish_secret(s: &[u64], out: &mut [u8]) -> Result<usize, Error> {
    if bigint::is_zero(s).declassify() {
        return Err(Error::KeyAgreementFailed);
    }
    bigint::to_be_bytes(s, out);
    // The leading zero count is what the TLS key schedule reveals anyway
    // (see the module documentation).
    Ok(out.len() - out.iter().take_while(|b| **b == 0).count())
}

/// Modular arithmetic modulo one group's `N`. Values are `len()` limbs;
/// those "in Montgomery form" are multiplied by `R = 2^(64 len)`.
trait ArithOps {
    fn len(&self) -> usize;
    fn modulus(&self) -> &[u64];
    fn to_mont(&self, out: &mut [u64], a: &[u64]);
    fn demont(&self, out: &mut [u64], a: &[u64]);
    /// The Montgomery product of two values in Montgomery form.
    fn mul_mont(&self, out: &mut [u64], a: &[u64], b: &[u64]);
    /// `out = base^exp`, base and result in Montgomery form; constant
    /// time in both, over every limb of `exp`.
    fn exp_mont(&self, out: &mut [u64], base: &[u64], exp: &[u64]);
    /// `g` in Montgomery form.
    fn generator_mont(&self, out: &mut [u64]);
}

struct Arith<'a, const CAP: usize> {
    ctx: &'a Mont<CAP>,
    group: Group,
}

impl<const CAP: usize> ArithOps for Arith<'_, CAP> {
    fn len(&self) -> usize {
        self.ctx.len()
    }

    fn modulus(&self) -> &[u64] {
        self.ctx.modulus()
    }

    fn to_mont(&self, out: &mut [u64], a: &[u64]) {
        self.ctx.to_mont(out, a);
    }

    fn demont(&self, out: &mut [u64], a: &[u64]) {
        self.ctx.demont(out, a);
    }

    fn mul_mont(&self, out: &mut [u64], a: &[u64], b: &[u64]) {
        self.ctx.mul(out, a, b);
    }

    fn exp_mont(&self, out: &mut [u64], base: &[u64], exp: &[u64]) {
        self.ctx.exp_ct(out, base, exp);
    }

    fn generator_mont(&self, out: &mut [u64]) {
        let mut g = [0u64; MAX_LIMBS];
        g[0] = u64::from(self.group.generator());
        self.ctx.to_mont(out, &g[..self.len()]);
    }
}

impl dyn ArithOps + '_ {
    /// `out = a b` for `a` in Montgomery form and `b` not: the product is
    /// in Montgomery form.
    fn mul_plain(&self, out: &mut [u64], a: &[u64], b: &[u64]) {
        let len = self.len();
        let mut b_m = [0u64; MAX_LIMBS];
        self.to_mont(&mut b_m[..len], b);
        self.mul_mont(out, a, &b_m[..len]);
        b_m.zeroize();
    }

    /// `out = g^exp` in Montgomery form.
    fn pow_g_mont(&self, exp: &[u64], out: &mut [u64]) {
        let len = self.len();
        let mut g_m = [0u64; MAX_LIMBS];
        self.generator_mont(&mut g_m[..len]);
        self.exp_mont(out, &g_m[..len], exp);
    }

    /// `out = g^exp`, fully reduced.
    fn pow_g(&self, exp: &[u64], out: &mut [u64]) {
        let len = self.len();
        let mut y = [0u64; MAX_LIMBS];
        self.pow_g_mont(exp, &mut y[..len]);
        self.demont(out, &y[..len]);
        y.zeroize();
    }

    /// Loads a peer's public value (at most `N`'s length) and accepts it
    /// only in `[1, N)`: zero is `A % N = 0` or `B % N = 0` (RFC 5054
    /// §2.5.3, §2.5.4), and no honest peer sends `N` or more.
    fn load_peer(&self, peer: &[u8], out: &mut [u64]) -> Result<(), Error> {
        if peer.len() > 8 * self.len() {
            return Err(Error::InvalidKey);
        }
        bigint::from_be_bytes(out, peer)?;
        // Public data: the decisions may be declassified.
        if bigint::is_zero(out).declassify() || !bigint::ct_lt(out, self.modulus()).declassify() {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

/// Runs `f` with arithmetic modulo `group`'s `N`, in a Montgomery context
/// of 64 limbs up to 4096 bits and 128 beyond.
fn with_arith<R>(
    group: Group,
    kernel: Kernel,
    f: impl FnOnce(&dyn ArithOps) -> Result<R, Error>,
) -> Result<R, Error> {
    let len = group.limbs();
    let mut p = [0u64; MAX_LIMBS];
    bigint::from_be_bytes(&mut p[..len], group.prime_be())?;
    if len <= HALF_LIMBS {
        let ctx = Mont::<HALF_LIMBS>::new(&p[..len], kernel)?;
        f(&Arith { ctx: &ctx, group })
    } else {
        let ctx = Mont::<MAX_LIMBS>::new(&p[..len], kernel)?;
        f(&Arith { ctx: &ctx, group })
    }
}

/// A SHA-1 output as little-endian limbs.
fn hash_limbs(hash: &[u8; HASH_LEN]) -> Result<[u64; HASH_LIMBS], Error> {
    let mut out = [0u64; HASH_LIMBS];
    bigint::from_be_bytes(&mut out, hash)?;
    Ok(out)
}

#[cfg(test)]
mod tests;
