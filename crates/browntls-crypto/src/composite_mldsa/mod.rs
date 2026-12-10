//! Composite ML-DSA (RFC 10073): the eighteen PQ/T hybrid signature
//! algorithms that pair pure ML-DSA (FIPS 204) with RSASSA-PSS,
//! RSASSA-PKCS1-v1_5, ECDSA, Ed25519 or Ed448, and their X.509 and PKCS #8
//! encodings.
//!
//! ```
//! use browntls_crypto::composite_mldsa::{Algorithm, SigningKey};
//! use browntls_crypto::rand::OsRng;
//!
//! let sk = SigningKey::generate(Algorithm::MlDsa65EcdsaP256Sha512, &OsRng)?;
//! let sig = sk.sign(b"message", b"", &OsRng)?;
//! sk.verifying_key().verify(b"message", b"", &sig)?;
//! # Ok::<(), browntls_crypto::Error>(())
//! ```
//!
//! # Construction
//!
//! Every algorithm ([`Algorithm`]) fixes an ML-DSA parameter set, a
//! traditional algorithm with its hash (and, for RSA, the modulus size and
//! the PSS parameters of RFC 10073 §6.1), a pre-hash function `PH` and an
//! ASCII signature label. Signing and verifying build the message
//! representative (§2.2)
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || PH(M)
//! ```
//!
//! with `Prefix` the 32 octets `"CompositeAlgorithmSignatures2025"`
//! ([`PREFIX`]) and an application context `ctx` of at most 255 octets
//! ([`Algorithm::message_representative`]). The ML-DSA component signs `M'`
//! with pure ML-DSA and the label as its FIPS 204 context string, the
//! traditional component signs `M'` with its own hash (Ed25519 and Ed448
//! sign it directly, Ed448 with an empty context). The composite signature
//! is the fixed-length ML-DSA signature followed by the traditional one
//! (§4.3); public and private keys concatenate their components the same
//! way (§4.1, §4.2), with these component encodings (§4):
//!
//! | Component | Public key | Private key | Signature |
//! |---|---|---|---|
//! | ML-DSA | FIPS 204 `pkEncode` | the 32-octet seed `xi` | FIPS 204 `sigEncode` |
//! | RSA | PKCS #1 `RSAPublicKey` | `RSAPrivateKey`, version 0, no `otherPrimeInfos` | `k` octets (RFC 8017 §8.1.1, §8.2.1) |
//! | ECDSA | uncompressed X9.62 point | RFC 5915 `ECPrivateKey` with `namedCurve`, no `publicKey` | DER `Ecdsa-Sig-Value` |
//! | Ed25519 / Ed448 | raw 32 / 57 octets | raw 32 / 57 octets | raw 64 / 114 octets |
//!
//! # Keys and validation
//!
//! * [`VerifyingKey::from_bytes`] splits the composite key at the ML-DSA
//!   public key length and validates the traditional part for the
//!   algorithm: a strict DER `RSAPublicKey` whose modulus has exactly the
//!   algorithm's size; an uncompressed point on the algorithm's curve
//!   (compressed and hybrid points, the identity, coordinates `>= p` and
//!   points off the curve are rejected); an Ed25519 or Ed448 key of the
//!   exact length that decodes canonically to a point that is not of small
//!   order. The ML-DSA part, like FIPS 204 `pkDecode`, accepts any string of
//!   its length.
//! * RSA exponents: RFC 10073 §6 RECOMMENDS `e = 65537` and lets
//!   implementations reject others. Verification accepts what the crate's
//!   RSA verifier accepts, odd `3 <= e < 2^33` ([`crate::rsa`]): its
//!   PKCS #1 v1.5 verification compares the complete encoded message, so a
//!   small exponent opens no signature-forgery shortcut, and keys with
//!   legacy exponents interoperate. Generated keys use `e = 65537`.
//! * [`SigningKey::from_bytes`] reads `seed || tradSK`, derives the ML-DSA
//!   key from the seed (ML-DSA.KeyGen_internal) and validates the
//!   traditional key: an `RSAPrivateKey` with consistent CRT components,
//!   passing the RSA self-test, of exactly the algorithm's modulus size; an
//!   `ECPrivateKey` (version 1, private key of the curve's exact length,
//!   `namedCurve` naming the algorithm's curve) in DER, either without
//!   `publicKey`, as §4 requires, or with a `publicKey` equal to `d G`
//!   (tolerated: it carries no information the key does not already
//!   determine); or an EdDSA private key of the exact length.
//!   [`SigningKey::to_bytes`] always writes the form §4 requires.
//! * [`VerifyingKey::from_spki_der`] / [`VerifyingKey::to_spki_der`] read
//!   and write the `SubjectPublicKeyInfo` (§5): the composite OID with
//!   absent parameters (NULL parameters are rejected) and the raw composite
//!   key in a BIT STRING without unused bits.
//! * [`SigningKey::from_pkcs8_der`] reads a PKCS #8 `OneAsymmetricKey`
//!   (RFC 5958 version 1 or 2) in strict DER with the composite OID and
//!   absent parameters; attributes must have the DER `Attribute` structure
//!   and are otherwise ignored, and a `publicKey` (version 2 only) must
//!   equal the derived composite public key. [`SigningKey::to_pkcs8_der`]
//!   writes version 1 without attributes or public key.
//!
//! # Signing
//!
//! [`SigningKey::sign`] takes fresh randomness from `rng` for every
//! randomised step: the hedged ML-DSA `rnd`, the RFC 6979 hedge of ECDSA
//! nonces, the RSASSA-PSS salt and the RSA blinding factor. If `rng` fails
//! the call fails; nothing falls back to a deterministic mode.
//! [`SigningKey::sign_deterministic`] uses deterministic ML-DSA
//! (`rnd = 0^32`) and plain RFC 6979 ECDSA nonces, for reproducible
//! signatures in tests; it returns [`Error::Unsupported`] for the
//! RSASSA-PSS algorithms, whose salt must be random. RSASSA-PKCS1-v1_5 and
//! EdDSA signatures are deterministic in both. As the
//! [`crate::mldsa`] documentation explains, deterministic signing eases
//! fault and side-channel attacks; prefer [`SigningKey::sign`].
//!
//! # Security notes (RFC 10073 §9)
//!
//! * **Both components must verify.** [`VerifyingKey::verify`] accepts a
//!   signature only if the ML-DSA and the traditional signature both verify
//!   over `M'` (§3.3); a malformed or wrongly sized component, or trailing
//!   octets after the traditional signature, rejects it. The composite is
//!   existentially unforgeable while either component is, and `PH` is
//!   collision resistant (§9.2.1).
//! * **No key reuse.** The component keys of a composite key must be
//!   freshly generated for it and never used on their own, in another
//!   composite key or with another algorithm (§3.1, §9.3): reuse enables
//!   stripping attacks. [`SigningKey::generate`] always generates both
//!   components; this module cannot detect a key assembled from existing
//!   component keys and loaded with [`SigningKey::from_bytes`]. CAs
//!   checking revocation should check the component keys too
//!   ([`VerifyingKey::ml_dsa_public_key`],
//!   [`VerifyingKey::traditional_public_key`]).
//! * **Non-separability.** The prefix and the label bind each component
//!   signature to the composite algorithm: the ML-DSA signature does not
//!   verify under another context than the label, and a traditional
//!   signature over `M'` carries the prefix as evidence (weak
//!   non-separability, §9.2.3). A signature for one algorithm does not
//!   verify under another, even with the same component keys, because the
//!   label differs.
//! * **Not strongly unforgeable.** Mixing the components of two signatures
//!   of the same message, or mauling an ECDSA component, yields a new valid
//!   signature (§9.2.2): applications that need SUF-CMA must not use
//!   Composite ML-DSA.
//!
//! # Side channels and memory
//!
//! Each component inherits the constant-time behaviour of the crate's
//! implementation ([`crate::mldsa`], [`crate::rsa`], [`crate::nist`],
//! [`crate::brainpool`], [`crate::curve25519`], [`crate::curve448`]). The
//! composite layer adds no branch or memory index on secret data: it
//! dispatches on the public algorithm, and checks an encoded EC private key
//! against its canonical encodings with constant-time comparisons that
//! reveal only accept or reject. Errors do not tell which component
//! rejected a key or signature, but which component failed to sign can show
//! in timing (§3.2). Verification works on public data and stops at the
//! first failing component (§3.3).
//!
//! Keys are wiped on drop: each component key is boxed on its own (so the
//! heap holds exactly that key, which zeroises itself) and the ML-DSA seed
//! is kept in a [`Zeroizing`] buffer. [`SigningKey::to_bytes`] and
//! [`SigningKey::to_pkcs8_der`] return [`Zeroizing`] vectors sized up front,
//! so they never reallocate and leave a copy behind. As elsewhere in the
//! crate, moves are copies that are not wiped: generating or loading a key
//! can leave component keys (an RSA private key, before it is boxed) on the
//! stack.
//!
//! The module needs the `alloc` feature: keys and signatures live on the
//! heap.
//!
//! # Timings
//!
//! Release build, one core of a 2.3 GHz Xeon (4 vCPUs, x86-64), measured
//! by the ignored `timing` test of `tests/composite_mldsa`; "load" is
//! [`SigningKey::from_bytes`] with its validation, signing is hedged:
//!
//! | Algorithm | keygen | load | sign | verify |
//! | --- | ---: | ---: | ---: | ---: |
//! | MLDSA44-ECDSA-P256 | 0.08 ms | 0.08 ms | 0.36 ms | 0.12 ms |
//! | MLDSA44-RSA2048-PSS | 46 ms | 0.60 ms | 0.67 ms | 0.08 ms |
//! | MLDSA65-Ed25519 | 0.17 ms | 0.16 ms | 0.66 ms | 0.16 ms |
//! | MLDSA65-ECDSA-brainpoolP256r1 | 0.15 ms | 0.15 ms | 0.76 ms | 0.25 ms |
//! | MLDSA65-RSA3072-PKCS15 | 156 ms | 1.5 ms | 1.5 ms | 0.15 ms |
//! | MLDSA65-RSA4096-PSS | 403 ms | 2.8 ms | 2.0 ms | 0.17 ms |
//! | MLDSA87-ECDSA-P521 | 0.31 ms | 0.37 ms | 0.72 ms | 0.51 ms |
//! | MLDSA87-Ed448 | 0.23 ms | 0.24 ms | 0.80 ms | 0.51 ms |
//!
//! RSA key generation varies widely from key to key.

mod components;
mod params;
mod pkcs8;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

pub use params::{Algorithm, EcdsaCurve, MlDsaLevel, PreHash, Traditional};

use crate::Error;
use crate::hash::{DynHash, HashAlgorithm, Shake256};
use crate::mldsa::SEED_LEN;
use crate::rand::SecureRandom;
use crate::zeroize::Zeroizing;
use components::{MlDsaPublic, MlDsaSecret, TradPublic, TradSecret};

/// The prefix of every message representative: the ASCII string
/// `"CompositeAlgorithmSignatures2025"` (RFC 10073 §2.2).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// Maximum application context length in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Length of the ML-DSA seed at the start of a composite private key.
pub const ML_DSA_SEED_LEN: usize = SEED_LEN;

/// Capacity for the longest message representative.
const MAX_M_PRIME_LEN: usize = PREFIX.len() + params::MAX_LABEL_LEN + 1 + MAX_CONTEXT_LEN + 64;

/// The message representative `M'`, built without allocating.
struct MessageRepresentative {
    buf: [u8; MAX_M_PRIME_LEN],
    len: usize,
}

impl MessageRepresentative {
    /// `Prefix || Label || len(ctx) || ctx || PH(M)` (RFC 10073 §3.2 steps 1
    /// and 2, §3.3 steps 1 and 3).
    fn new(alg: Algorithm, msg: &[u8], ctx: &[u8]) -> Result<Self, Error> {
        let ctx_len = Algorithm::check_context(ctx)?;
        let mut m = Self {
            buf: [0; MAX_M_PRIME_LEN],
            len: 0,
        };
        m.push(PREFIX);
        m.push(alg.label().as_bytes());
        m.push(&[ctx_len]);
        m.push(ctx);
        match alg.pre_hash() {
            PreHash::Sha256 => m.push(DynHash::digest(HashAlgorithm::Sha256, msg).as_ref()),
            PreHash::Sha512 => m.push(DynHash::digest(HashAlgorithm::Sha512, msg).as_ref()),
            PreHash::Shake256 => {
                let end = m.len + PreHash::Shake256.output_len();
                Shake256::digest_into(msg, &mut m.buf[m.len..end]);
                m.len = end;
            }
        }
        Ok(m)
    }

    fn push(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Algorithm {
    /// The message representative
    /// `M' = Prefix || Label || len(ctx) || ctx || PH(M)` that both
    /// components sign (RFC 10073 §2.2; Appendix D gives examples).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` is longer than
    /// [`MAX_CONTEXT_LEN`] bytes.
    pub fn message_representative(self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(MessageRepresentative::new(self, msg, ctx)?
            .as_bytes()
            .to_vec())
    }
}

/// A composite ML-DSA verifying (public) key.
#[derive(Clone)]
pub struct VerifyingKey {
    alg: Algorithm,
    /// `mldsaPK || tradPK` (RFC 10073 §4.1).
    encoded: Vec<u8>,
    mldsa: MlDsaPublic,
    trad: TradPublic,
}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("algorithm", &self.alg)
            .finish_non_exhaustive()
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg && self.encoded == other.encoded
    }
}

impl Eq for VerifyingKey {}

impl VerifyingKey {
    /// Parses a raw composite public key `mldsaPK || tradPK` of `alg`
    /// (RFC 10073 §4.1) and validates both components; see the [module
    /// documentation](self) for the checks.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for every rejection.
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        let split = alg.ml_dsa().public_key_len();
        if bytes.len() <= split {
            return Err(Error::InvalidKey);
        }
        let (mldsa_pk, trad_pk) = bytes.split_at(split);
        let mldsa =
            MlDsaPublic::from_bytes(alg.ml_dsa(), mldsa_pk).map_err(|_| Error::InvalidKey)?;
        let trad = TradPublic::parse(alg.traditional(), trad_pk).map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            alg,
            encoded: bytes.to_vec(),
            mldsa,
            trad,
        })
    }

    /// Assembles a key from validated components.
    fn from_components(
        alg: Algorithm,
        mldsa: MlDsaPublic,
        trad: TradPublic,
    ) -> Result<Self, Error> {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(mldsa.as_bytes());
        trad.encode(&mut encoded)?;
        Ok(Self {
            alg,
            encoded,
            mldsa,
            trad,
        })
    }

    /// The algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The raw composite public key `mldsaPK || tradPK`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// The ML-DSA component public key (FIPS 204 encoding).
    #[must_use]
    pub fn ml_dsa_public_key(&self) -> &[u8] {
        &self.encoded[..self.alg.ml_dsa().public_key_len()]
    }

    /// The traditional component public key in its RFC 10073 §4 encoding.
    #[must_use]
    pub fn traditional_public_key(&self) -> &[u8] {
        &self.encoded[self.alg.ml_dsa().public_key_len()..]
    }

    /// Composite-ML-DSA.Verify (RFC 10073 §3.3): both the ML-DSA signature
    /// (with the label as context) and the traditional signature must
    /// verify over `M'`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` is longer than [`MAX_CONTEXT_LEN`]
    /// bytes; [`Error::InvalidSignature`] for every rejection of the
    /// signature, including malformed or wrongly sized components.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let m_prime = MessageRepresentative::new(self.alg, msg, ctx)?;
        let split = self.alg.ml_dsa().signature_len();
        if sig.len() <= split {
            return Err(Error::InvalidSignature);
        }
        let (mldsa_sig, trad_sig) = sig.split_at(split);
        self.mldsa
            .verify(m_prime.as_bytes(), self.alg.label().as_bytes(), mldsa_sig)?;
        self.trad
            .verify(self.alg.traditional(), m_prime.as_bytes(), trad_sig)
    }
}

/// A composite ML-DSA signing (private) key: the ML-DSA seed and key and the
/// traditional private key. Zeroised on drop.
pub struct SigningKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    mldsa: MlDsaSecret,
    trad: TradSecret,
    vk: VerifyingKey,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.vk.alg)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Composite-ML-DSA.KeyGen (RFC 10073 §3.1): a fresh 32-byte ML-DSA
    /// seed and a freshly generated traditional key (RSA with
    /// `e = 65537`). RSA key generation takes from tens of milliseconds
    /// (2048 bits) to seconds (4096 bits).
    ///
    /// # Errors
    ///
    /// [`Error::RandomFailure`] if `rng` fails (or, for RSA, no prime is
    /// found within the attempt budget).
    pub fn generate(alg: Algorithm, rng: &dyn SecureRandom) -> Result<Self, Error> {
        let mut seed = Zeroizing([0u8; SEED_LEN]);
        rng.fill(&mut seed.0)?;
        let trad = TradSecret::generate(alg.traditional(), rng)?;
        Self::from_parts(alg, &seed.0, trad)
    }

    /// Loads a raw composite private key `mldsaSeed || tradSK` of `alg`
    /// (RFC 10073 §4.2); see the [module documentation](self) for the
    /// accepted traditional encodings.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for every rejection.
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() <= SEED_LEN {
            return Err(Error::InvalidKey);
        }
        let (seed_bytes, trad_sk) = bytes.split_at(SEED_LEN);
        let mut seed = Zeroizing([0u8; SEED_LEN]);
        seed.0.copy_from_slice(seed_bytes);
        let trad = TradSecret::parse(alg.traditional(), trad_sk).map_err(|_| Error::InvalidKey)?;
        Self::from_parts(alg, &seed.0, trad).map_err(|_| Error::InvalidKey)
    }

    fn from_parts(alg: Algorithm, seed: &[u8; SEED_LEN], trad: TradSecret) -> Result<Self, Error> {
        let mldsa = MlDsaSecret::from_seed(alg.ml_dsa(), seed);
        let vk = VerifyingKey::from_components(alg, mldsa.public(), trad.public())?;
        let mut key = Self {
            seed: Zeroizing([0; SEED_LEN]),
            mldsa,
            trad,
            vk,
        };
        key.seed.0.copy_from_slice(seed);
        Ok(key)
    }

    /// The algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.vk.alg
    }

    /// The corresponding verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.vk
    }

    /// The raw composite private key `mldsaSeed || tradSK` (RFC 10073
    /// §4.2), with the traditional key in the form §4 requires.
    ///
    /// # Errors
    ///
    /// None in practice: an internal encoding buffer error would be
    /// [`Error::InvalidLength`].
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let max = SEED_LEN + TradSecret::encoded_max_len(self.vk.alg.traditional());
        let mut out = Zeroizing(Vec::with_capacity(max));
        out.0.extend_from_slice(&self.seed.0);
        self.trad.encode(&mut out.0)?;
        Ok(out)
    }

    /// Composite-ML-DSA.Sign (RFC 10073 §3.2) with application context
    /// `ctx`, hedged: every randomised step of the components draws from
    /// `rng` (see the [module documentation](self)).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` is longer than [`MAX_CONTEXT_LEN`]
    /// bytes; [`Error::RandomFailure`] if `rng` fails; any error of a
    /// component signer (for example [`Error::InvalidKey`] when the RSA
    /// fault check fails).
    pub fn sign(&self, msg: &[u8], ctx: &[u8], rng: &dyn SecureRandom) -> Result<Vec<u8>, Error> {
        self.sign_with(msg, ctx, Some(rng))
    }

    /// Composite-ML-DSA.Sign with deterministic components: ML-DSA with
    /// `rnd = 0^32` and RFC 6979 ECDSA nonces. Signing the same message
    /// twice gives the same signature. See the [module documentation](self)
    /// for why [`Self::sign`] is preferable.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for the RSASSA-PSS algorithms; otherwise as
    /// [`Self::sign`].
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        if matches!(self.vk.alg.traditional(), Traditional::RsaPss { .. }) {
            return Err(Error::Unsupported);
        }
        self.sign_with(msg, ctx, None)
    }

    fn sign_with(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: Option<&dyn SecureRandom>,
    ) -> Result<Vec<u8>, Error> {
        let alg = self.vk.alg;
        let m_prime = MessageRepresentative::new(alg, msg, ctx)?;
        let mut out = Vec::with_capacity(alg.max_signature_len());
        self.mldsa
            .sign(m_prime.as_bytes(), alg.label().as_bytes(), rng, &mut out)?;
        self.trad
            .sign(alg.traditional(), m_prime.as_bytes(), rng, &mut out)?;
        Ok(out)
    }
}
