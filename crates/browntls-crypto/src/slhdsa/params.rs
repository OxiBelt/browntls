//! SLH-DSA parameter sets (FIPS 205 §11, Table 2), the HashSLH-DSA
//! pre-hash functions (FIPS 205 §10.2.2) and the RFC 9909 algorithm
//! identifiers.

/// The largest security parameter `n` (bytes) of any parameter set.
pub(super) const MAX_N: usize = 32;
/// The largest WOTS+ length `len = 2 n + 3`.
pub(super) const MAX_LEN: usize = 2 * MAX_N + 3;
/// The largest FORS tree count `k`.
pub(super) const MAX_K: usize = 35;
/// The largest message digest length `m` (bytes).
pub(super) const MAX_M: usize = 49;
/// Winternitz parameter `w = 2^lg_w` with `lg_w = 4` for every set.
pub(super) const W: u32 = 16;

/// The hash family of a parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    /// SHA2 at security category 1 (every function on SHA-256).
    Sha2Cat1,
    /// SHA2 at security categories 3 and 5 (`F` and `PRF` on SHA-256,
    /// the other functions on SHA-512).
    Sha2Cat35,
    /// SHAKE256.
    Shake,
}

/// The FIPS 205 parameters of a set, in the form the algorithms use.
#[derive(Clone, Copy, Debug)]
pub(super) struct Params {
    /// Security parameter `n` in bytes.
    pub(super) n: usize,
    /// Total hypertree height `h`.
    pub(super) h: u32,
    /// Hypertree layers `d`.
    pub(super) d: u32,
    /// XMSS tree height `h' = h / d`.
    pub(super) hp: u32,
    /// FORS tree height `a`.
    pub(super) a: u32,
    /// FORS tree count `k`.
    pub(super) k: usize,
    /// Message digest length `m` in bytes.
    pub(super) m: usize,
    /// The hash family.
    pub(super) family: Family,
}

impl Params {
    /// WOTS+ chains `len = len1 + len2` with `len1 = 2 n` and `len2 = 3`
    /// (FIPS 205 §5, for `lg_w = 4` and `n` in {16, 24, 32}).
    pub(super) const fn len(&self) -> usize {
        2 * self.n + 3
    }

    /// `len1 = 2 n`.
    pub(super) const fn len1(&self) -> usize {
        2 * self.n
    }

    /// Bytes of the FORS part `md` of the digest: `ceil(k a / 8)`.
    pub(super) const fn md_len(&self) -> usize {
        (self.k * self.a as usize).div_ceil(8)
    }

    /// Bytes of the tree index in the digest: `ceil((h - h') / 8)`.
    pub(super) const fn tree_idx_len(&self) -> usize {
        ((self.h - self.hp) as usize).div_ceil(8)
    }

    /// Bytes of the leaf index in the digest: `ceil(h' / 8)`.
    pub(super) const fn leaf_idx_len(&self) -> usize {
        (self.hp as usize).div_ceil(8)
    }

    /// Length of a FORS signature: `k (a + 1) n`.
    pub(super) const fn fors_sig_len(&self) -> usize {
        self.k * (self.a as usize + 1) * self.n
    }

    /// Length of one XMSS signature: `(len + h') n`.
    pub(super) const fn xmss_sig_len(&self) -> usize {
        (self.len() + self.hp as usize) * self.n
    }

    /// Signature length `(1 + k (a + 1) + h + d len) n`.
    pub(super) const fn sig_len(&self) -> usize {
        self.n + self.fors_sig_len() + self.d as usize * self.xmss_sig_len()
    }
}

/// An SLH-DSA parameter set (FIPS 205 Table 2).
///
/// The `s` sets have small signatures and slow signing, the `f` sets fast
/// signing and larger signatures. 128, 192 and 256 are the NIST security
/// categories 1, 3 and 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// SLH-DSA-SHA2-128s.
    Sha2_128s,
    /// SLH-DSA-SHA2-128f.
    Sha2_128f,
    /// SLH-DSA-SHA2-192s.
    Sha2_192s,
    /// SLH-DSA-SHA2-192f.
    Sha2_192f,
    /// SLH-DSA-SHA2-256s.
    Sha2_256s,
    /// SLH-DSA-SHA2-256f.
    Sha2_256f,
    /// SLH-DSA-SHAKE-128s.
    Shake128s,
    /// SLH-DSA-SHAKE-128f.
    Shake128f,
    /// SLH-DSA-SHAKE-192s.
    Shake192s,
    /// SLH-DSA-SHAKE-192f.
    Shake192f,
    /// SLH-DSA-SHAKE-256s.
    Shake256s,
    /// SLH-DSA-SHAKE-256f.
    Shake256f,
}

/// `(n, h, d, h', a, k, m)` of the `s` and `f` sets per category.
const fn shape(set: ParameterSet) -> (usize, u32, u32, u32, u32, usize, usize) {
    use ParameterSet as P;
    match set {
        P::Sha2_128s | P::Shake128s => (16, 63, 7, 9, 12, 14, 30),
        P::Sha2_128f | P::Shake128f => (16, 66, 22, 3, 6, 33, 34),
        P::Sha2_192s | P::Shake192s => (24, 63, 7, 9, 14, 17, 39),
        P::Sha2_192f | P::Shake192f => (24, 66, 22, 3, 8, 33, 42),
        P::Sha2_256s | P::Shake256s => (32, 64, 8, 8, 14, 22, 47),
        P::Sha2_256f | P::Shake256f => (32, 68, 17, 4, 9, 35, 49),
    }
}

impl ParameterSet {
    /// Every parameter set, in the order of the RFC 9909 OIDs.
    pub const ALL: [Self; 12] = [
        Self::Sha2_128s,
        Self::Sha2_128f,
        Self::Sha2_192s,
        Self::Sha2_192f,
        Self::Sha2_256s,
        Self::Sha2_256f,
        Self::Shake128s,
        Self::Shake128f,
        Self::Shake192s,
        Self::Shake192f,
        Self::Shake256s,
        Self::Shake256f,
    ];

    /// The FIPS 205 name (`"SLH-DSA-SHA2-128s"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha2_128s => "SLH-DSA-SHA2-128s",
            Self::Sha2_128f => "SLH-DSA-SHA2-128f",
            Self::Sha2_192s => "SLH-DSA-SHA2-192s",
            Self::Sha2_192f => "SLH-DSA-SHA2-192f",
            Self::Sha2_256s => "SLH-DSA-SHA2-256s",
            Self::Sha2_256f => "SLH-DSA-SHA2-256f",
            Self::Shake128s => "SLH-DSA-SHAKE-128s",
            Self::Shake128f => "SLH-DSA-SHAKE-128f",
            Self::Shake192s => "SLH-DSA-SHAKE-192s",
            Self::Shake192f => "SLH-DSA-SHAKE-192f",
            Self::Shake256s => "SLH-DSA-SHAKE-256s",
            Self::Shake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// Position in [`Self::ALL`].
    const fn index(self) -> usize {
        self as usize
    }

    pub(super) const fn params(self) -> Params {
        let (n, h, d, hp, a, k, m) = shape(self);
        let family = if self.index() >= 6 {
            Family::Shake
        } else if n == 16 {
            Family::Sha2Cat1
        } else {
            Family::Sha2Cat35
        };
        Params {
            n,
            h,
            d,
            hp,
            a,
            k,
            m,
            family,
        }
    }

    /// Security parameter `n` in bytes (16, 24 or 32): the length of each
    /// seed, of `PK.root` and of the randomizer `R`.
    #[must_use]
    pub const fn n(self) -> usize {
        shape(self).0
    }

    /// Public key length `2 n` (`PK.seed || PK.root`).
    #[must_use]
    pub const fn verifying_key_len(self) -> usize {
        2 * self.n()
    }

    /// Private key length `4 n` (`SK.seed || SK.prf || PK.seed ||
    /// PK.root`).
    #[must_use]
    pub const fn signing_key_len(self) -> usize {
        4 * self.n()
    }

    /// Signature length (7856 bytes for SLH-DSA-*-128s up to 49856 bytes
    /// for SLH-DSA-*-256f).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.params().sig_len()
    }

    /// The pre-hash function RFC 9909 assigns to HashSLH-DSA with this set:
    /// SHA-256 for SHA2-128s/f, SHA-512 for SHA2-192s/f and SHA2-256s/f,
    /// SHAKE128 for SHAKE-128s/f and SHAKE256 for SHAKE-192s/f and
    /// SHAKE-256s/f.
    #[must_use]
    pub const fn rfc9909_pre_hash(self) -> PreHash {
        match self {
            Self::Sha2_128s | Self::Sha2_128f => PreHash::Sha256,
            Self::Sha2_192s | Self::Sha2_192f | Self::Sha2_256s | Self::Sha2_256f => {
                PreHash::Sha512
            }
            Self::Shake128s | Self::Shake128f => PreHash::Shake128,
            _ => PreHash::Shake256,
        }
    }
}

/// A pre-hash function of HashSLH-DSA (FIPS 205 §10.2.2).
///
/// Every function FIPS 205 lists that this crate implements: SHA-512/224,
/// SHA-512/256 and SHA3-224 are not available.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreHash {
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 with 256 bits of output.
    Shake128,
    /// SHAKE256 with 512 bits of output.
    Shake256,
}

impl PreHash {
    /// Every pre-hash function.
    pub const ALL: [Self; 9] = [
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
    ];

    /// Length of the digest `PH_M` in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha224 => 28,
            Self::Sha256 | Self::Sha3_256 | Self::Shake128 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 64,
        }
    }

    /// Classical collision resistance of the function in bits: half the
    /// output length for SHA-2 and SHA-3. SHAKE128 and SHAKE256 are capped
    /// at their 128- and 256-bit security strength, which with the fixed
    /// 256- and 512-bit outputs used here is also half the output length.
    const fn collision_strength_bits(self) -> usize {
        match self {
            Self::Shake128 => 128,
            Self::Shake256 => 256,
            _ => self.output_len() * 4,
        }
    }

    /// Whether the function keeps the security strength of `set` when used
    /// as its HashSLH-DSA pre-hash: FIPS 205 §10.2.2 asks for at least
    /// `8 n` bits of classical security strength against collision and
    /// second preimage attacks. Collision resistance is the binding
    /// property, so this checks that it reaches `8 n` bits: half the output
    /// length for SHA-2 and SHA-3, 128 bits for SHAKE128 and 256 bits for
    /// SHAKE256.
    ///
    /// SHA-224 is inadequate for every set; SHA-256, SHA3-256 and SHAKE128
    /// only for the 128 sets; SHA-384 and SHA3-384 for the 128 and 192
    /// sets; SHA-512, SHA3-512 and SHAKE256 for all.
    #[must_use]
    pub const fn is_adequate_for(self, set: ParameterSet) -> bool {
        self.collision_strength_bits() >= 8 * set.n()
    }

    /// The complete DER encoding (tag, length and contents) of the
    /// function's OBJECT IDENTIFIER (`2.16.840.1.101.3.4.2.*`), which
    /// HashSLH-DSA places in `M'` (FIPS 205 Algorithm 23).
    #[must_use]
    pub const fn oid_der(self) -> &'static [u8; 11] {
        const fn oid(last: u8) -> [u8; 11] {
            [
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
            ]
        }
        const SHA256: [u8; 11] = oid(0x01);
        const SHA384: [u8; 11] = oid(0x02);
        const SHA512: [u8; 11] = oid(0x03);
        const SHA224: [u8; 11] = oid(0x04);
        const SHA3_256: [u8; 11] = oid(0x08);
        const SHA3_384: [u8; 11] = oid(0x09);
        const SHA3_512: [u8; 11] = oid(0x0a);
        const SHAKE128: [u8; 11] = oid(0x0b);
        const SHAKE256: [u8; 11] = oid(0x0c);
        match self {
            Self::Sha224 => &SHA224,
            Self::Sha256 => &SHA256,
            Self::Sha384 => &SHA384,
            Self::Sha512 => &SHA512,
            Self::Sha3_256 => &SHA3_256,
            Self::Sha3_384 => &SHA3_384,
            Self::Sha3_512 => &SHA3_512,
            Self::Shake128 => &SHAKE128,
            Self::Shake256 => &SHAKE256,
        }
    }
}

/// An SLH-DSA algorithm: a parameter set used either as pure SLH-DSA or as
/// HashSLH-DSA with a given pre-hash function.
///
/// RFC 9909 §8 forbids using a key identified by a pure SLH-DSA OID for
/// HashSLH-DSA and the reverse. Keys therefore carry an `Algorithm`, and
/// signing and verification follow it; an RFC 9909 OID maps to exactly one
/// `Algorithm` ([`Self::from_oid`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Algorithm {
    set: ParameterSet,
    pre_hash: Option<PreHash>,
}

/// DER contents of `id-slh-dsa-*` and `id-hash-slh-dsa-*`:
/// `2.16.840.1.101.3.4.3.<last>`.
const OID_ARC: [u8; 8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

/// The RFC 9909 OIDs: pure sets at `20 + index`, HashSLH-DSA at
/// `35 + index`, in the order of [`ParameterSet::ALL`].
const OIDS: [[u8; 9]; 24] = {
    let mut out = [[0u8; 9]; 24];
    let mut i = 0;
    while i < 24 {
        let mut j = 0;
        while j < 8 {
            out[i][j] = OID_ARC[j];
            j += 1;
        }
        // `i < 24`, so the arc fits in one byte.
        #[allow(clippy::cast_possible_truncation)]
        let last = if i < 12 { 20 + i } else { 35 + i - 12 } as u8;
        out[i][8] = last;
        i += 1;
    }
    out
};

impl Algorithm {
    /// Pure SLH-DSA (FIPS 205 Algorithms 22 and 24), RFC 9909
    /// `id-slh-dsa-*`.
    #[must_use]
    pub const fn pure(set: ParameterSet) -> Self {
        Self {
            set,
            pre_hash: None,
        }
    }

    /// HashSLH-DSA (FIPS 205 Algorithms 23 and 25) with the pre-hash
    /// function RFC 9909 assigns to `set` ([`ParameterSet::rfc9909_pre_hash`]),
    /// RFC 9909 `id-hash-slh-dsa-*-with-*`.
    #[must_use]
    pub const fn hash(set: ParameterSet) -> Self {
        Self {
            set,
            pre_hash: Some(set.rfc9909_pre_hash()),
        }
    }

    /// HashSLH-DSA with any pre-hash function FIPS 205 allows. Only the
    /// combinations of [`Self::hash`] have an RFC 9909 OID; others cannot
    /// be written as `SubjectPublicKeyInfo` or PKCS #8.
    ///
    /// # Security
    ///
    /// Every combination is accepted, including pre-hash functions weaker
    /// than the `8 n` bits of collision resistance FIPS 205 §10.2.2 asks
    /// for (SHA-224 with any set; SHA-256, SHA3-256 or SHAKE128 with a 192
    /// or 256 set; SHA-384 or SHA3-384 with a 256 set). With such a
    /// function the signature is only as strong as the pre-hash. They stay
    /// accepted because FIPS 205 does not forbid them and the NIST ACVP
    /// vectors exercise them (SHA-224 with SHA2-128s, SHA-256 with
    /// SHA2-256s, SHA3-256 with SHAKE-256s). Check
    /// [`PreHash::is_adequate_for`] before choosing a function, or use
    /// [`Self::hash`], whose RFC 9909 functions are all adequate.
    #[must_use]
    pub const fn hash_with(set: ParameterSet, pre_hash: PreHash) -> Self {
        Self {
            set,
            pre_hash: Some(pre_hash),
        }
    }

    /// The parameter set.
    #[must_use]
    pub const fn parameter_set(self) -> ParameterSet {
        self.set
    }

    /// The pre-hash function of HashSLH-DSA, `None` for pure SLH-DSA.
    #[must_use]
    pub const fn pre_hash(self) -> Option<PreHash> {
        self.pre_hash
    }

    /// DER contents of the RFC 9909 OBJECT IDENTIFIER (without tag and
    /// length), or `None` for a HashSLH-DSA pre-hash function other than
    /// the one RFC 9909 assigns.
    #[must_use]
    pub fn oid(self) -> Option<&'static [u8]> {
        let i = self.set.index();
        match self.pre_hash {
            None => Some(&OIDS[i]),
            Some(ph) if ph == self.set.rfc9909_pre_hash() => Some(&OIDS[12 + i]),
            Some(_) => None,
        }
    }

    /// The algorithm an RFC 9909 OBJECT IDENTIFIER (DER contents) denotes,
    /// or `None` for any other OID.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        let i = OIDS.iter().position(|o| o.as_slice() == oid)?;
        let set = ParameterSet::ALL[i % 12];
        Some(if i < 12 {
            Self::pure(set)
        } else {
            Self::hash(set)
        })
    }
}

// The derived lengths match FIPS 205 Table 2 and the OIDs RFC 9909 §3.
const _: () = {
    const fn check(set: ParameterSet, pk: usize, sig: usize) {
        let p = set.params();
        assert!(2 * p.n == pk);
        assert!(p.sig_len() == sig);
        assert!(p.h == p.d * p.hp);
        assert!(p.n <= MAX_N && p.len() <= MAX_LEN && p.k <= MAX_K && p.m <= MAX_M);
        // The digest holds md, the tree index and the leaf index.
        assert!(p.md_len() + p.tree_idx_len() + p.leaf_idx_len() == p.m);
        // Tree indices fit a u64, leaf indices a u32.
        assert!(p.h - p.hp <= 64 && p.hp < 32 && p.a < 32);
    }
    use ParameterSet as P;
    check(P::Sha2_128s, 32, 7856);
    check(P::Sha2_128f, 32, 17088);
    check(P::Sha2_192s, 48, 16224);
    check(P::Sha2_192f, 48, 35664);
    check(P::Sha2_256s, 64, 29792);
    check(P::Sha2_256f, 64, 49856);
    check(P::Shake128s, 32, 7856);
    check(P::Shake128f, 32, 17088);
    check(P::Shake192s, 48, 16224);
    check(P::Shake192f, 48, 35664);
    check(P::Shake256s, 64, 29792);
    check(P::Shake256f, 64, 49856);
    // 2.16.840.1.101.3.4.3.20 (id-slh-dsa-sha2-128s), .31
    // (id-slh-dsa-shake-256f), .35 (id-hash-slh-dsa-sha2-128s-with-sha256)
    // and .46 (id-hash-slh-dsa-shake-256f-with-shake256).
    assert!(OIDS[0][8] == 20 && OIDS[11][8] == 31);
    assert!(OIDS[12][8] == 35 && OIDS[23][8] == 46);
    assert!(OIDS[0][0] == 0x60 && OIDS[23][7] == 0x03);
    // Every RFC 9909 pre-hash function is adequate for its set.
    let mut i = 0;
    while i < 12 {
        let set = ParameterSet::ALL[i];
        assert!(set.rfc9909_pre_hash().is_adequate_for(set));
        i += 1;
    }
};
