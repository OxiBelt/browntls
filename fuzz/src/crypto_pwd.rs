//! `browntls-crypto`: TLS-PWD dragonfly (`pwd`) and AES-SIV (`siv`).
//!
//! The input is a program of up to [`MAX_OPS`] operations, each an op byte
//! followed by its arguments. Every public function of the two modules is
//! reached:
//!
//! - CMAC and AES-SIV agree with a straightforward implementation over the
//!   `aes` crate for fuzzed keys (wrong lengths refused), associated data
//!   (too many components refused) and plaintexts; opening reverses
//!   sealing, and any changed tag, ciphertext or associated data fails
//!   and wipes the buffer.
//! - `salted_base` agrees with `hmac`; the curve sizes are consistent.
//! - A known answer (P-256, SHA-256) from the RFC 8492 reference model in
//!   `crates/browntls-crypto/tests/data/rfc8492`.
//! - Password elements of fuzzed bases and contexts on every curve, with
//!   either hash: at least 40 rounds, the same element whatever the
//!   random source (commits from the same private value and mask match),
//!   other hashes refused, an exhausted source reported.
//! - Commits: two parties on one element agree on the secret; fuzzed and
//!   boundary peer scalars and elements are refused exactly when out of
//!   range, not uncompressed, or not on the curve (by the `p256`, `p384`
//!   and `p521` crates), and so is a reflection of our own commit;
//!   fixed private values and masks are refused exactly when out of
//!   range.
//! - Username protection: the public key and `x(C)` agree with the
//!   oracle curves, the synthetic IV and ciphertext with HKDF (`hkdf`) and
//!   the AES-SIV oracle; recovery reverses protection and refuses any
//!   change; P-384 and bad keys are refused.
//!
//! Password element derivation is expensive: each input has a budget.

use aes::cipher::{BlockCipherEncrypt as _, KeyInit as _};
use browntls_crypto::Error;
use browntls_crypto::hash::HashAlgorithm;
use browntls_crypto::pwd::{
    self, Commit, Curve, MAX_ELEMENT_LEN, MAX_FIELD_LEN, PasswordElement, ProtectionKey,
};
use browntls_crypto::rand::{FixedRng, OsRng};
use browntls_crypto::siv::{self, AesSiv};
use hmac::Mac as _;
use num_bigint::BigUint;

use crate::input::{Input, put_field, put_short_field};

/// Operations per input.
const MAX_OPS: usize = 12;
/// Operations with password element derivations per input.
const BUDGET: u32 = 2;

const OP_CMAC: u8 = 0;
const OP_SIV: u8 = 1;
const OP_BASE: u8 = 2;
const OP_PROTECT: u8 = 3;
const OP_KAT: u8 = 4;
const OP_DERIVE: u8 = 5;
const OP_PEER: u8 = 6;
const OPS: usize = 7;

const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

fn order(curve: Curve) -> BigUint {
    let hex = match curve {
        Curve::P256 => "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        Curve::P384 => concat!(
            "ffffffffffffffffffffffffffffffffffffffffffffffff",
            "c7634d81f4372ddf581a0db248b0a77aecec196accc52973"
        ),
        _ => concat!(
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
        ),
    };
    BigUint::parse_bytes(hex.as_bytes(), 16).expect("hex")
}

fn pad(v: &BigUint, len: usize) -> Vec<u8> {
    let raw = v.to_bytes_be();
    let mut out = vec![0u8; len.saturating_sub(raw.len())];
    out.extend_from_slice(&raw);
    out
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

macro_rules! oracle_curve {
    ($name:ident, $rc:ident) => {
        mod $name {
            /// The uncompressed public key of `secret`, if it is a valid
            /// scalar.
            pub fn public(secret: &[u8]) -> Option<Vec<u8>> {
                let key = ::$rc::SecretKey::from_slice(secret).ok()?;
                Some(key.public_key().to_sec1_bytes().to_vec())
            }

            pub fn valid(point: &[u8]) -> bool {
                ::$rc::PublicKey::from_sec1_bytes(point).is_ok()
            }

            /// `x(secret * point)`.
            pub fn dh(secret: &[u8], point: &[u8]) -> Vec<u8> {
                let key = ::$rc::SecretKey::from_slice(secret).expect("scalar");
                let peer = ::$rc::PublicKey::from_sec1_bytes(point).expect("point");
                ::$rc::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec()
            }
        }
    };
}

oracle_curve!(o256, p256);
oracle_curve!(o384, p384);
oracle_curve!(o521, p521);

fn oracle_public(curve: Curve, secret: &[u8]) -> Option<Vec<u8>> {
    match curve {
        Curve::P256 => o256::public(secret),
        Curve::P384 => o384::public(secret),
        _ => o521::public(secret),
    }
}

fn oracle_valid(curve: Curve, point: &[u8]) -> bool {
    point.len() == curve.element_len()
        && point[0] == 4
        && match curve {
            Curve::P256 => o256::valid(point),
            Curve::P384 => o384::valid(point),
            _ => o521::valid(point),
        }
}

fn oracle_dh(curve: Curve, secret: &[u8], point: &[u8]) -> Vec<u8> {
    match curve {
        Curve::P256 => o256::dh(secret, point),
        Curve::P384 => o384::dh(secret, point),
        _ => o521::dh(secret, point),
    }
}

// The AES-SIV oracle (RFC 5297, RFC 4493), over the `aes` crate.

type Block = [u8; 16];

fn encrypt(key: &[u8], block: &mut Block) {
    let mut b = aes::Block::from(*block);
    match key.len() {
        16 => aes::Aes128::new_from_slice(key)
            .expect("key")
            .encrypt_block(&mut b),
        _ => aes::Aes256::new_from_slice(key)
            .expect("key")
            .encrypt_block(&mut b),
    }
    *block = b.into();
}

fn dbl(b: &Block) -> Block {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = b[i] << 1 | b.get(i + 1).map_or(0, |n| n >> 7);
    }
    if b[0] & 0x80 != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn xor(a: &mut Block, b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn padded(last: &[u8]) -> Block {
    let mut out = [0u8; 16];
    out[..last.len()].copy_from_slice(last);
    if last.len() < 16 {
        out[last.len()] = 0x80;
    }
    out
}

fn oracle_cmac(key: &[u8], msg: &[u8]) -> Block {
    let mut l = [0u8; 16];
    encrypt(key, &mut l);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    let n = msg.len().div_ceil(16).max(1);
    let complete = !msg.is_empty() && msg.len() % 16 == 0;
    let mut x = [0u8; 16];
    for i in 0..n - 1 {
        xor(&mut x, &msg[16 * i..16 * i + 16]);
        encrypt(key, &mut x);
    }
    let mut last = padded(&msg[16 * (n - 1)..]);
    xor(&mut last, if complete { &k1 } else { &k2 });
    xor(&mut x, &last);
    encrypt(key, &mut x);
    x
}

fn oracle_siv(key: &[u8], ad: &[&[u8]], plaintext: &[u8]) -> (Block, Vec<u8>) {
    let (k1, k2) = key.split_at(key.len() / 2);
    let mut d = oracle_cmac(k1, &[0u8; 16]);
    for a in ad {
        d = dbl(&d);
        xor(&mut d, &oracle_cmac(k1, a));
    }
    let v = if plaintext.len() >= 16 {
        let mut t = plaintext.to_vec();
        let at = t.len() - 16;
        for (x, y) in t[at..].iter_mut().zip(d) {
            *x ^= y;
        }
        oracle_cmac(k1, &t)
    } else {
        let mut t = dbl(&d);
        xor(&mut t, &padded(plaintext));
        oracle_cmac(k1, &t)
    };
    let mut q = v;
    q[8] &= 0x7f;
    q[12] &= 0x7f;
    let mut counter = u128::from_be_bytes(q);
    let mut out = plaintext.to_vec();
    for chunk in out.chunks_mut(16) {
        let mut ks = counter.to_be_bytes();
        encrypt(k2, &mut ks);
        xor_slice(chunk, &ks);
        counter = counter.wrapping_add(1);
    }
    (v, out)
}

fn xor_slice(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn cmac_op(input: &mut Input<'_>) {
    let key = match input.choose(3) {
        0 => input.bytes(16).to_vec(),
        1 => input.bytes(32).to_vec(),
        _ => input.short_field().to_vec(),
    };
    let msg = input.field();
    let res = siv::aes_cmac(&key, msg);
    match key.len() {
        16 | 32 => assert_eq!(res, Ok(oracle_cmac(&key, msg))),
        _ => assert_eq!(res, Err(Error::InvalidKey)),
    }
}

fn siv_op(input: &mut Input<'_>) {
    let key = match input.choose(3) {
        0 => input.bytes(32).to_vec(),
        1 => input.bytes(64).to_vec(),
        _ => input.short_field().to_vec(),
    };
    let siv = AesSiv::new(&key);
    if key.len() != 32 && key.len() != 64 {
        assert!(siv.is_err());
        return;
    }
    let siv = siv.expect("key");
    let count = match input.choose(8) {
        7 => siv::MAX_AD_COMPONENTS + input.choose(2),
        n => n,
    };
    let ad: Vec<Vec<u8>> = (0..count).map(|_| input.short_field().to_vec()).collect();
    let ad: Vec<&[u8]> = ad.iter().map(Vec::as_slice).collect();
    let plaintext = input.field().to_vec();
    let mut buf = plaintext.clone();
    let res = siv.seal_in_place(&ad, &mut buf);
    if ad.len() > siv::MAX_AD_COMPONENTS {
        assert_eq!(res, Err(Error::InvalidLength));
        assert_eq!(
            siv.open_in_place(&ad, &[0; siv::TAG_LEN], &mut buf),
            Err(Error::InvalidLength)
        );
        return;
    }
    let v = res.expect("seal");
    let (want_v, want_c) = oracle_siv(&key, &ad, &plaintext);
    assert_eq!(v, want_v);
    assert_eq!(buf, want_c);
    let mut opened = buf.clone();
    siv.open_in_place(&ad, &v, &mut opened).expect("open");
    assert_eq!(opened, plaintext);
    // One change: the tag, the ciphertext or the associated data.
    let mut bad_v = v;
    let mut bad = buf.clone();
    let mut bad_ad: Vec<Vec<u8>> = ad.iter().map(|a| a.to_vec()).collect();
    match input.choose(3) {
        0 => bad_v[input.choose(16)] ^= input.byte() | 1,
        1 if !bad.is_empty() => {
            let at = input.choose(bad.len());
            bad[at] ^= input.byte() | 1;
        }
        _ => match bad_ad.first_mut() {
            Some(first) => first.push(input.byte()),
            None => bad_ad.push(Vec::new()),
        },
    }
    let bad_ad: Vec<&[u8]> = bad_ad.iter().map(Vec::as_slice).collect();
    if bad_v != v || bad != buf || bad_ad != ad {
        assert_eq!(
            siv.open_in_place(&bad_ad, &bad_v, &mut bad),
            Err(Error::DecryptFailed)
        );
        assert!(bad.iter().all(|b| *b == 0), "wiped on failure");
    }
}

fn base_op(input: &mut Input<'_>) {
    let salt = input.short_field();
    let username = input.short_field();
    let password = input.short_field();
    let base = pwd::salted_base(salt, username, password);
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(salt).expect("any key length");
    mac.update(username);
    mac.update(password);
    assert_eq!(&base[..], &mac.finalize().into_bytes()[..]);
    for curve in CURVES {
        assert_eq!(curve.element_len(), 1 + 2 * curve.field_len());
        assert!(curve.element_len() <= MAX_ELEMENT_LEN);
        assert!(curve.field_len() <= MAX_FIELD_LEN);
        assert_eq!(order(curve).to_bytes_be().len(), curve.field_len());
    }
}

fn hkdf_key(curve: Curve, z: &[u8]) -> Vec<u8> {
    match curve {
        Curve::P256 => {
            let mut okm = vec![0u8; 32];
            hkdf::Hkdf::<sha2::Sha256>::new(None, z)
                .expand(&[], &mut okm)
                .expect("length");
            okm
        }
        _ => {
            let mut okm = vec![0u8; 64];
            hkdf::Hkdf::<sha2::Sha512>::new(None, z)
                .expand(&[], &mut okm)
                .expect("length");
            okm
        }
    }
}

/// A scalar of `curve`: fuzzed bytes of the field length, or a boundary.
fn fixed_scalar(input: &mut Input<'_>, curve: Curve) -> Vec<u8> {
    let len = curve.field_len();
    let q = order(curve);
    match input.choose(4) {
        0 => vec![0; len],
        1 => pad(&(&q - 1u8), len),
        2 => pad(&q, len),
        _ => {
            let mut s = input.bytes(len).to_vec();
            s.resize(len, 0x5a);
            if curve == Curve::P521 {
                s[0] &= 1;
            }
            s
        }
    }
}

fn protect_op(input: &mut Input<'_>) {
    let curve = *input.pick(&CURVES);
    let len = curve.field_len();
    let secret = fixed_scalar(input, curve);
    let key = ProtectionKey::from_secret_bytes(curve, &secret);
    let expect = oracle_public(curve, &secret);
    let key = match (curve, key, expect) {
        (Curve::P384, res, _) => {
            assert_eq!(res.err(), Some(Error::Unsupported));
            assert_eq!(
                ProtectionKey::generate(curve, &OsRng).err(),
                Some(Error::Unsupported)
            );
            let mut out = [0u8; 255];
            assert_eq!(
                pwd::protect_username(curve, &[4; 97], b"x", &OsRng, &mut out),
                Err(Error::Unsupported)
            );
            return;
        }
        (_, Ok(key), Some(public)) => {
            assert_eq!(key.public_key(), &public[..]);
            assert_eq!(key.curve(), curve);
            key
        }
        (_, Err(_), None) => return,
        (_, res, expect) => panic!("{:?} against {expect:?}", res.map(|k| k.curve())),
    };
    let plaintext = input.short_field().to_vec();
    let total = pwd::protected_len(curve, plaintext.len());
    assert_eq!(total, len + siv::TAG_LEN + plaintext.len());
    let client = fixed_scalar(input, curve);
    let mut out = vec![0u8; total];
    let res =
        pwd::protect_username_with_secret(curve, key.public_key(), &client, &plaintext, &mut out);
    // §4.3.1: 1 < c < q - 1.
    let c = BigUint::from_bytes_be(&client);
    let c_ok = c != BigUint::from(1u8) && c != order(curve) - 1u8;
    if let Some(c_pub) = oracle_public(curve, &client).filter(|_| c_ok) {
        // x(C) || V || C with the HKDF key of x(c S).
        assert_eq!(res, Ok(total));
        assert_eq!(&out[..len], &c_pub[1..=len]);
        let z = oracle_dh(curve, &client, key.public_key());
        let (v, c) = oracle_siv(&hkdf_key(curve, &z), &[], &plaintext);
        assert_eq!(&out[len..len + 16], &v);
        assert_eq!(&out[len + 16..], &c[..]);
    } else {
        assert!(res.is_err());
    }
    // With a fresh secret, recovered; any change refused.
    let mut out = vec![0u8; total];
    let n = pwd::protect_username(curve, key.public_key(), &plaintext, &OsRng, &mut out)
        .expect("protect");
    assert_eq!(n, total);
    let mut back = vec![0u8; plaintext.len()];
    assert_eq!(key.recover(&out, &mut back), Ok(plaintext.len()));
    assert_eq!(back, plaintext);
    let at = input.choose(total);
    out[at] ^= input.byte() | 1;
    assert!(key.recover(&out, &mut back).is_err());
    assert_eq!(
        key.recover(&out[..len + 15], &mut back),
        Err(Error::InvalidLength)
    );
    // Short output buffers, and public keys that are not ours.
    assert_eq!(
        pwd::protect_username(curve, key.public_key(), &plaintext, &OsRng, &mut out[1..]),
        Err(Error::InvalidLength)
    );
    let mut bad_key = key.public_key().to_vec();
    let at = input.choose(bad_key.len());
    bad_key[at] ^= input.byte() | 1;
    let res = pwd::protect_username(curve, &bad_key, &plaintext, &OsRng, &mut out);
    assert_eq!(res.is_ok(), oracle_valid(curve, &bad_key));
    let generated = ProtectionKey::generate(curve, &FixedRng::new(input.field()));
    if let Ok(generated) = generated {
        assert_eq!(generated.curve(), curve);
        assert!(oracle_valid(curve, generated.public_key()));
    }
}

/// RFC 8492 reference model, P-256 with SHA-256 (`vectors.json`).
fn kat() {
    let pe = PasswordElement::derive(
        Curve::P256,
        HashAlgorithm::Sha256,
        &unhex("dd22792be3b761ba29bc5c3c840a69889b51e230bead1c8a3ff9d8fd2b1fd0ef")
            .try_into()
            .expect("32 bytes"),
        &unhex(concat!(
            "b768ae9161b4e942674436afb79dfc81c52630329dabd4896abb39aa0152dd7c",
            "71b78450b347c6ad880fb16e9f78d51b408c42b42bbb2d0ccf048f8867765d0c"
        )),
        &OsRng,
    )
    .expect("derive");
    assert_eq!(pe.curve(), Curve::P256);
    assert_eq!(pe.rounds(), pwd::MIN_ITERATIONS);
    let server = Commit::from_private_and_mask(
        &pe,
        &unhex("e4615f28c6308ce7b99dc54349b3585b70991ce061ecc2874915d050011b8147"),
        &unhex("414885e83181ed59881c195d2cdd90a7ad03db9ffc469101ee45a0d0dd09676e"),
    )
    .expect("server commit");
    let client = Commit::from_private_and_mask(
        &pe,
        &unhex("ee5bcd8d6b67f768dc16ca83ebd2eea8cddc720df74fa0a254518b54016b623d"),
        &unhex("2c1d18458bb3ea1ff1349eab70bef6764930b0fdf508620d3e4e0b91593761ae"),
    )
    .expect("client commit");
    assert_eq!(
        server.scalar(),
        &unhex("25a9e511f7b27a4041b9dea07690e90360b5fdd2b71bb50443a1a65de1c1c364")[..]
    );
    assert_eq!(
        client.element(),
        &unhex(concat!(
            "04589eead009b889c68c7c41aa3a8b8def5d28e895d99e1ca4e6b0691e4808089b",
            "29dbcf2e83457acc55bc1f0c63ebf36a17fc124dc7ee7e077cfcc14d15cb2b69"
        ))[..]
    );
    let mut z = [0u8; MAX_FIELD_LEN];
    let n = client
        .shared_secret(server.scalar(), server.element(), &mut z)
        .expect("secret");
    assert_eq!(
        &z[..n],
        &unhex("52c954a02689db08ab99e6743304221adb95a28f5d5d504fa5e62b9c20685815")[..]
    );
}

fn derive(input: &mut Input<'_>, curve: Curve, hash: HashAlgorithm) -> Option<PasswordElement> {
    let base = input.array::<32>();
    let context = input.short_field();
    let res = PasswordElement::derive(curve, hash, &base, context, &OsRng);
    if !matches!(hash, HashAlgorithm::Sha256 | HashAlgorithm::Sha384) {
        assert_eq!(res.err(), Some(Error::Unsupported));
        return None;
    }
    let pe = res.expect("derive");
    assert_eq!(pe.curve(), curve);
    assert!(pe.rounds() >= pwd::MIN_ITERATIONS);
    // Another random source, maybe exhausted: the same element.
    match PasswordElement::derive(curve, hash, &base, context, &FixedRng::new(input.field())) {
        Ok(other) => {
            let private = pad(&BigUint::from(7u8), curve.field_len());
            let mask = pad(&BigUint::from(11u8), curve.field_len());
            let a = Commit::from_private_and_mask(&pe, &private, &mask).expect("commit");
            let b = Commit::from_private_and_mask(&other, &private, &mask).expect("commit");
            assert_eq!(a.scalar(), b.scalar());
            assert_eq!(a.element(), b.element());
            assert_eq!(other.rounds(), pe.rounds());
        }
        Err(e) => assert_eq!(e, Error::RandomFailure),
    }
    Some(pe)
}

fn derive_op(input: &mut Input<'_>) {
    let curve = *input.pick(&CURVES);
    let hash = *input.pick(&[
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
    ]);
    let Some(pe) = derive(input, curve, hash) else {
        return;
    };
    let a = Commit::generate(&pe, &OsRng).expect("commit");
    let b = Commit::generate(&pe, &OsRng).expect("commit");
    assert_eq!(a.curve(), curve);
    assert_eq!(a.scalar().len(), curve.field_len());
    assert!(oracle_valid(curve, a.element()));
    let mut za = [0u8; MAX_FIELD_LEN];
    let mut zb = [0u8; MAX_FIELD_LEN];
    let na = a
        .shared_secret(b.scalar(), b.element(), &mut za)
        .expect("a");
    let nb = b
        .shared_secret(a.scalar(), a.element(), &mut zb)
        .expect("b");
    assert_eq!(za[..na], zb[..nb]);
    // A reflection, in full or in part.
    assert_eq!(
        a.shared_secret(a.scalar(), a.element(), &mut za),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        a.shared_secret(a.scalar(), b.element(), &mut za),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        a.shared_secret(b.scalar(), a.element(), &mut za),
        Err(Error::InvalidKey)
    );
    // Fixed values, in or out of range.
    let private = fixed_scalar(input, curve);
    let mask = fixed_scalar(input, curve);
    let q = order(curve);
    let (p, m) = (
        BigUint::from_bytes_be(&private),
        BigUint::from_bytes_be(&mask),
    );
    let res = Commit::from_private_and_mask(&pe, &private, &mask);
    let sum = (&p + &m) % &q;
    let in_range = p < q && m < q && sum > BigUint::from(1u8);
    if res.is_ok() {
        assert!(in_range);
        assert_eq!(
            res.expect("commit").scalar(),
            &pad(&sum, curve.field_len())[..]
        );
    } else if in_range {
        assert!(p == BigUint::ZERO || m == BigUint::ZERO);
    }
    assert_eq!(
        Commit::generate(&pe, &FixedRng::new(&[])).err(),
        Some(Error::RandomFailure)
    );
}

/// A peer scalar: fuzzed, or a boundary (0, 1, 2, q - 1, q, q + 1) with
/// leading zeros, or too long.
fn peer_scalar(input: &mut Input<'_>, curve: Curve) -> Vec<u8> {
    let q = order(curve);
    match input.choose(3) {
        0 => input.short_field().to_vec(),
        1 => {
            let value = match input.choose(6) {
                0 => BigUint::ZERO,
                1 => BigUint::from(1u8),
                2 => BigUint::from(2u8),
                3 => &q - 1u8,
                4 => q.clone(),
                _ => &q + 1u8,
            };
            let raw = value.to_bytes_be();
            let len = raw.len().max(input.choose(curve.field_len() + 2));
            pad(&value, len)
        }
        _ => {
            let mut long = vec![0u8; curve.field_len() + 1];
            long[curve.field_len()] = 5;
            long
        }
    }
}

fn peer_op(input: &mut Input<'_>) {
    let curve = *input.pick(&CURVES);
    let Some(pe) = derive(input, curve, HashAlgorithm::Sha256) else {
        return;
    };
    let ours = Commit::generate(&pe, &OsRng).expect("commit");
    let peer = Commit::generate(&pe, &OsRng).expect("commit");
    for _ in 0..4 {
        let scalar = match input.bool() {
            true => peer_scalar(input, curve),
            false => peer.scalar().to_vec(),
        };
        let mut element = peer.element().to_vec();
        match input.choose(5) {
            0 => {}
            1 => {
                let at = input.choose(element.len());
                element[at] ^= input.byte() | 1;
            }
            2 => element.truncate(1 + curve.field_len()),
            3 => element = input.field().to_vec(),
            _ => element[0] = 2 + (element[element.len() - 1] & 1),
        }
        let value = BigUint::from_bytes_be(&scalar);
        let scalar_ok = !scalar.is_empty()
            && scalar.len() <= curve.field_len()
            && value > BigUint::from(1u8)
            && value < order(curve);
        let element_ok = oracle_valid(curve, &element);
        let reflected = value == BigUint::from_bytes_be(ours.scalar()) || element == ours.element();
        let mut out = [0xa5u8; MAX_FIELD_LEN];
        let res = ours.shared_secret(&scalar, &element, &mut out);
        assert_eq!(
            res.is_ok(),
            scalar_ok && element_ok && !reflected,
            "{res:?}"
        );
        if let Ok(n) = res {
            assert_eq!(n, curve.field_len());
        } else {
            assert!(
                out[..curve.field_len()]
                    .iter()
                    .all(|b| *b == 0 || *b == 0xa5)
            );
        }
    }
    let mut short = [0u8; 8];
    assert_eq!(
        ours.shared_secret(peer.scalar(), peer.element(), &mut short),
        Err(Error::InvalidLength)
    );
}

/// The `crypto_pwd` fuzz target.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let mut budget = BUDGET;
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        let op = u8::try_from(input.choose(OPS)).unwrap_or(0);
        if op >= OP_KAT {
            if budget == 0 {
                break;
            }
            budget -= 1;
        }
        match op {
            OP_CMAC => cmac_op(&mut input),
            OP_SIV => siv_op(&mut input),
            OP_BASE => base_op(&mut input),
            OP_PROTECT => protect_op(&mut input),
            OP_KAT => kat(),
            OP_DERIVE => derive_op(&mut input),
            _ => peer_op(&mut input),
        }
    }
}

/// Starting inputs for `crypto_pwd`.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for how in 0..3u8 {
        let mut s = vec![OP_CMAC, how];
        s.extend_from_slice(&[0x2b; 32]);
        put_field(&mut s, &[0x6b; 40]);
        seeds.push(s);
        for count in [0u8, 1, 3, 7] {
            let mut s = vec![OP_SIV, how];
            s.extend_from_slice(&[0x7f; 64]);
            s.push(count);
            for i in 0..3u8 {
                put_short_field(&mut s, &[i; 24]);
            }
            put_field(&mut s, &[0x11; 47]);
            s.extend_from_slice(&[count % 3, 5, 9]);
            seeds.push(s);
        }
    }
    let mut s = vec![OP_BASE];
    put_short_field(&mut s, b"salt");
    put_short_field(&mut s, b"fred");
    put_short_field(&mut s, b"barney");
    seeds.push(s);
    for curve in 0..3u8 {
        for how in 0..4u8 {
            let mut s = vec![OP_PROTECT, curve, 3];
            s.extend_from_slice(&[0x01 + how; 66]);
            put_short_field(&mut s, b"fred");
            s.push(how);
            s.extend_from_slice(&[0x23; 66]);
            s.extend_from_slice(&[7, 1, 3, 9]);
            put_field(&mut s, &[0x44; 80]);
            seeds.push(s);
        }
    }
    seeds.push(vec![OP_KAT]);
    for curve in 0..3u8 {
        for hash in 0..3u8 {
            let mut s = vec![OP_DERIVE, curve, hash];
            s.extend_from_slice(&[curve ^ 0x5c; 32]);
            put_short_field(&mut s, &[0x33; 64]);
            put_field(&mut s, &[0x99; 2000]);
            s.extend_from_slice(&[3, 3, 1, 2]);
            seeds.push(s);
        }
        let mut s = vec![OP_PEER, curve];
        s.extend_from_slice(&[curve ^ 0x1f; 32]);
        put_short_field(&mut s, &[0x21; 64]);
        put_field(&mut s, &[]);
        s.extend_from_slice(&[1, 1, 0, 0, 1, 1, 3, 0, 1, 4, 1, 1, 1, 4, 0, 2, 0, 4]);
        seeds.push(s);
    }
    seeds
}

#[cfg(test)]
mod tests {
    #[test]
    fn oracle_matches_rfc5297() {
        let key = super::unhex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let ad = super::unhex("101112131415161718191a1b1c1d1e1f2021222324252627");
        let pt = super::unhex("112233445566778899aabbccddee");
        let (v, c) = super::oracle_siv(&key, &[&ad], &pt);
        assert_eq!(v.to_vec(), super::unhex("85632d07c6e8f37f950acd320a2ecc93"));
        assert_eq!(c, super::unhex("40c02b9690c4dc04daef7f6afe5c"));
    }

    #[test]
    fn seeds_run() {
        for seed in super::seeds() {
            super::run(&seed);
        }
    }
}
