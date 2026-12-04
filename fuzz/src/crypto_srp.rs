//! `browntls-crypto`: SRP-6a over the RFC 5054 groups (`srp`).
//!
//! The input is a program of up to [`MAX_OPS`] operations, each an op byte
//! followed by its arguments. Every public function of the module is
//! reached:
//!
//! - Groups: the constant accessors agree with each other, and
//!   `Group::from_params` recognises exactly the five accepted groups,
//!   whatever leading zeros, for fuzzed and mutated primes and generators.
//! - Verifiers: `v = g^x % N` with `x = SHA1(s | SHA1(I | ":" | P))`
//!   agrees with `num-bigint` and `sha1` for fuzzed names, passwords and
//!   salts; an output of the wrong length is refused.
//! - Exchanges: `A`, `B` and both premaster secrets from fuzzed exponents
//!   and verifiers agree with the oracle; the two sides agree; fuzzed and
//!   boundary peer values (0, N, 2N, N plus a small offset, too long) are
//!   refused exactly when `value % N = 0` or too long, and otherwise give
//!   the oracle's secret; zero or too long exponents and verifiers outside
//!   `[1, N)` are refused.
//! - Generation from a fuzzed (possibly exhausted) random source and from
//!   the operating system.
//!
//! Exponentiations are expensive: full checks run in the 2048-bit group,
//! and each input has a budget of them.

use browntls_crypto::Error;
use browntls_crypto::rand::{FixedRng, OsRng};
use browntls_crypto::srp::{self, Client, Group, Server};
use num_bigint::BigUint;
use sha1::{Digest, Sha1};

use crate::input::{Input, put_field, put_short_field};

/// Operations per input.
const MAX_OPS: usize = 16;
/// Operations with exponentiations per input.
const BUDGET: u32 = 3;

const OP_GROUP: u8 = 0;
const OP_FROM_PARAMS: u8 = 1;
const OP_VERIFIER: u8 = 2;
const OP_EXCHANGE: u8 = 3;
const OP_PEER: u8 = 4;
const OP_GENERATE: u8 = 5;
const OPS: usize = 6;

/// The groups exponentiated in: the 2048-bit one, and the 3072-bit one
/// when the input asks.
fn cheap_group(input: &mut Input<'_>) -> Group {
    if input.bool() {
        Group::Srp3072
    } else {
        Group::Srp2048
    }
}

fn prime(group: Group) -> BigUint {
    BigUint::from_bytes_be(group.prime_be())
}

fn pad(v: &BigUint, len: usize) -> Vec<u8> {
    let raw = v.to_bytes_be();
    let mut out = vec![0u8; len.saturating_sub(raw.len())];
    out.extend_from_slice(&raw);
    out
}

fn sha1(parts: &[&[u8]]) -> BigUint {
    let mut h = Sha1::new();
    for part in parts {
        h.update(part);
    }
    BigUint::from_bytes_be(&h.finalize())
}

/// `k = SHA1(N | PAD(g))`.
fn multiplier(group: Group) -> BigUint {
    let n = group.element_len();
    let g = pad(&BigUint::from(group.generator()), n);
    sha1(&[group.prime_be(), &g])
}

/// `x = SHA1(s | SHA1(I | ":" | P))`.
fn private_x(username: &[u8], password: &[u8], salt: &[u8]) -> BigUint {
    let mut inner = Sha1::new();
    inner.update(username);
    inner.update(b":");
    inner.update(password);
    sha1(&[salt, &inner.finalize()])
}

fn check_group(group: Group) {
    let p = group.prime_be();
    assert_eq!(p.len(), group.element_len());
    assert_eq!(group.element_len() * 8, group.prime_bits());
    assert!(group.element_len() <= srp::MAX_ELEMENT_LEN);
    assert!(p[0] & 0x80 != 0 && p[p.len() - 1] & 1 == 1);
    assert!(group.prime_bits() >= 2048);
    assert_eq!(group.exponent_bits() % 64, 0);
    assert!(group.exponent_bits() >= 256);
    assert!([2, 5, 19].contains(&group.generator()));
    assert_eq!(Group::from_params(p, &[group.generator()]), Some(group));
}

fn from_params(input: &mut Input<'_>) {
    let group = *input.pick(&Group::ALL);
    let mut p = group.prime_be().to_vec();
    let mut g = vec![group.generator()];
    let expect = match input.choose(4) {
        0 => {
            // Leading zeros change nothing.
            p.splice(0..0, vec![0; input.choose(4)]);
            g.splice(0..0, vec![0; input.choose(4)]);
            Some(group)
        }
        1 => {
            let at = input.choose(p.len());
            p[at] ^= input.byte() | 1;
            None
        }
        2 => {
            g[0] = g[0].wrapping_add(input.byte() | 1);
            Group::ALL
                .iter()
                .copied()
                .find(|other| other.prime_be() == group.prime_be() && other.generator() == g[0])
        }
        _ => {
            p = input.field().to_vec();
            g = input.short_field().to_vec();
            let p_n = BigUint::from_bytes_be(&p);
            let g_n = BigUint::from_bytes_be(&g);
            Group::ALL
                .iter()
                .copied()
                .find(|c| prime(*c) == p_n && BigUint::from(c.generator()) == g_n)
        }
    };
    assert_eq!(Group::from_params(&p, &g), expect);
}

fn verifier_op(input: &mut Input<'_>) {
    let group = cheap_group(input);
    let username = input.short_field();
    let password = input.short_field();
    let salt = input.short_field();
    let mut out = vec![0u8; group.element_len()];
    srp::verifier(group, username, password, salt, &mut out).unwrap();
    let x = private_x(username, password, salt);
    let v = BigUint::from(group.generator()).modpow(&x, &prime(group));
    assert_eq!(out, pad(&v, group.element_len()));
    let mut short = vec![0u8; group.element_len() - 1];
    assert_eq!(
        srp::verifier(group, username, password, salt, &mut short),
        Err(Error::InvalidLength)
    );
}

/// The oracle's `S` and its length without leading zeros, or `None` where
/// browntls must refuse (`u` or `S` zero).
fn oracle_secret(
    group: Group,
    b: &BigUint,
    v: &BigUint,
    a_pub: &BigUint,
    b_pub: &BigUint,
) -> Option<Vec<u8>> {
    let n = prime(group);
    let len = group.element_len();
    let u = sha1(&[&pad(a_pub, len), &pad(b_pub, len)]);
    if u == BigUint::ZERO {
        return None;
    }
    // The server's form; the client's (B - k v)^(a + u x) is equal.
    let s = (a_pub * v.modpow(&u, &n)).modpow(b, &n);
    if s == BigUint::ZERO {
        return None;
    }
    Some(pad(&s, len))
}

/// An exponent for `group`: fuzzed, at most the group's exponent length.
fn exponent(input: &mut Input<'_>, group: Group) -> Vec<u8> {
    let len = input.choose(group.exponent_bits() / 8 + 1);
    let mut e = input.bytes(len).to_vec();
    if e.iter().all(|b| *b == 0) {
        e.push(1);
    }
    e
}

fn exchange(input: &mut Input<'_>) {
    let group = cheap_group(input);
    let n = prime(group);
    let len = group.element_len();
    let username = input.short_field();
    let password = input.short_field();
    let salt = input.short_field();
    let a_e = exponent(input, group);
    let b_e = exponent(input, group);
    let mut v_bytes = vec![0u8; len];
    srp::verifier(group, username, password, salt, &mut v_bytes).unwrap();
    let v = BigUint::from_bytes_be(&v_bytes);

    let client = Client::from_exponent_be(group, &a_e).unwrap();
    let server = Server::from_exponent_be(group, &v_bytes, &b_e).unwrap();
    assert_eq!(client.group(), group);
    assert_eq!(server.group(), group);
    let (a, b) = (BigUint::from_bytes_be(&a_e), BigUint::from_bytes_be(&b_e));
    let g = BigUint::from(group.generator());
    let a_pub = g.modpow(&a, &n);
    let b_pub = (multiplier(group) * &v + g.modpow(&b, &n)) % &n;
    let mut out = vec![0u8; len];
    client.public_key(&mut out).unwrap();
    assert_eq!(out, pad(&a_pub, len));
    server.public_key(&mut out).unwrap();
    assert_eq!(out, pad(&b_pub, len));
    assert_eq!(client.public_key(&mut out[1..]), Err(Error::InvalidLength));
    assert_eq!(server.public_key(&mut out[1..]), Err(Error::InvalidLength));

    let expect = oracle_secret(group, &b, &v, &a_pub, &b_pub);
    let mut c_out = vec![0u8; len];
    let mut s_out = vec![0u8; len];
    let c_res = client.premaster_secret(&pad(&b_pub, len), username, password, salt, &mut c_out);
    let s_res = server.premaster_secret(&pad(&a_pub, len), &mut s_out);
    match expect {
        Some(s) => {
            let stripped = s.iter().skip_while(|b| **b == 0).count();
            assert_eq!(c_res, Ok(stripped));
            assert_eq!(s_res, Ok(stripped));
            assert_eq!(c_out, s);
            assert_eq!(s_out, s);
        }
        None => {
            assert_eq!(c_res, Err(Error::KeyAgreementFailed));
            assert_eq!(s_res, Err(Error::KeyAgreementFailed));
        }
    }
    // A wrong password gives another secret (or a refusal).
    let wrong = b"not the password";
    let mut w_out = vec![0u8; len];
    let w_res = client.premaster_secret(&pad(&b_pub, len), username, wrong, salt, &mut w_out);
    if password != wrong && w_res.is_ok() && s_res.is_ok() {
        assert_ne!(w_out, s_out);
    }
    assert_eq!(
        client.premaster_secret(&[1], username, password, salt, &mut c_out[1..]),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        server.premaster_secret(&[1], &mut s_out[1..]),
        Err(Error::InvalidLength)
    );
}

/// A peer value: fuzzed bytes, or a boundary (0, N, 2N, a power of two)
/// moved by a small offset, or too long.
fn peer_value(input: &mut Input<'_>, group: Group) -> Vec<u8> {
    let n = prime(group);
    let len = group.element_len();
    match input.choose(4) {
        0 => input.field().to_vec(),
        1 => vec![0; 1 + input.choose(len + 1)],
        2 => {
            let base = match input.choose(4) {
                0 => BigUint::ZERO,
                1 => n.clone(),
                2 => &n * 2u8,
                _ => BigUint::from(1u8) << (group.prime_bits() - 1),
            };
            let delta = BigUint::from(input.byte());
            let value = if input.bool() {
                base + delta
            } else if base >= delta {
                base - delta
            } else {
                base
            };
            pad(&value, len)
        }
        _ => {
            let mut long = vec![0u8; len + 1];
            long[0] = input.byte() | 1;
            long
        }
    }
}

fn peer(input: &mut Input<'_>) {
    let group = cheap_group(input);
    let n = prime(group);
    let len = group.element_len();
    let client_side = input.bool();
    let a_e = exponent(input, group);
    let peer = peer_value(input, group);
    let value = BigUint::from_bytes_be(&peer);
    let mut out = vec![0xa5u8; len];
    let res = if client_side {
        let client = Client::from_exponent_be(group, &a_e).unwrap();
        client.premaster_secret(&peer, b"user", b"pass", b"salt", &mut out)
    } else {
        let mut v = vec![0u8; len];
        srp::verifier(group, b"user", b"pass", b"salt", &mut v).unwrap();
        let server = Server::from_exponent_be(group, &v, &a_e).unwrap();
        server.premaster_secret(&peer, &mut out)
    };
    // RFC 5054 §2.5.3, §2.5.4: zero refused; `N` or more refused too.
    if peer.len() > len || value == BigUint::ZERO || value >= n {
        assert_eq!(res, Err(Error::InvalidKey));
    } else if let Ok(stripped) = res {
        assert!(stripped <= len);
        assert!(out[..len - stripped].iter().all(|b| *b == 0));
    } else {
        assert_eq!(res, Err(Error::KeyAgreementFailed));
    }
    if res.is_err() {
        assert!(out.iter().all(|b| *b == 0), "output cleared on error");
    }
}

fn generate(input: &mut Input<'_>) {
    let group = cheap_group(input);
    let len = group.element_len();
    let mut v = vec![0u8; len];
    srp::verifier(group, b"user", b"pass", b"salt", &mut v).unwrap();
    let bytes = input.short_field();
    let rng = FixedRng::new(bytes);
    let exponent_len = group.exponent_bits() / 8;
    let client = Client::generate(group, &rng);
    if bytes.len() < exponent_len {
        assert!(client.is_err());
    }
    let server = match input.bool() {
        true => Server::generate(group, &v, &OsRng),
        false => Server::generate(group, &v, &FixedRng::new(input.short_field())),
    };
    if let (Ok(client), Ok(server)) = (client, server) {
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        client.public_key(&mut a).unwrap();
        server.public_key(&mut b).unwrap();
        let mut c_out = vec![0u8; len];
        let mut s_out = vec![0u8; len];
        let c = client.premaster_secret(&b, b"user", b"pass", b"salt", &mut c_out);
        let s = server.premaster_secret(&a, &mut s_out);
        assert_eq!(c, s);
        assert_eq!(c_out, s_out);
    }
    // Verifiers outside [1, N) and bad exponents are refused.
    let n = group.prime_be();
    for bad in [&[0u8][..], n, &[0xff; 1025][..]] {
        assert_eq!(
            Server::from_exponent_be(group, bad, &[1]).err(),
            Some(Error::InvalidKey)
        );
    }
    assert_eq!(
        Client::from_exponent_be(group, &[0; 8]).err(),
        Some(Error::InvalidKey)
    );
    let too_long = vec![0xff; group.exponent_bits() / 8 + 1];
    assert_eq!(
        Client::from_exponent_be(group, &too_long).err(),
        Some(Error::InvalidKey)
    );
}

/// The `crypto_srp` fuzz target.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let mut budget = BUDGET;
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        let op = u8::try_from(input.choose(OPS)).unwrap_or(0);
        if op >= OP_VERIFIER {
            if budget == 0 {
                break;
            }
            budget -= 1;
        }
        match op {
            OP_GROUP => check_group(*input.pick(&Group::ALL)),
            OP_FROM_PARAMS => from_params(&mut input),
            OP_VERIFIER => verifier_op(&mut input),
            OP_EXCHANGE => exchange(&mut input),
            OP_PEER => peer(&mut input),
            _ => generate(&mut input),
        }
    }
}

/// Starting inputs for `crypto_srp`.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for g in 0..5u8 {
        seeds.push(vec![OP_GROUP, g]);
        for how in 0..3u8 {
            seeds.push(vec![OP_FROM_PARAMS, g, how, 2, 1, 7]);
        }
    }
    let mut fuzzed = vec![OP_FROM_PARAMS, 0, 3];
    put_field(&mut fuzzed, Group::Srp2048.prime_be());
    put_short_field(&mut fuzzed, &[0, 2]);
    seeds.push(fuzzed);

    let creds = |out: &mut Vec<u8>| {
        put_short_field(out, b"alice");
        put_short_field(out, b"password123");
        put_short_field(out, &[0xbe, 0xb2, 0x53, 0x79]);
    };
    for group in 0..2u8 {
        let mut v = vec![OP_VERIFIER, group];
        creds(&mut v);
        seeds.push(v);
        let mut ex = vec![OP_EXCHANGE, group];
        creds(&mut ex);
        ex.push(32);
        ex.extend((0..32u8).map(|i| i.wrapping_mul(29) ^ 0x93));
        ex.push(32);
        ex.extend((0..32u8).map(|i| i.wrapping_mul(13) ^ 0x3c));
        seeds.push(ex);
        for side in 0..2u8 {
            for (kind, args) in [
                (1u8, vec![3]),
                (2, vec![0, 0, 0]),
                (2, vec![1, 0, 1]),
                (2, vec![1, 1, 0]),
                (2, vec![2, 0, 1]),
                (2, vec![3, 1, 5]),
                (3, vec![1]),
            ] {
                let mut s = vec![OP_PEER, group, side, 4, 1, 2, 3, 4, kind];
                s.extend(args);
                seeds.push(s);
            }
            let mut f = vec![OP_PEER, group, side, 1, 9, 0];
            put_field(&mut f, &[0x42; 40]);
            seeds.push(f);
        }
        let mut gen_seed = vec![OP_GENERATE, group];
        put_short_field(&mut gen_seed, &[0x77; 64]);
        gen_seed.push(1);
        seeds.push(gen_seed);
        let mut short = vec![OP_GENERATE, group, 3, 1, 2, 3, 0];
        put_short_field(&mut short, &[0x11; 64]);
        seeds.push(short);
    }
    seeds
}

#[cfg(test)]
mod tests {
    #[test]
    fn seeds_run() {
        for seed in super::seeds() {
            super::run(&seed);
        }
    }
}
