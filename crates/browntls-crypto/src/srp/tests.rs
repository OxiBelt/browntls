//! Unit tests that need the crate internals: the RFC 5054 Appendix B
//! vectors (over the test-only 1024-bit group), the safe-prime property of
//! every modulus, and every Montgomery kernel against `num-bigint`.

use num_bigint::BigUint;
use std::vec;
use std::vec::Vec;

use super::*;
use crate::rand::OsRng;
use crate::rsa::keygen::miller_rabin;

fn unhex(s: &str) -> Vec<u8> {
    let s: std::string::String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(s).unwrap()
}

const I: &[u8] = b"alice";
const P: &[u8] = b"password123";
const S: &str = "BEB25379 D1A8581E B5A72767 3A2441EE";
const K: &str = "7556AA04 5AEF2CDD 07ABAF0F 665C3E81 8913186F";
const X: &str = "94B7555A ABE9127C C58CCF49 93DB6CF8 4D16C124";
const V: &str = "7E273DE8 696FFC4F 4E337D05 B4B375BE B0DDE156 9E8FA00A 9886D812
    9BADA1F1 822223CA 1A605B53 0E379BA4 729FDC59 F105B478 7E5186F5
    C671085A 1447B52A 48CF1970 B4FB6F84 00BBF4CE BFBB1681 52E08AB5
    EA53D15C 1AFF87B2 B9DA6E04 E058AD51 CC72BFC9 033B564E 26480D78
    E955A5E2 9E7AB245 DB2BE315 E2099AFB";
const A_PRIV: &str = "60975527 035CF2AD 1989806F 0407210B C81EDC04 E2762A56 AFD529DD
    DA2D4393";
const B_PRIV: &str = "E487CB59 D31AC550 471E81F0 0F6928E0 1DDA08E9 74A004F4 9E61F5D1
    05284D20";
const A_PUB: &str = "61D5E490 F6F1B795 47B0704C 436F523D D0E560F0 C64115BB 72557EC4
    4352E890 3211C046 92272D8B 2D1A5358 A2CF1B6E 0BFCF99F 921530EC
    8E393561 79EAE45E 42BA92AE ACED8251 71E1E8B9 AF6D9C03 E1327F44
    BE087EF0 6530E69F 66615261 EEF54073 CA11CF58 58F0EDFD FE15EFEA
    B349EF5D 76988A36 72FAC47B 0769447B";
const B_PUB: &str = "BD0C6151 2C692C0C B6D041FA 01BB152D 4916A1E7 7AF46AE1 05393011
    BAF38964 DC46A067 0DD125B9 5A981652 236F99D9 B681CBF8 7837EC99
    6C6DA044 53728610 D0C6DDB5 8B318885 D7D82C7F 8DEB75CE 7BD4FBAA
    37089E6F 9C6059F3 88838E7A 00030B33 1EB76840 910440B1 B27AAEAE
    EB4012B7 D7665238 A8E3FB00 4B117B58";
const U: &str = "CE38B959 3487DA98 554ED47D 70A7AE5F 462EF019";
const PREMASTER: &str = "B0DC82BA BCF30674 AE450C02 87745E79 90A3381F 63B387AA F271A10D
    233861E3 59B48220 F7C4693C 9AE12B0A 6F67809F 0876E2D0 13800D6C
    41BB59B6 D5979B5C 00A172B4 A2A5903A 0BDCAF8A 709585EB 2AFAFA8F
    3499B200 210DCC1F 10EB3394 3CD67FC8 8A2F39A4 BE5BEC4E C0A3212D
    C346D7E4 74B29EDE 8A469FFE CA686E5A";

#[test]
fn rfc5054_appendix_b() {
    let group = Group::Srp1024;
    let salt = unhex(S);
    assert_eq!(group.multiplier().to_vec(), unhex(K));
    assert_eq!(private_key_x(&salt, I, P).to_vec(), unhex(X));
    let mut v = [0u8; 128];
    verifier(group, I, P, &salt, &mut v).unwrap();
    assert_eq!(v.to_vec(), unhex(V));

    let client = Client::from_exponent_be(group, &unhex(A_PRIV)).unwrap();
    let mut a_pub = [0u8; 128];
    client.public_key(&mut a_pub).unwrap();
    assert_eq!(a_pub.to_vec(), unhex(A_PUB));

    let server = Server::from_exponent_be(group, &v, &unhex(B_PRIV)).unwrap();
    let mut b_pub = [0u8; 128];
    server.public_key(&mut b_pub).unwrap();
    assert_eq!(b_pub.to_vec(), unhex(B_PUB));
    assert_eq!(scrambler(&a_pub, &b_pub).to_vec(), unhex(U));

    for kernel in Kernel::available().into_iter().flatten() {
        let mut s = [0u8; 128];
        let n = client
            .premaster_secret_with(&b_pub, I, P, &salt, &mut s, kernel)
            .unwrap();
        assert_eq!(s[128 - n..].to_vec(), unhex(PREMASTER), "{}", kernel.name());
        let mut s = [0u8; 128];
        let n = server
            .premaster_secret_with(&a_pub, &mut s, kernel)
            .unwrap();
        assert_eq!(s[128 - n..].to_vec(), unhex(PREMASTER), "{}", kernel.name());
    }

    // A wrong password gives another secret (the TLS Finished then fails).
    let mut s = [0u8; 128];
    let n = client
        .premaster_secret(&b_pub, I, b"password124", &salt, &mut s)
        .unwrap();
    assert_ne!(s[128 - n..].to_vec(), unhex(PREMASTER));
}

fn is_probable_prime(n: &[u64]) -> bool {
    let kernel = Kernel::detect();
    if n.len() <= HALF_LIMBS {
        miller_rabin::<HALF_LIMBS>(n, &OsRng, kernel).unwrap()
    } else {
        miller_rabin::<MAX_LIMBS>(n, &OsRng, kernel).unwrap()
    }
}

fn check_safe_prime(group: Group) {
    let mut p = vec![0u64; group.limbs()];
    bigint::from_be_bytes(&mut p, group.prime_be()).unwrap();
    assert_eq!(bigint::bit_len_vartime(&p), group.prime_bits());
    assert!(is_probable_prime(&p), "{group:?}: N");
    let mut q = p.clone();
    assert_eq!(bigint::shr1(&mut q), 1);
    assert!(is_probable_prime(&q), "{group:?}: (N - 1) / 2");
}

#[test]
fn small_moduli_are_safe_primes() {
    check_safe_prime(Group::Srp1024);
    check_safe_prime(Group::Srp2048);
    check_safe_prime(Group::Srp3072);
}

/// Run with `cargo test -p browntls-crypto --lib -- --ignored srp`.
#[test]
#[ignore = "slow: Miller-Rabin on 4096- to 8192-bit moduli"]
fn large_moduli_are_safe_primes() {
    check_safe_prime(Group::Srp4096);
    check_safe_prime(Group::Srp6144);
    check_safe_prime(Group::Srp8192);
}

#[test]
fn modp_moduli_match_rfc3526_formula() {
    // RFC 5054 Appendix A.4 to A.7 give N = 2^b - 2^(b-64) - 1 + 2^64 X;
    // only the top and bottom 64 bits are checked here (the middle is the
    // pi expansion), plus agreement with the RFC 7919-independent ffdhe
    // primes' shared prefix.
    for group in [
        Group::Srp3072,
        Group::Srp4096,
        Group::Srp6144,
        Group::Srp8192,
    ] {
        let p = group.prime_be();
        assert_eq!(&p[..8], &[0xff; 8]);
        assert_eq!(&p[p.len() - 8..], &[0xff; 8]);
        // Each larger prime extends the 3072-bit one's pi digits.
        assert_eq!(&p[..360], &Group::Srp3072.prime_be()[..360]);
    }
}

#[test]
fn group_parameters_are_recognised_exactly() {
    for group in Group::ALL {
        assert_eq!(
            Group::from_params(group.prime_be(), &[group.generator()]),
            Some(group)
        );
        let mut padded = vec![0u8; 3];
        padded.extend_from_slice(group.prime_be());
        assert_eq!(
            Group::from_params(&padded, &[0, group.generator()]),
            Some(group)
        );
        assert_eq!(Group::from_params(group.prime_be(), &[3]), None);
        let mut other = group.prime_be().to_vec();
        *other.last_mut().unwrap() ^= 2;
        assert_eq!(Group::from_params(&other, &[group.generator()]), None);
        assert!(group.exponent_bits() >= 256);
        assert_eq!(group.element_len() * 8, group.prime_bits());
    }
    // Below the RFC 9325 floor: not accepted.
    assert_eq!(Group::from_params(Group::Srp1024.prime_be(), &[2]), None);
    assert_eq!(Group::from_params(&[], &[]), None);
}

fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed >> 12;
    *seed ^= *seed << 25;
    *seed ^= *seed >> 27;
    seed.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

fn random_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng(seed) as u8).collect()
}

fn padded(value: &BigUint, len: usize) -> Vec<u8> {
    let raw = value.to_bytes_be();
    let mut out = vec![0u8; len];
    out[len - raw.len()..].copy_from_slice(&raw);
    out
}

fn sha1(parts: &[&[u8]]) -> BigUint {
    let mut h = Sha1::new();
    for part in parts {
        h.update(part);
    }
    BigUint::from_bytes_be(&h.finalize())
}

#[test]
fn every_group_and_kernel_matches_num_bigint() {
    let mut seed = 0x5250_5f36_6120_3530u64;
    for group in Group::ALL {
        let len = group.element_len();
        let n = BigUint::from_bytes_be(group.prime_be());
        let g = BigUint::from(group.generator());
        let salt = random_bytes(&mut seed, 16);
        let mut a_bytes = random_bytes(&mut seed, group.exponent_bits() / 8);
        a_bytes[0] |= 0x80;
        let mut b_bytes = random_bytes(&mut seed, group.exponent_bits() / 8);
        b_bytes[0] |= 0x80;

        let x = BigUint::from_bytes_be(&private_key_x(&salt, I, P));
        let v = g.modpow(&x, &n);
        let k = sha1(&[group.prime_be(), &padded(&g, len)]);
        let a = BigUint::from_bytes_be(&a_bytes);
        let b = BigUint::from_bytes_be(&b_bytes);
        let big_a = g.modpow(&a, &n);
        let big_b = (&k * &v + g.modpow(&b, &n)) % &n;
        let u = sha1(&[&padded(&big_a, len), &padded(&big_b, len)]);
        let s = (&big_a * v.modpow(&u, &n)).modpow(&b, &n);
        let expect = s.to_bytes_be();

        for kernel in Kernel::available().into_iter().flatten() {
            let mut v_out = vec![0u8; len];
            verifier_with(group, I, P, &salt, &mut v_out, kernel).unwrap();
            assert_eq!(BigUint::from_bytes_be(&v_out), v, "{group:?}");

            let client =
                Client::new(group, import_exponent(group, &a_bytes).unwrap(), kernel).unwrap();
            let server = Server::new(
                group,
                &v_out,
                import_exponent(group, &b_bytes).unwrap(),
                kernel,
            )
            .unwrap();
            let mut a_out = vec![0u8; len];
            client.public_key(&mut a_out).unwrap();
            assert_eq!(a_out, padded(&big_a, len), "{group:?}");
            let mut b_out = vec![0u8; len];
            server.public_key(&mut b_out).unwrap();
            assert_eq!(b_out, padded(&big_b, len), "{group:?}");

            let mut s1 = vec![0u8; len];
            let n1 = client
                .premaster_secret_with(&b_out, I, P, &salt, &mut s1, kernel)
                .unwrap();
            assert_eq!(s1[len - n1..], expect[..], "{group:?} {}", kernel.name());
            let mut s2 = vec![0u8; len];
            let n2 = server
                .premaster_secret_with(&a_out, &mut s2, kernel)
                .unwrap();
            assert_eq!(s2[len - n2..], expect[..], "{group:?} {}", kernel.name());
        }
    }
}

#[test]
fn generated_exchange_agrees() {
    let group = Group::Srp2048;
    let salt = [9u8; 16];
    let mut v = [0u8; 256];
    verifier(group, I, P, &salt, &mut v).unwrap();
    let client = Client::generate(group, &OsRng).unwrap();
    let server = Server::generate(group, &v, &OsRng).unwrap();
    assert_eq!(client.group(), group);
    assert_eq!(server.group(), group);
    let (mut a_pub, mut b_pub) = ([0u8; 256], [0u8; 256]);
    client.public_key(&mut a_pub).unwrap();
    server.public_key(&mut b_pub).unwrap();
    let (mut s1, mut s2) = ([0u8; 256], [0u8; 256]);
    let n1 = client
        .premaster_secret(&b_pub, I, P, &salt, &mut s1)
        .unwrap();
    let n2 = server.premaster_secret(&a_pub, &mut s2).unwrap();
    assert_eq!(s1[256 - n1..], s2[256 - n2..]);
    // Minimal-length encodings of the public values are accepted too.
    let zeros = a_pub.iter().take_while(|b| **b == 0).count();
    let mut s3 = [0u8; 256];
    let n3 = server.premaster_secret(&a_pub[zeros..], &mut s3).unwrap();
    assert_eq!(s3[256 - n3..], s2[256 - n2..]);
    assert!(std::format!("{client:?}{server:?}").contains("Srp2048"));
}

/// A generator that repeats one byte.
struct Fixed(u8);

impl SecureRandom for Fixed {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error> {
        dest.fill(self.0);
        Ok(())
    }
}

#[test]
fn exponents_keep_every_random_bit() {
    // RFC 5054 §3.1: at least 256 random bits; no bit is forced, so a
    // generator's 0x7f bytes give a top limb with its top bit clear.
    for group in [Group::Srp2048, Group::Srp3072] {
        let limbs = group.exponent_limbs();
        let client = Client::generate(group, &Fixed(0x7f)).unwrap();
        assert!(
            client.a[..limbs]
                .iter()
                .all(|l| *l == 0x7f7f_7f7f_7f7f_7f7f)
        );
        assert!(client.a[limbs..].iter().all(|l| *l == 0));
        // An all-zero exponent means a broken generator.
        assert_eq!(
            Client::generate(group, &Fixed(0)).map(|_| ()),
            Err(Error::RandomFailure)
        );
    }
    let mut v = [0u8; 256];
    verifier(Group::Srp2048, I, P, b"salt", &mut v).unwrap();
    assert_eq!(
        Server::generate(Group::Srp2048, &v, &Fixed(0)).map(|_| ()),
        Err(Error::RandomFailure)
    );
}

#[test]
fn degenerate_public_values_are_refused() {
    let group = Group::Srp2048;
    let salt = [1u8; 16];
    let mut v = [0u8; 256];
    verifier(group, I, P, &salt, &mut v).unwrap();
    let client = Client::generate(group, &OsRng).unwrap();
    let server = Server::generate(group, &v, &OsRng).unwrap();
    let n = group.prime_be();
    let zero = [0u8; 256];
    let mut too_long = vec![0u8; 257];
    too_long[1..].copy_from_slice(n);
    let mut all_ones = [0xffu8; 256];
    all_ones[0] = 0xff;
    // B % N = 0 (RFC 5054 §2.5.3), A % N = 0 (§2.5.4): 0, N, empty.
    for bad in [&zero[..], n, &[][..], &too_long[..], &[0u8; 300][..]] {
        let mut out = [0xaau8; 256];
        assert_eq!(
            client.premaster_secret(bad, I, P, &salt, &mut out),
            Err(Error::InvalidKey)
        );
        assert_eq!(out, [0u8; 256]);
        let mut out = [0xaau8; 256];
        assert_eq!(
            server.premaster_secret(bad, &mut out),
            Err(Error::InvalidKey)
        );
        assert_eq!(out, [0u8; 256]);
    }
    // A value in [N, 2^2048) is refused, not reduced: N + 1 and 2^2048 - 1.
    let mut n_plus_one = n.to_vec();
    n_plus_one[255] += 1;
    for bad in [&n_plus_one[..], &all_ones[..]] {
        let mut out = [0xaau8; 256];
        assert_eq!(
            client.premaster_secret(bad, I, P, &salt, &mut out),
            Err(Error::InvalidKey)
        );
        assert_eq!(out, [0u8; 256]);
        let mut out = [0xaau8; 256];
        assert_eq!(
            server.premaster_secret(bad, &mut out),
            Err(Error::InvalidKey)
        );
        assert_eq!(out, [0u8; 256]);
    }
    // N - 1 is accepted.
    let mut n_minus_one = n.to_vec();
    n_minus_one[255] -= 1;
    let mut out = [0u8; 256];
    assert!(server.premaster_secret(&n_minus_one, &mut out).is_ok());
    // Wrong output lengths.
    let mut short = [0u8; 255];
    assert_eq!(
        server.premaster_secret(&v, &mut short),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        client.premaster_secret(&v, I, P, &salt, &mut short),
        Err(Error::InvalidLength)
    );
    assert_eq!(client.public_key(&mut short), Err(Error::InvalidLength));
    assert_eq!(server.public_key(&mut short), Err(Error::InvalidLength));
    assert_eq!(
        verifier(group, I, P, &salt, &mut short),
        Err(Error::InvalidLength)
    );
}

#[test]
fn bad_verifiers_and_exponents_are_refused() {
    let group = Group::Srp2048;
    let n = group.prime_be();
    for bad in [
        &[0u8; 256][..],
        &[][..],
        n,
        &[0xffu8; 256][..],
        &[1u8; 257][..],
    ] {
        assert_eq!(
            Server::generate(group, bad, &OsRng).unwrap_err(),
            Error::InvalidKey
        );
    }
    assert!(Server::from_exponent_be(group, &[1], &[1]).is_ok());
    assert_eq!(
        Server::from_exponent_be(group, &[1], &[0; 32]).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        Client::from_exponent_be(group, &[]).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        Client::from_exponent_be(group, &[1; 33]).unwrap_err(),
        Error::InvalidKey
    );
    struct Broken;
    impl SecureRandom for Broken {
        fn fill(&self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::RandomFailure)
        }
    }
    assert_eq!(
        Client::generate(group, &Broken).unwrap_err(),
        Error::RandomFailure
    );
    assert_eq!(
        Server::generate(group, &[1], &Broken).unwrap_err(),
        Error::RandomFailure
    );
}

#[test]
fn zero_secret_is_refused() {
    // A server that knows v can send B = k v, making the client's base
    // zero; the client refuses S = 0 rather than keying from it.
    let group = Group::Srp2048;
    let salt = [3u8; 16];
    let mut v = [0u8; 256];
    verifier(group, I, P, &salt, &mut v).unwrap();
    let nn = BigUint::from_bytes_be(group.prime_be());
    let k = BigUint::from_bytes_be(&group.multiplier());
    let kv = (k * BigUint::from_bytes_be(&v)) % &nn;
    let client = Client::generate(group, &OsRng).unwrap();
    let mut out = [0u8; 256];
    assert_eq!(
        client.premaster_secret(&padded(&kv, 256), I, P, &salt, &mut out),
        Err(Error::KeyAgreementFailed)
    );
}
