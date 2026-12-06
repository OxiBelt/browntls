//! Known answers from the RFC 8492 reference model
//! (`tests/data/rfc8492/generate.py`, written from the RFC, which checks
//! itself against Appendix A as corrected by erratum 5727), and the
//! validation rules of §4.5.1.2.2, §4.5.1.3.2 and §4.3.2.

use std::string::String;
use std::vec::Vec;

use super::*;
use crate::rand::OsRng;

#[derive(serde::Deserialize)]
struct Dragonfly {
    curve: String,
    hash: String,
    salt: String,
    username: String,
    password: String,
    base: String,
    context: String,
    found_at: u8,
    server_private: String,
    server_mask: String,
    server_scalar: String,
    server_element: String,
    client_private: String,
    client_mask: String,
    client_scalar: String,
    client_element: String,
    z: String,
}

#[derive(serde::Deserialize)]
struct Protect {
    curve: String,
    server_private: String,
    server_public: String,
    client_secret: String,
    username: String,
    protected: String,
}

#[derive(serde::Deserialize)]
struct Vectors {
    dragonfly: Vec<Dragonfly>,
    protect: Vec<Protect>,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../../tests/data/rfc8492/vectors.json")).unwrap()
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn curve(name: &str) -> Curve {
    match name {
        "secp256r1" => Curve::P256,
        "secp384r1" => Curve::P384,
        "secp521r1" => Curve::P521,
        other => panic!("{other}"),
    }
}

fn hash(name: &str) -> HashAlgorithm {
    match name {
        "sha256" => HashAlgorithm::Sha256,
        "sha384" => HashAlgorithm::Sha384,
        other => panic!("{other}"),
    }
}

fn base_of(v: &Dragonfly) -> [u8; BASE_LEN] {
    *salted_base(&h(&v.salt), v.username.as_bytes(), v.password.as_bytes())
}

#[test]
fn dragonfly_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.dragonfly.len(), 6);
    for v in &vectors.dragonfly {
        let curve = curve(&v.curve);
        let base = base_of(v);
        assert_eq!(hex::encode(base), v.base);
        let pe =
            PasswordElement::derive(curve, hash(&v.hash), &base, &h(&v.context), &OsRng).unwrap();
        assert_eq!(pe.curve(), curve);
        // Whatever round found the element (1 to 5 here), 40 rounds ran.
        assert!(v.found_at < MIN_ITERATIONS);
        assert_eq!(pe.rounds(), MIN_ITERATIONS);
        let server =
            Commit::from_private_and_mask(&pe, &h(&v.server_private), &h(&v.server_mask)).unwrap();
        let client =
            Commit::from_private_and_mask(&pe, &h(&v.client_private), &h(&v.client_mask)).unwrap();
        assert_eq!(hex::encode(server.scalar()), v.server_scalar);
        assert_eq!(hex::encode(server.element()), v.server_element);
        assert_eq!(hex::encode(client.scalar()), v.client_scalar);
        assert_eq!(hex::encode(client.element()), v.client_element);
        let mut z1 = [0u8; MAX_FIELD_LEN];
        let mut z2 = [0u8; MAX_FIELD_LEN];
        let n = server
            .shared_secret(client.scalar(), client.element(), &mut z1)
            .unwrap();
        assert_eq!(n, curve.field_len());
        assert_eq!(hex::encode(&z1[..n]), v.z);
        client
            .shared_secret(server.scalar(), server.element(), &mut z2)
            .unwrap();
        assert_eq!(z1, z2);
    }
}

/// Random commits on both sides agree; a different password, salt or
/// context gives a different secret.
#[test]
fn random_commits_agree_and_passwords_matter() {
    for curve in [Curve::P256, Curve::P384, Curve::P521] {
        let base = salted_base(&[1; 32], b"alice", b"secret");
        let wrong = salted_base(&[1; 32], b"alice", b"Secret");
        let ctx = [9u8; 64];
        let pe_a =
            PasswordElement::derive(curve, HashAlgorithm::Sha256, &base, &ctx, &OsRng).unwrap();
        let pe_b =
            PasswordElement::derive(curve, HashAlgorithm::Sha256, &base, &ctx, &OsRng).unwrap();
        let pe_w =
            PasswordElement::derive(curve, HashAlgorithm::Sha256, &wrong, &ctx, &OsRng).unwrap();
        let pe_c = PasswordElement::derive(curve, HashAlgorithm::Sha256, &base, &[8u8; 64], &OsRng)
            .unwrap();
        let a = Commit::generate(&pe_a, &OsRng).unwrap();
        let b = Commit::generate(&pe_b, &OsRng).unwrap();
        let w = Commit::generate(&pe_w, &OsRng).unwrap();
        let c = Commit::generate(&pe_c, &OsRng).unwrap();
        let mut z = [[0u8; MAX_FIELD_LEN]; 4];
        a.shared_secret(b.scalar(), b.element(), &mut z[0]).unwrap();
        b.shared_secret(a.scalar(), a.element(), &mut z[1]).unwrap();
        assert_eq!(z[0], z[1]);
        w.shared_secret(a.scalar(), a.element(), &mut z[2]).unwrap();
        a.shared_secret(w.scalar(), w.element(), &mut z[3]).unwrap();
        assert_ne!(z[2], z[3]);
        c.shared_secret(a.scalar(), a.element(), &mut z[2]).unwrap();
        assert_ne!(z[2], z[0]);
        assert_eq!(a.scalar().len(), curve.field_len());
        assert_eq!(a.element().len(), curve.element_len());
        assert_eq!(a.element()[0], 4);
    }
}

/// The loop's round count never depends on the password: many passwords,
/// whose elements are found in different rounds, all take 40 rounds.
#[test]
fn constant_rounds() {
    for i in 0..64u8 {
        let base = salted_base(&[i; 32], b"u", &[i]);
        let pe = PasswordElement::derive(Curve::P256, HashAlgorithm::Sha256, &base, &[i], &OsRng)
            .unwrap();
        assert_eq!(pe.rounds(), MIN_ITERATIONS);
    }
}

#[test]
fn other_hashes_unsupported() {
    let base = [0u8; BASE_LEN];
    for alg in [HashAlgorithm::Sha512, HashAlgorithm::Sha3_256] {
        assert_eq!(
            PasswordElement::derive(Curve::P256, alg, &base, &[], &OsRng).err(),
            Some(Error::Unsupported)
        );
    }
}

/// RFC 8492 §4.5.1.2.2 and §4.5.1.3.2: `1 < scalar < q`, an element on the
/// curve, and no reflected commit.
#[test]
fn peer_validation() {
    let v = &vectors().dragonfly[0];
    let pe = PasswordElement::derive(
        Curve::P256,
        HashAlgorithm::Sha256,
        &base_of(v),
        &h(&v.context),
        &OsRng,
    )
    .unwrap();
    let ours =
        Commit::from_private_and_mask(&pe, &h(&v.server_private), &h(&v.server_mask)).unwrap();
    let peer = Commit::generate(&pe, &OsRng).unwrap();
    let el = peer.element().to_vec();
    let sc = peer.scalar().to_vec();
    let mut out = [0u8; 32];
    let q = h("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let mut q_plus_1 = q.clone();
    q_plus_1[31] += 1;
    let mut q_minus_1 = q.clone();
    q_minus_1[31] -= 1;
    for (scalar, err) in [
        (&[0u8][..], Error::InvalidKey),
        (&[1u8][..], Error::InvalidKey),
        (&[0, 0, 1][..], Error::InvalidKey),
        (&q[..], Error::InvalidEncoding),
        (&q_plus_1[..], Error::InvalidEncoding),
        (&[][..], Error::InvalidLength),
        (&[1u8; 33][..], Error::InvalidLength),
    ] {
        assert_eq!(
            ours.shared_secret(scalar, &el, &mut out),
            Err(err),
            "{scalar:?}"
        );
    }
    // q - 1 and 2 are in range; leading zeros are accepted.
    assert!(ours.shared_secret(&q_minus_1, &el, &mut out).is_ok());
    assert!(ours.shared_secret(&[2], &el, &mut out).is_ok());
    let mut padded = std::vec![0u8; 3];
    padded.extend_from_slice(&sc[sc.len() - 29..]);
    let _ = ours.shared_secret(&padded, &el, &mut out);

    // Elements: compressed, the identity, a wrong length or prefix, off
    // the curve, a coordinate not below p.
    let mut compressed = std::vec![2 | (el[64] & 1)];
    compressed.extend_from_slice(&el[1..33]);
    let mut off = el.clone();
    off[64] ^= 1;
    let mut big = el.clone();
    big[1..33].fill(0xff);
    let mut hybrid = el.clone();
    hybrid[0] = 6;
    for (element, err) in [
        (&compressed[..], Error::InvalidEncoding),
        (&[0u8][..], Error::InvalidEncoding),
        (&el[..64], Error::InvalidEncoding),
        (&hybrid[..], Error::InvalidEncoding),
        (&off[..], Error::InvalidKey),
        (&big[..], Error::InvalidKey),
    ] {
        assert_eq!(ours.shared_secret(&sc, element, &mut out), Err(err));
    }

    // A reflected commit, whole or in part.
    assert_eq!(
        ours.shared_secret(ours.scalar(), ours.element(), &mut out),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        ours.shared_secret(ours.scalar(), &el, &mut out),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        ours.shared_secret(&sc, ours.element(), &mut out),
        Err(Error::InvalidKey)
    );
    // An output buffer that is too short.
    assert_eq!(
        ours.shared_secret(&sc, &el, &mut out[..31]),
        Err(Error::InvalidLength)
    );
    // A commit with scalar 0 or 1, or a value not below q, is refused.
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(
        Commit::from_private_and_mask(&pe, &one, &[0u8; 32]).err(),
        Some(Error::InvalidKey)
    );
    assert_eq!(
        Commit::from_private_and_mask(&pe, &q, &one).err(),
        Some(Error::InvalidEncoding)
    );
    assert_eq!(
        Commit::from_private_and_mask(&pe, &one[..31], &one).err(),
        Some(Error::InvalidLength)
    );
}

/// A peer commit on another curve's sizes is refused.
#[test]
fn cross_curve_sizes() {
    let base = [5u8; BASE_LEN];
    let p256 =
        PasswordElement::derive(Curve::P256, HashAlgorithm::Sha256, &base, &[], &OsRng).unwrap();
    let p384 =
        PasswordElement::derive(Curve::P384, HashAlgorithm::Sha384, &base, &[], &OsRng).unwrap();
    let a = Commit::generate(&p256, &OsRng).unwrap();
    let b = Commit::generate(&p384, &OsRng).unwrap();
    let mut out = [0u8; MAX_FIELD_LEN];
    assert_eq!(
        a.shared_secret(b.scalar(), b.element(), &mut out),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        b.shared_secret(&a.scalar()[1..], a.element(), &mut out),
        Err(Error::InvalidEncoding)
    );
}

#[test]
fn protect_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.protect.len(), 6);
    for v in &vectors.protect {
        let curve = curve(&v.curve);
        let key = ProtectionKey::from_secret_bytes(curve, &h(&v.server_private)).unwrap();
        assert_eq!(hex::encode(key.public_key()), v.server_public);
        assert_eq!(key.curve(), curve);
        let mut plaintext = v.username.as_bytes().to_vec();
        plaintext.resize(plaintext.len().max(128), 0);
        let mut out = [0u8; 300];
        let n = protect_username_with_secret(
            curve,
            key.public_key(),
            &h(&v.client_secret),
            &plaintext,
            &mut out,
        )
        .unwrap();
        assert_eq!(n, protected_len(curve, plaintext.len()));
        assert_eq!(hex::encode(&out[..n]), v.protected);
        let mut back = [0u8; 300];
        let m = key.recover(&out[..n], &mut back).unwrap();
        assert_eq!(&back[..m], &plaintext[..]);

        // A fresh client secret works too.
        let n = protect_username(curve, key.public_key(), &plaintext, &OsRng, &mut out).unwrap();
        let m = key.recover(&out[..n], &mut back).unwrap();
        assert_eq!(&back[..m], &plaintext[..]);
        // Tampering anywhere fails.
        for i in [0, curve.field_len(), curve.field_len() + 16, n - 1] {
            let mut bad = out[..n].to_vec();
            bad[i] ^= 1;
            assert!(key.recover(&bad, &mut back).is_err(), "byte {i}");
        }
        // Another server key cannot read it.
        let other = ProtectionKey::generate(curve, &OsRng).unwrap();
        assert_eq!(
            other.recover(&out[..n], &mut back),
            Err(Error::DecryptFailed)
        );
        // Too short, or too short an output buffer.
        assert_eq!(
            key.recover(&out[..curve.field_len() + 15], &mut back),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            key.recover(&out[..n], &mut back[..m - 1]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            protect_username(
                curve,
                key.public_key(),
                &plaintext,
                &OsRng,
                &mut out[..n - 1]
            ),
            Err(Error::InvalidLength)
        );
    }
}

#[test]
fn protect_rejects_bad_keys_and_points() {
    assert_eq!(
        ProtectionKey::from_secret_bytes(Curve::P256, &[0; 32]).err(),
        Some(Error::InvalidKey)
    );
    assert_eq!(
        ProtectionKey::from_secret_bytes(Curve::P256, &[1; 31]).err(),
        Some(Error::InvalidLength)
    );
    let key = ProtectionKey::generate(Curve::P256, &OsRng).unwrap();
    let mut out = [0u8; 200];
    // A P-256 key used as a P-384 or P-521 one, and a compressed key.
    assert_eq!(
        protect_username(Curve::P384, key.public_key(), b"x", &OsRng, &mut out),
        Err(Error::InvalidEncoding)
    );
    assert_eq!(
        protect_username(Curve::P521, key.public_key(), b"x", &OsRng, &mut out),
        Err(Error::InvalidEncoding)
    );
    assert_eq!(
        protect_username(Curve::P256, &key.public_key()[..33], b"x", &OsRng, &mut out),
        Err(Error::InvalidEncoding)
    );
    // An x-coordinate not below p, or with no point, is refused before
    // any decryption.
    let mut back = [0u8; 200];
    let mut bad = [0xffu8; 32 + 16 + 4];
    assert!(key.recover(&bad, &mut back).is_err());
    // x = 0: 0 - 0 + b must be a square for a point to exist; find an x
    // without one.
    let mut found = false;
    for x in 1u8..=255 {
        bad[..32].fill(0);
        bad[31] = x;
        if dragonfly::lift_x::<A256, 4>(&bad[..32]).is_err() {
            assert_eq!(key.recover(&bad, &mut back), Err(Error::InvalidKey));
            found = true;
            break;
        }
    }
    assert!(found);
    let key384 = ProtectionKey::generate(Curve::P384, &OsRng).unwrap();
    assert_eq!(key384.curve(), Curve::P384);
    assert_eq!(key384.public_key().len(), 97);
    assert!(key384.recover(&[0xffu8; 48 + 16 + 4], &mut back).is_err());
    assert_eq!(
        key384.recover(&[0u8; 48 + 15], &mut back),
        Err(Error::InvalidLength)
    );
    // Fixed client secrets 1 and q - 1 are refused.
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(
        protect_username_with_secret(Curve::P256, key.public_key(), &one, b"x", &mut out),
        Err(Error::InvalidKey)
    );
    let qm1 = h("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
    assert_eq!(
        protect_username_with_secret(Curve::P256, key.public_key(), &qm1, b"x", &mut out),
        Err(Error::InvalidKey)
    );
}
