#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use browntls_pki::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};

use super::key::Key;
use super::packet::{self, tag, write_packet};
use super::signature::{Signature, sig_type};
use super::*;
use crate::sign::SigningKey;
use crate::sync::Arc;

#[cfg(feature = "tls12")]
mod wire_tests;

fn hex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    s.chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[cfg(feature = "native")]
fn provider() -> crate::crypto::CryptoProvider {
    crate::crypto::native::default_provider()
}
#[cfg(all(feature = "rustcrypto", not(feature = "native")))]
fn provider() -> crate::crypto::CryptoProvider {
    crate::crypto::rustcrypto::default_provider()
}
#[cfg(feature = "native")]
const HASHES: OpenPgpHashes = crate::crypto::native::OPENPGP_HASHES;
#[cfg(all(feature = "rustcrypto", not(feature = "native")))]
const HASHES: OpenPgpHashes = crate::crypto::rustcrypto::OPENPGP_HASHES;

fn algs() -> crate::webpki::WebPkiSupportedAlgorithms {
    provider().signature_verification_algorithms
}

/// RFC 9580 Appendix A.1: a version 4 Ed25519Legacy public key packet.
const A1_KEY: &str = "98 33 04 53 f3 5f 0b 16 09 2b 06 01 04 01 da 47
    0f 01 01 07 40 3f 09 89 94 bd d9 16 ed 40 53 19 79 34 e4 a8 7c 80 73 3a
    12 80 d6 2f 80 10 99 2e 43 ee 3b 24 06";

/// RFC 9580 Appendix A.2: its signature over "OpenPGP".
const A2_SIG: &str = "88 5e 04 00 16 08 00 06 05 02 55 f9 5f 95 00 0a
    09 10 8c fd e1 21 97 96 5a 9a f6 22 00 ff 56 f9 0c ca 98 e2 10 26 37 bd
    98 3f db 16 c1 31 df d2 7e d8 2b f4 dd e5 60 6e 0d 75 6a ed 33 66 01 00
    d0 9c 4f a1 15 27 f0 38 e0 f5 7f 22 01 d8 2f 2e a2 c9 03 32 65 fa 6c eb
    48 9e 85 4b ae 61 b4 04";

/// RFC 9580 Appendix A.3: a version 6 certificate (Ed25519 primary key
/// with a direct key signature, X25519 subkey with a binding signature).
const A3_CERT: &str = "c62a0663877fe31b00000020f94da7bb48d60a61e567706a6587d0331999bb9d891a0824\
2ead84543df895a3c2b1061f1b0a00000042058263877fe3030b090705150a0e080c021600029b03021e09222106cb18\
6c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc905270902070200000000ad2820103e2d7d22\
7ec0e6d7ce4471db36bfc97083253690271498a7ef0576c07faae14585b3b903b0127ec4fda2f023045a2ec76bcb4f95\
71a9651e14aee1137a1d668442c88f951e33c4ffd33fb9a17d511eed758fc6d9cc50cb5fd793b2039d5804ce2a066387\
7fe319000000208693248367f9e5015db922f8f48095dda784987f2d5985b12fbad16caf5e4435c29b06181b0a000000\
2c058263877fe3029b0c222106cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9000000\
00040120a6e9186d9d5935fc8fe56314cdb527486a5a5120f9b762a235a729f039010a56516b673700c4334835daf631\
a1633c63cd56f9b1c1c3cd3923c9165645d4eaf14e8be1d6beffe2adaee87c9bb5e8d9e852485c96452b934997b9b66f\
ca5e0606";

#[test]
fn v4_fingerprint_vector() {
    let cert = OpenPgpCertificate::parse(&hex(A1_KEY), &HASHES).unwrap();
    assert_eq!(
        cert.fingerprint().as_ref(),
        hex("C959 BDBA FA32 A2F8 9A15 3B67 8CFD E121 9796 5A9A")
    );
    assert_eq!(
        cert.key_ids(),
        vec![KeyId(hex("8CFDE12197965A9A").try_into().unwrap())]
    );
    // A bare key has no self-signature.
    assert_eq!(
        cert.validate(cert.key_ids()[0], &algs(), &HASHES, None)
            .unwrap_err(),
        OpenPgpError::MissingSelfSignature
    );
}

#[test]
fn v4_eddsa_legacy_signature_vector() {
    let key_packet = hex(A1_KEY);
    let packets = packet::split(&key_packet).unwrap();
    let key = Key::parse(&key_packet[packets[0].start..packets[0].end], &HASHES).unwrap();
    assert_eq!(key.algorithm, PublicKeyAlgorithm::Ed25519);
    let sig_packet = hex(A2_SIG);
    let packets = packet::split(&sig_packet).unwrap();
    assert_eq!(packets[0].tag, tag::SIGNATURE);
    let sig = Signature::parse(&sig_packet[packets[0].start..packets[0].end]).unwrap();
    assert!(sig.may_be_issued_by(&key));
    sig.verify(&key, b"OpenPGP", algs().all, &HASHES).unwrap();
    assert!(sig.verify(&key, b"OpenPGQ", algs().all, &HASHES).is_err());
}

#[test]
fn v6_certificate_vector() {
    let bytes = hex(A3_CERT);
    let cert = OpenPgpCertificate::parse(&bytes, &HASHES).unwrap();
    assert_eq!(
        cert.fingerprint().as_ref(),
        hex("CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9")
    );
    let ids = cert.key_ids();
    assert_eq!(ids[0].0, hex("CB186C4F0609A697")[..]);
    assert_eq!(ids[1].0, hex("12C83F1E706F6308")[..]);
    assert_eq!(cert.as_bytes(), &bytes[..]);
    // The direct key signature (Ed25519, SHA2-512, salted) verifies: the
    // key is refused only for its flags (certify and sign, no
    // authentication).
    assert_eq!(
        cert.validate(ids[0], &algs(), &HASHES, None).unwrap_err(),
        OpenPgpError::NotForAuthentication
    );
    // An X25519 subkey cannot sign a handshake.
    assert_eq!(
        cert.validate(ids[1], &algs(), &HASHES, None).unwrap_err(),
        OpenPgpError::UnsupportedAlgorithm
    );
    // A damaged direct key signature leaves the key without one.
    let mut bad = bytes.clone();
    bad[0xc0] ^= 1;
    let cert = OpenPgpCertificate::parse(&bad, &HASHES).unwrap();
    assert_eq!(
        cert.validate(ids[0], &algs(), &HASHES, None).unwrap_err(),
        OpenPgpError::MissingSelfSignature
    );
}

#[test]
fn v6_subkey_binding_vector() {
    // The binding signature of A.3, verified directly.
    let bytes = hex(A3_CERT);
    let packets = packet::split(&bytes).unwrap();
    let body = |i: usize| &bytes[packets[i].start..packets[i].end];
    let primary = Key::parse(body(0), &HASHES).unwrap();
    let subkey = Key::parse(body(2), &HASHES).unwrap();
    assert_eq!(subkey.algorithm, PublicKeyAlgorithm::Other(25));
    let sig = Signature::parse(body(3)).unwrap();
    assert_eq!(sig.sig_type, sig_type::SUBKEY_BINDING);
    let mut data = Vec::new();
    primary.hash_prefix(&mut data);
    subkey.hash_prefix(&mut data);
    sig.verify(&primary, &data, algs().all, &HASHES).unwrap();
}

fn ecdsa_key(alg: &'static rcgen::SignatureAlgorithm) -> Arc<dyn SigningKey> {
    let pair = rcgen::KeyPair::generate_for(alg).unwrap();
    provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pair.serialize_der(),
        )))
        .unwrap()
}

#[cfg(feature = "native")]
fn rsa_key() -> Arc<dyn SigningKey> {
    use browntls_crypto::rand::OsRng;
    use browntls_crypto::rsa::{MAX_PKCS8_PRIVATE_KEY_DER_LEN, RsaPrivateKey};
    let key = RsaPrivateKey::generate(2048, &OsRng).unwrap();
    let mut pkcs8 = vec![0u8; MAX_PKCS8_PRIVATE_KEY_DER_LEN];
    let len = key.to_pkcs8_der(&mut pkcs8).unwrap();
    pkcs8.truncate(len);
    provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
        .unwrap()
}

fn created() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000))
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000))
}

/// A certificate with a user ID and an authentication subkey.
fn sample(
    primary: &Arc<dyn SigningKey>,
    subkey: &Arc<dyn SigningKey>,
) -> OpenPgpCertificateBuilder {
    OpenPgpCertificateBuilder::new(primary.clone(), created())
        .user_id("Alice <alice@example.com>")
        .subkey(subkey.clone(), 0x20)
}

fn key_ids(bytes: &[u8]) -> Vec<KeyId> {
    OpenPgpCertificate::parse(bytes, &HASHES).unwrap().key_ids()
}

fn validate(bytes: &[u8], key: KeyId, now: Option<UnixTime>) -> Result<OpenPgpPeer, OpenPgpError> {
    OpenPgpCertificate::parse(bytes, &HASHES)?.validate(key, &algs(), &HASHES, now)
}

#[test]
fn built_certificates_validate() {
    let mut keys = vec![
        ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256),
        ecdsa_key(&rcgen::PKCS_ECDSA_P384_SHA384),
        ecdsa_key(&rcgen::PKCS_ED25519),
    ];
    #[cfg(feature = "native")]
    keys.push(rsa_key());
    for (i, primary) in keys.iter().enumerate() {
        for subkey in keys
            .iter()
            .skip(i + 1)
            .chain(keys.get(..i).into_iter().flatten())
        {
            let bytes = sample(primary, subkey).build(&HASHES).unwrap();
            let ids = key_ids(&bytes);
            for (id, key) in ids.iter().zip([primary, subkey]) {
                let peer = validate(&bytes, *id, Some(now())).unwrap();
                assert_eq!(peer.key_id(), *id);
                assert_eq!(
                    peer.subject_public_key_info().as_ref(),
                    key.public_key().unwrap().as_ref()
                );
                assert_eq!(peer.user_ids(), &[b"Alice <alice@example.com>".to_vec()]);
                assert_eq!(peer.certificate(), &bytes[..]);
                assert_eq!(peer.fingerprint().key_id(), ids[0]);
                assert_eq!(peer.key_fingerprint().key_id(), *id);
                assert_ne!(peer.algorithm(), PublicKeyAlgorithm::Other(0));
                let credential =
                    OpenPgpCredential::new(bytes.clone(), *id, key.clone(), &provider(), &HASHES)
                        .unwrap();
                assert_eq!(credential.key_id(), *id);
                assert_eq!(credential.certificate(), &bytes[..]);
            }
            // The other key does not match.
            let err = OpenPgpCredential::new(
                bytes.clone(),
                ids[1],
                ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256),
                &provider(),
                &HASHES,
            )
            .unwrap_err();
            assert!(matches!(err, Error::InconsistentKeys(_)));
        }
    }
}

#[test]
fn key_flags_and_lookup() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ED25519);
    let bytes = OpenPgpCertificateBuilder::new(p.clone(), created())
        .primary_key_flags(0x03)
        .subkey(s.clone(), 0x02)
        .build(&HASHES)
        .unwrap();
    let ids = key_ids(&bytes);
    for id in &ids {
        assert_eq!(
            validate(&bytes, *id, None).unwrap_err(),
            OpenPgpError::NotForAuthentication
        );
    }
    assert_eq!(
        validate(&bytes, KeyId([7; 8]), None).unwrap_err(),
        OpenPgpError::UnknownKeyId
    );
    // No user ID: a direct key signature suffices; none are reported.
    let bytes = OpenPgpCertificateBuilder::new(p, created())
        .build(&HASHES)
        .unwrap();
    let peer = validate(&bytes, key_ids(&bytes)[0], None).unwrap();
    assert!(peer.user_ids().is_empty());
}

#[test]
fn revocations_refuse() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let revoked_primary = sample(&p, &s).revoke(None).build(&HASHES).unwrap();
    for id in key_ids(&revoked_primary) {
        assert_eq!(
            validate(&revoked_primary, id, None).unwrap_err(),
            OpenPgpError::Revoked
        );
    }
    let revoked_subkey = sample(&p, &s).revoke(Some(0)).build(&HASHES).unwrap();
    let ids = key_ids(&revoked_subkey);
    validate(&revoked_subkey, ids[0], None).unwrap();
    assert_eq!(
        validate(&revoked_subkey, ids[1], None).unwrap_err(),
        OpenPgpError::Revoked
    );
}

#[test]
fn expiry() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let bytes = sample(&p, &s).key_expiration(3600).build(&HASHES).unwrap();
    for id in key_ids(&bytes) {
        assert_eq!(
            validate(&bytes, id, Some(now())).unwrap_err(),
            OpenPgpError::Expired
        );
        let soon = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_100));
        validate(&bytes, id, Some(soon)).unwrap();
        validate(&bytes, id, None).unwrap();
    }
}

/// The packets of `bytes`, as (tag, body).
fn packets(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    packet::split(bytes)
        .unwrap()
        .iter()
        .map(|p| (p.tag, bytes[p.start..p.end].to_vec()))
        .collect()
}

fn join(packets: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, body) in packets {
        write_packet(&mut out, *t, body);
    }
    out
}

/// The index of the last signature packet: the subkey binding of
/// `sample`.
fn last_sig(p: &[(u8, Vec<u8>)]) -> usize {
    p.iter().rposition(|(t, _)| *t == tag::SIGNATURE).unwrap()
}

#[test]
fn binding_signature_failures() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let good = packets(&sample(&p, &s).build(&HASHES).unwrap());
    let ids = key_ids(&join(&good));
    let binding = last_sig(&good);

    // SHA-1 (or MD5) named as the hash: refused before any cryptography.
    for weak in [1, 2, 3, 11] {
        let mut weak_hash = good.clone();
        weak_hash[binding].1[3] = weak;
        assert_eq!(
            validate(&join(&weak_hash), ids[1], None).unwrap_err(),
            OpenPgpError::WeakHash
        );
    }
    // A damaged signature value.
    let mut bad = good.clone();
    let last = bad[binding].1.len() - 1;
    bad[binding].1[last] ^= 1;
    assert_eq!(
        validate(&join(&bad), ids[1], None).unwrap_err(),
        OpenPgpError::MissingBindingSignature
    );
    // No binding signature at all.
    let mut missing = good.clone();
    missing.remove(binding);
    assert_eq!(
        validate(&join(&missing), ids[1], None).unwrap_err(),
        OpenPgpError::MissingBindingSignature
    );
    // A binding signature without the subkey's back-signature.
    let primary = Key::parse(&good[0].1, &HASHES).unwrap();
    let sub_index = good
        .iter()
        .position(|(t, _)| *t == tag::PUBLIC_SUBKEY)
        .unwrap();
    let subkey = Key::parse(&good[sub_index].1, &HASHES).unwrap();
    let mut data = Vec::new();
    primary.hash_prefix(&mut data);
    subkey.hash_prefix(&mut data);
    let at = 1_700_000_000;
    // RFC 9580 §5.2.1: a subkey that may sign or certify needs one (and
    // so does one whose binding gives no flags); an authentication-only
    // subkey, as GnuPG and Sequoia make them, does not.
    for (flags, needed) in [
        (Some(0x20), false),
        (Some(0x22), true),
        (Some(0x21), true),
        (None, true),
    ] {
        let unbacked = builder::sign(
            &*p,
            &primary,
            sig_type::SUBKEY_BINDING,
            at,
            flags,
            None,
            &data,
            None,
            &HASHES,
        )
        .unwrap();
        let mut no_back = good.clone();
        no_back[binding].1 = unbacked;
        let result = validate(&join(&no_back), ids[1], None);
        match (needed, flags) {
            (true, _) => assert_eq!(
                result.unwrap_err(),
                OpenPgpError::MissingBackSignature,
                "{flags:?}"
            ),
            (false, _) => assert!(result.is_ok(), "{flags:?}: {result:?}"),
        }
    }
    // A back-signature by another key.
    let other = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let back = builder::sign(
        &*other,
        &subkey,
        sig_type::PRIMARY_KEY_BINDING,
        at,
        None,
        None,
        &data,
        None,
        &HASHES,
    )
    .unwrap();
    let wrong = builder::sign(
        &*p,
        &primary,
        sig_type::SUBKEY_BINDING,
        at,
        Some(0x20),
        None,
        &data,
        Some(&back),
        &HASHES,
    )
    .unwrap();
    let mut wrong_back = good.clone();
    wrong_back[binding].1 = wrong;
    assert_eq!(
        validate(&join(&wrong_back), ids[1], None).unwrap_err(),
        OpenPgpError::MissingBackSignature
    );
    // The primary key's own self-signatures do not depend on the subkey.
    validate(&join(&wrong_back), ids[0], None).unwrap();
}

#[test]
fn user_id_needs_self_signature() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let mut p2 = packets(&sample(&p, &s).build(&HASHES).unwrap());
    // An extra user ID with no signature is not reported.
    let at = p2
        .iter()
        .position(|(t, _)| *t == tag::PUBLIC_SUBKEY)
        .unwrap();
    p2.insert(at, (tag::USER_ID, b"Mallory".to_vec()));
    let bytes = join(&p2);
    let peer = validate(&bytes, key_ids(&bytes)[0], None).unwrap();
    assert_eq!(peer.user_ids(), &[b"Alice <alice@example.com>".to_vec()]);
}

#[test]
fn malformed_certificates() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let good = sample(&p, &s).build(&HASHES).unwrap();
    let parse = |b: &[u8]| OpenPgpCertificate::parse(b, &HASHES).map(|_| ());
    parse(&good).unwrap();
    // Every truncation fails or drops whole packets.
    for len in 0..good.len() {
        let _ = parse(&good[..len]);
    }
    assert!(parse(&good[..good.len() - 1]).is_err());
    assert!(matches!(parse(&[]), Err(OpenPgpError::Malformed(_))));
    let p2 = packets(&good);
    // Reordered: a user ID after a subkey.
    let mut late_uid = p2.clone();
    late_uid.push((tag::USER_ID, b"late".to_vec()));
    assert!(matches!(
        parse(&join(&late_uid)),
        Err(OpenPgpError::Malformed(_))
    ));
    // Secret key material, an unknown critical packet, a literal data
    // packet: refused. An unknown non-critical packet: skipped.
    for (t, ok) in [
        (tag::SECRET_SUBKEY, false),
        (30, false),
        (11, false),
        (60, true),
        (tag::TRUST, true),
    ] {
        let mut extra = p2.clone();
        extra.push((t, vec![1, 2, 3]));
        assert_eq!(parse(&join(&extra)).is_ok(), ok, "packet type {t}");
    }
    // The primary key must come first.
    let mut no_primary = p2.clone();
    no_primary.remove(0);
    assert!(parse(&join(&no_primary)).is_err());
    // Partial and indeterminate lengths.
    assert!(parse(&[0xc6, 0xe0, 0]).is_err());
    assert!(parse(&[0x9b, 0]).is_err());
    // Legacy headers with one-, two- and four-octet lengths.
    let body = &p2[0].1;
    for (hdr, len) in [
        (0x98u8, vec![u8::try_from(body.len()).unwrap()]),
        (
            0x99,
            u16::try_from(body.len()).unwrap().to_be_bytes().to_vec(),
        ),
        (
            0x9a,
            u32::try_from(body.len()).unwrap().to_be_bytes().to_vec(),
        ),
    ] {
        let mut legacy = vec![hdr];
        legacy.extend_from_slice(&len);
        legacy.extend_from_slice(body);
        parse(&legacy).unwrap();
    }
    // Version 3 keys and a non-canonical MPI.
    let mut v3 = p2.clone();
    v3[0].1[0] = 3;
    assert_eq!(parse(&join(&v3)), Err(OpenPgpError::UnsupportedVersion));
    let mut mpi = p2.clone();
    // The point's bit count (0x0203 for 0x04 || x || y) claims one more
    // bit.
    let at = mpi[0]
        .1
        .windows(3)
        .position(|w| w == [0x02, 0x03, 0x04])
        .unwrap();
    mpi[0].1[at + 1] = 0x04;
    assert!(parse(&join(&mpi)).is_err());
    // RSA keys with a zero modulus or a zero exponent.
    for body in [
        &[4, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1][..],
        &[4, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0][..],
    ] {
        let mut packet = vec![0xc6, u8::try_from(body.len()).unwrap()];
        packet.extend_from_slice(body);
        assert!(matches!(parse(&packet), Err(OpenPgpError::Malformed(_))));
    }
    // Too large, too many packets.
    let mut big = p2.clone();
    big.push((60, vec![0; MAX_CERTIFICATE_LEN]));
    assert_eq!(parse(&join(&big)), Err(OpenPgpError::TooLarge));
    let mut many = p2.clone();
    many.extend((0..MAX_PACKETS).map(|_| (tag::MARKER, b"PGP".to_vec())));
    assert_eq!(parse(&join(&many)), Err(OpenPgpError::TooLarge));
}

#[test]
fn verification_budget() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let mut p2 = packets(&sample(&p, &s).build(&HASHES).unwrap());
    // Many copies of a damaged direct key signature exhaust the budget.
    let mut bad = p2[1].1.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    for _ in 0..MAX_SIGNATURE_VERIFICATIONS {
        p2.insert(1, (tag::SIGNATURE, bad.clone()));
    }
    let bytes = join(&p2);
    assert_eq!(
        validate(&bytes, key_ids(&bytes)[0], None).unwrap_err(),
        OpenPgpError::TooLarge
    );
}

/// A certificate at the size limit full of user IDs and damaged
/// certifications: validation stays within the budget and reports the
/// user IDs it could check, without copying the key and user ID per
/// signature.
#[test]
fn large_certificate_of_signatures() {
    let p = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let s = ecdsa_key(&rcgen::PKCS_ECDSA_P256_SHA256);
    let good = packets(&sample(&p, &s).build(&HASHES).unwrap());
    let uid_sig = good
        .iter()
        .position(|(t, _)| *t == tag::USER_ID)
        .map(|i| good[i + 1].1.clone())
        .unwrap();
    let mut damaged = uid_sig.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let mut p2 = good[..2].to_vec();
    let mut size = join(&good).len();
    while size + 1200 < MAX_CERTIFICATE_LEN && p2.len() + 12 < MAX_PACKETS {
        p2.push((tag::USER_ID, vec![b'u'; 1000]));
        for _ in 0..10 {
            p2.push((tag::SIGNATURE, damaged.clone()));
        }
        size = join(&p2).len();
    }
    p2.extend_from_slice(&good[2..]);
    let bytes = join(&p2);
    let peer = validate(&bytes, key_ids(&bytes)[1], None).unwrap();
    // The real user ID comes after the budget ran out.
    assert!(peer.user_ids().is_empty());
}

#[test]
fn identifiers_and_errors() {
    let fpr = Fingerprint::v4([0xab; 20]);
    assert_eq!(fpr.key_id(), KeyId([0xab; 8]));
    assert_eq!(
        alloc::format!("{fpr:?}"),
        alloc::format!("Fingerprint({})", "AB".repeat(20))
    );
    assert_eq!(
        alloc::format!("{:?}", KeyId([1; 8])),
        "KeyId(0101010101010101)"
    );
    assert_eq!(KeyId([1; 8]).as_ref(), &[1; 8]);
    let v6 = Fingerprint::v6([2; 32]);
    assert_eq!(v6.key_id(), KeyId([2; 8]));
    assert_eq!(Fingerprint::from_slice(&[0; 21]), None);
    assert!(alloc::format!("{:?}", HASHES).contains("OpenPgpHashes"));
    for (e, alert) in [
        (
            OpenPgpError::Malformed("x"),
            crate::AlertDescription::BadCertificate,
        ),
        (
            OpenPgpError::UnknownKeyId,
            crate::AlertDescription::UnsupportedCertificate,
        ),
        (
            OpenPgpError::Revoked,
            crate::AlertDescription::CertificateRevoked,
        ),
        (
            OpenPgpError::Expired,
            crate::AlertDescription::CertificateExpired,
        ),
    ] {
        assert!(!alloc::format!("{e}").is_empty());
        let Error::InvalidCertificate(c) = Error::from(e) else {
            panic!("{e:?}");
        };
        assert_eq!(crate::AlertDescription::from(c), alert);
    }
}
