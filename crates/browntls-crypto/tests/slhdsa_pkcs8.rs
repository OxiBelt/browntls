//! RFC 9909 encodings of SLH-DSA keys: `SubjectPublicKeyInfo` public keys
//! and PKCS #8 `OneAsymmetricKey` private keys. Covers the RFC 9909
//! Appendix C examples (byte-for-byte, and the self-signature of the
//! example certificate), round trips for all 24 OIDs and a negative DER
//! matrix.
#![allow(clippy::unwrap_used, clippy::panic, clippy::cast_possible_truncation)]

use browntls_crypto::Error;
use browntls_crypto::der::{Reader, tag};
use browntls_crypto::rand::OsRng;
use browntls_crypto::slhdsa::{Algorithm, ParameterSet, PreHash, SigningKey, VerifyingKey};

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/rfc9909/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).unwrap()
}

/// A DER TLV with a minimal definite length.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let n = value.len();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else {
        assert!(n < 0x1_0000);
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(value);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn alg_id(oid: &[u8]) -> Vec<u8> {
    tlv(0x30, &tlv(0x06, oid))
}

/// `OneAsymmetricKey` from its parts: version, algorithm TLV, `privateKey`
/// contents and any further TLVs.
fn pkcs8(version: u8, alg: &[u8], private_key: &[u8], tail: &[&[u8]]) -> Vec<u8> {
    let mut content = cat(&[&tlv(0x02, &[version]), alg, &tlv(0x04, private_key)]);
    for t in tail {
        content.extend_from_slice(t);
    }
    tlv(0x30, &content)
}

fn spki(alg: &[u8], bits: &[u8]) -> Vec<u8> {
    tlv(0x30, &cat(&[alg, &tlv(0x03, bits)]))
}

/// `publicKey [1] IMPLICIT BIT STRING` with zero unused bits.
fn public_key_field(pk: &[u8]) -> Vec<u8> {
    tlv(0x81, &cat(&[&[0], pk]))
}

/// `attributes [0] IMPLICIT` with one PKCS #9 `friendlyName`.
fn attributes() -> Vec<u8> {
    const FRIENDLY_NAME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14];
    let values = tlv(0x31, &tlv(0x1e, &[0, b'k']));
    tlv(
        0xa0,
        &tlv(0x30, &cat(&[&tlv(0x06, FRIENDLY_NAME), &values])),
    )
}

/// `id-slh-dsa-sha2-128s` (2.16.840.1.101.3.4.3.20).
const SHA2_128S: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14];

/// The full TLV of the next element of `r`, consuming it.
fn next_tlv<'a>(r: &mut Reader<'a>) -> &'a [u8] {
    let before = r.remaining();
    r.read_any().unwrap();
    &before[..before.len() - r.remaining().len()]
}

// ---------------------------------------------------------------------------
// RFC 9909 Appendix C.
// ---------------------------------------------------------------------------

const C1_KEY: &str = "2b8109ec777caa4e1f024ccfcf9497d991805092\
                      80f4256af2b07af80289b494";

/// `SK.seed || SK.prf` of the Appendix C.2 example key.
const C2_SECRET: &str = "a2263bca4586083652316004\
                         9523d621677fad90d51eb6067a327e0d1e64a501";

#[test]
fn rfc9909_public_key() {
    let der = data("slh-dsa-sha2-128s-public-key.der");
    let vk = VerifyingKey::from_spki_der(&der).unwrap();
    assert_eq!(vk.algorithm(), Algorithm::pure(ParameterSet::Sha2_128s));
    assert_eq!(hex::encode(vk.as_bytes()), C1_KEY);
    let mut out = [0u8; VerifyingKey::MAX_SPKI_LEN];
    let len = vk.to_spki_der(&mut out).unwrap();
    assert_eq!((len, vk.spki_len()), (50, 50));
    assert_eq!(&out[..len], der.as_slice());
}

#[test]
fn rfc9909_private_key() {
    let der = data("slh-dsa-sha2-128s-private-key.der");
    // The loader recomputes PK.root from SK.seed and PK.seed.
    let sk = SigningKey::from_pkcs8_der(&der).unwrap();
    assert_eq!(sk.algorithm(), Algorithm::pure(ParameterSet::Sha2_128s));
    let public = VerifyingKey::from_spki_der(&data("slh-dsa-sha2-128s-public-key.der")).unwrap();
    assert_eq!(sk.verifying_key(), &public);
    assert_eq!(hex::encode(sk.as_bytes()), format!("{C2_SECRET}{C1_KEY}"));
    let mut out = [0u8; SigningKey::MAX_PKCS8_LEN];
    let len = sk.to_pkcs8_der(&mut out).unwrap();
    assert_eq!((len, sk.pkcs8_len()), (84, 84));
    assert_eq!(&out[..len], der.as_slice());
    // The example key signs.
    let sig = sk.sign(b"RFC 9909", b"", &OsRng).unwrap();
    public.verify(b"RFC 9909", b"", &sig).unwrap();
}

/// The self-signed Appendix C.3 certificate: its `subjectPublicKeyInfo` is
/// the Appendix C.1 key, its signature algorithm `id-slh-dsa-sha2-128s`
/// without parameters, and its signature verifies (pure SLH-DSA, empty
/// context) over the DER `tbsCertificate`.
#[test]
fn rfc9909_certificate() {
    let cert = data("slh-dsa-sha2-128s-certificate.der");
    let mut outer = Reader::new(&cert);
    let mut c = outer.read_sequence().unwrap();
    outer.finish().unwrap();
    let tbs = next_tlv(&mut c);
    let sig_alg = next_tlv(&mut c);
    let sig = c.read_bit_string_octets().unwrap();
    c.finish().unwrap();
    assert_eq!(sig_alg, alg_id(&SHA2_128S).as_slice());
    assert_eq!(sig.len(), ParameterSet::Sha2_128s.signature_len());

    // tbsCertificate: version, serial, signature, issuer, validity,
    // subject, subjectPublicKeyInfo, extensions.
    let mut t = Reader::new(tbs).read_sequence().unwrap();
    t.read_optional(tag::context_constructed(0))
        .unwrap()
        .unwrap();
    for _ in 0..5 {
        t.read_any().unwrap();
    }
    let spki_der = next_tlv(&mut t);
    assert_eq!(
        spki_der,
        data("slh-dsa-sha2-128s-public-key.der").as_slice()
    );

    let vk = VerifyingKey::from_spki_der(spki_der).unwrap();
    vk.verify(tbs, b"", sig).unwrap();
    let mut bad = tbs.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(vk.verify(&bad, b"", sig), Err(Error::InvalidSignature));
    // The same key as HashSLH-DSA does not accept the pure signature.
    let hash =
        VerifyingKey::from_bytes(Algorithm::hash(ParameterSet::Sha2_128s), vk.as_bytes()).unwrap();
    assert_eq!(hash.verify(tbs, b"", sig), Err(Error::InvalidSignature));
}

// ---------------------------------------------------------------------------
// All 24 OIDs.
// ---------------------------------------------------------------------------

fn all_algorithms() -> Vec<Algorithm> {
    ParameterSet::ALL
        .into_iter()
        .map(Algorithm::pure)
        .chain(ParameterSet::ALL.into_iter().map(Algorithm::hash))
        .collect()
}

#[test]
fn oids() {
    let algs = all_algorithms();
    for (i, alg) in algs.iter().enumerate() {
        let oid = alg.oid().unwrap();
        let last = if i < 12 { 20 + i } else { 35 + i - 12 };
        assert_eq!(oid, [&SHA2_128S[..8], &[last as u8]].concat());
        assert_eq!(Algorithm::from_oid(oid), Some(*alg));
    }
    for last in [19u8, 32, 33, 34, 47] {
        assert_eq!(
            Algorithm::from_oid(&[&SHA2_128S[..8], &[last]].concat()),
            None
        );
    }
    assert_eq!(Algorithm::from_oid(&SHA2_128S[..8]), None);
    assert_eq!(Algorithm::from_oid(&[]), None);
    // HashSLH-DSA with a function RFC 9909 does not assign has no OID.
    let other = Algorithm::hash_with(ParameterSet::Sha2_128f, PreHash::Sha512);
    assert_eq!(other.oid(), None);
    assert_eq!(
        Algorithm::hash_with(ParameterSet::Sha2_128f, PreHash::Sha256),
        Algorithm::hash(ParameterSet::Sha2_128f)
    );
}

#[test]
fn round_trips_for_every_oid() {
    for alg in all_algorithms() {
        let set = alg.parameter_set();
        let name = format!("{} {:?}", set.name(), alg.pre_hash());
        let sk = SigningKey::generate(alg, &OsRng).unwrap();
        let mut out = [0u8; SigningKey::MAX_PKCS8_LEN];
        let len = sk.to_pkcs8_der(&mut out).unwrap();
        assert_eq!(len, sk.pkcs8_len());
        let der = &out[..len];
        assert_eq!(
            der,
            pkcs8(0, &alg_id(alg.oid().unwrap()), sk.as_bytes(), &[]).as_slice(),
            "{name}"
        );
        let loaded = SigningKey::from_pkcs8_der(der).unwrap();
        assert_eq!(loaded.algorithm(), alg, "{name}");
        assert_eq!(loaded.as_bytes(), sk.as_bytes(), "{name}");

        let vk = sk.verifying_key();
        let mut spki_out = [0u8; VerifyingKey::MAX_SPKI_LEN];
        let len = vk.to_spki_der(&mut spki_out).unwrap();
        assert_eq!(len, vk.spki_len());
        let expected = spki(&alg_id(alg.oid().unwrap()), &cat(&[&[0], vk.as_bytes()]));
        assert_eq!(&spki_out[..len], expected.as_slice(), "{name}");
        assert_eq!(&VerifyingKey::from_spki_der(&spki_out[..len]).unwrap(), vk);

        // Version 2 with the matching public key, and with attributes.
        let alg_tlv = alg_id(alg.oid().unwrap());
        let pk_field = public_key_field(vk.as_bytes());
        for tail in [vec![&pk_field[..]], vec![&attributes()[..], &pk_field[..]]] {
            let v2 = pkcs8(1, &alg_tlv, sk.as_bytes(), &tail);
            assert_eq!(
                SigningKey::from_pkcs8_der(&v2).unwrap().as_bytes(),
                sk.as_bytes()
            );
        }
        let v1_attrs = pkcs8(0, &alg_tlv, sk.as_bytes(), &[&attributes()]);
        SigningKey::from_pkcs8_der(&v1_attrs).unwrap();

        // A key under the other OID of the same set is another algorithm.
        let other = if alg.pre_hash().is_some() {
            Algorithm::pure(set)
        } else {
            Algorithm::hash(set)
        };
        let swapped = pkcs8(0, &alg_id(other.oid().unwrap()), sk.as_bytes(), &[]);
        assert_eq!(
            SigningKey::from_pkcs8_der(&swapped).unwrap().algorithm(),
            other
        );
    }
}

#[test]
fn encoders_check_buffers_and_oids() {
    let alg = Algorithm::pure(ParameterSet::Shake256f);
    let sk = SigningKey::from_seeds(alg, &[1; 32], &[2; 32], &[3; 32]).unwrap();
    let mut out = [0xeeu8; SigningKey::MAX_PKCS8_LEN];
    assert_eq!(sk.pkcs8_len(), 150);
    assert_eq!(sk.to_pkcs8_der(&mut out[..149]), Err(Error::InvalidLength));
    assert!(out.iter().all(|&b| b == 0xee));
    let vk = sk.verifying_key();
    assert_eq!(vk.spki_len(), 82);
    let mut out = [0xeeu8; VerifyingKey::MAX_SPKI_LEN];
    assert_eq!(vk.to_spki_der(&mut out[..81]), Err(Error::InvalidLength));
    assert!(out.iter().all(|&b| b == 0xee));
    // No OID for a pre-hash function RFC 9909 does not assign.
    let other = Algorithm::hash_with(ParameterSet::Shake256f, PreHash::Sha3_512);
    let sk = SigningKey::from_seeds(other, &[1; 32], &[2; 32], &[3; 32]).unwrap();
    let mut out = [0u8; SigningKey::MAX_PKCS8_LEN];
    assert_eq!(sk.to_pkcs8_der(&mut out), Err(Error::Unsupported));
    let mut out = [0u8; VerifyingKey::MAX_SPKI_LEN];
    assert_eq!(
        sk.verifying_key().to_spki_der(&mut out),
        Err(Error::Unsupported)
    );
}

// ---------------------------------------------------------------------------
// Negative DER matrix.
// ---------------------------------------------------------------------------

#[test]
fn malformed_private_keys_are_rejected() {
    use Error::{InvalidEncoding as Enc, InvalidKey as Key};
    let der = data("slh-dsa-sha2-128s-private-key.der");
    let sk = SigningKey::from_pkcs8_der(&der).unwrap();
    let raw = sk.as_bytes().to_vec();
    let pk = sk.verifying_key().as_bytes().to_vec();
    let alg = alg_id(&SHA2_128S);
    let null_params = tlv(0x30, &cat(&[&tlv(0x06, &SHA2_128S), &[0x05, 0x00]]));
    let ml_dsa_44 = alg_id(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]);
    let mut bad_root = raw.clone();
    bad_root[63] ^= 1;
    let mut other_pk = pk.clone();
    other_pk[31] ^= 1;
    let mut trailing = der.clone();
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>, Error)> = vec![
        ("NULL parameters", pkcs8(0, &null_params, &raw, &[]), Key),
        ("ML-DSA-44 OID", pkcs8(0, &ml_dsa_44, &raw, &[]), Key),
        ("short key", pkcs8(0, &alg, &raw[..63], &[]), Key),
        (
            "long key",
            pkcs8(0, &alg, &[&raw[..], &[0]].concat(), &[]),
            Key,
        ),
        (
            "n = 32 key under 128s",
            pkcs8(0, &alg, &[&raw[..], &raw[..]].concat(), &[]),
            Key,
        ),
        ("wrong PK.root", pkcs8(0, &alg, &bad_root, &[]), Key),
        (
            "mismatched publicKey",
            pkcs8(1, &alg, &raw, &[&public_key_field(&other_pk)]),
            Key,
        ),
        (
            "publicKey with version 0",
            pkcs8(0, &alg, &raw, &[&public_key_field(&pk)]),
            Enc,
        ),
        (
            "publicKey with unused bits",
            pkcs8(1, &alg, &raw, &[&tlv(0x81, &cat(&[&[1], &pk]))]),
            Enc,
        ),
        ("version 2", pkcs8(2, &alg, &raw, &[]), Enc),
        (
            "privateKey wrapped in an OCTET STRING",
            pkcs8(0, &alg, &tlv(0x04, &raw), &[]),
            Key,
        ),
        (
            "malformed attributes",
            pkcs8(0, &alg, &raw, &[&tlv(0xa0, &[0x30, 0x00])]),
            Enc,
        ),
        ("trailing data", trailing, Enc),
        ("empty", vec![], Enc),
        ("truncated", der[..der.len() - 1].to_vec(), Enc),
    ];
    for (name, input, err) in cases {
        assert_eq!(
            SigningKey::from_pkcs8_der(&input).unwrap_err(),
            err,
            "{name}"
        );
    }
}

#[test]
fn malformed_public_keys_are_rejected() {
    use Error::{InvalidEncoding as Enc, InvalidKey as Key};
    let der = data("slh-dsa-sha2-128s-public-key.der");
    let pk = VerifyingKey::from_spki_der(&der)
        .unwrap()
        .as_bytes()
        .to_vec();
    let alg = alg_id(&SHA2_128S);
    let bits = cat(&[&[0], &pk]);
    let null_params = tlv(0x30, &cat(&[&tlv(0x06, &SHA2_128S), &[0x05, 0x00]]));
    let mut trailing = der.clone();
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>, Error)> = vec![
        ("NULL parameters", spki(&null_params, &bits), Key),
        (
            "unknown OID",
            spki(
                &alg_id(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x20]),
                &bits,
            ),
            Key,
        ),
        ("short key", spki(&alg, &bits[..32]), Key),
        ("long key", spki(&alg, &cat(&[&bits, &[0]])), Key),
        ("unused bits", spki(&alg, &cat(&[&[1], &pk])), Enc),
        (
            "OCTET STRING key",
            tlv(0x30, &cat(&[&alg, &tlv(0x04, &pk)])),
            Enc,
        ),
        ("trailing data", trailing, Enc),
        ("empty", vec![], Enc),
    ];
    for (name, input, err) in cases {
        assert_eq!(
            VerifyingKey::from_spki_der(&input).unwrap_err(),
            err,
            "{name}"
        );
    }
}
