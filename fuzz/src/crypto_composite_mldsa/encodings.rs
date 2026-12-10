//! The RFC 10073 §5 encodings: PKCS #8, `SubjectPublicKeyInfo`, and the
//! Appendix E certificates.

use browntls_crypto::Error;
use browntls_crypto::composite_mldsa::{Algorithm, SigningKey, VerifyingKey};
use browntls_crypto::der::Reader;

use super::keys::tlv;
use super::{algorithm, flip_one, index, mutate, vectors};
use crate::input::Input;

/// `AlgorithmIdentifier` with the OID of `alg` (its last arc replaced by
/// `arc`, if given) and `params` after it.
fn alg_id(alg: Algorithm, arc: Option<u8>, params: &[u8]) -> Vec<u8> {
    let mut oid = alg.oid().to_vec();
    if let Some(arc) = arc {
        oid[7] = arc;
    }
    tlv(0x30, &[tlv(0x06, &oid), params.to_vec()].concat())
}

/// The algorithm and outcome a built PKCS #8 input must load with.
type Expected = (Algorithm, Result<(), Error>);

/// The `OP_PKCS8` operation: fuzzed DER, an Appendix E `sk_pkcs8` with
/// mutations, or one built from the vector with a fault: 0 none, 1 version
/// 2 with the public key, 2 version 2 with a wrong public key, 3 NULL
/// parameters, 4 version 1 with a public key, 5 an attribute.
pub(super) fn pkcs8_op(input: &mut Input<'_>) {
    let source = input.choose(3);
    let (der, expected): (Vec<u8>, Option<Expected>) = match source {
        0 => (input.field().to_vec(), None),
        1 => {
            let alg = algorithm(input);
            let case = &vectors()[index(alg)];
            let mut der = case.sk_pkcs8.clone();
            mutate(input, &mut der);
            let untouched = der == case.sk_pkcs8;
            (der, untouched.then_some((alg, Ok(()))))
        }
        _ => {
            let alg = algorithm(input);
            let case = &vectors()[index(alg)];
            let fault = input.choose(6);
            let mut pk = case.pk.clone();
            if fault == 2 {
                pk[0] ^= 1;
            }
            let public = tlv(0x81, &[&[0u8][..], &pk].concat());
            let attribute = tlv(
                0xa0,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x2a, 0x03]), tlv(0x31, &tlv(0x04, b"x"))].concat(),
                ),
            );
            let version = u8::from(matches!(fault, 1 | 2));
            let params: &[u8] = if fault == 3 { &[0x05, 0x00] } else { &[] };
            let rest: &[u8] = match fault {
                1 | 2 | 4 => &public,
                5 => &attribute,
                _ => &[],
            };
            let der = tlv(
                0x30,
                &[
                    &[0x02, 0x01, version][..],
                    &alg_id(alg, None, params),
                    &tlv(0x04, &case.sk),
                    rest,
                ]
                .concat(),
            );
            let result = match fault {
                2 | 3 => Err(Error::InvalidKey),
                4 => Err(Error::InvalidEncoding),
                _ => Ok(()),
            };
            (der, Some((alg, result)))
        }
    };
    match SigningKey::from_pkcs8_der(&der) {
        Ok(key) => {
            let alg = key.algorithm();
            let p8 = key.to_pkcs8_der().unwrap();
            let back = SigningKey::from_pkcs8_der(&p8).unwrap();
            assert_eq!(back.verifying_key(), key.verifying_key());
            assert_eq!(
                back.to_bytes().unwrap().as_slice(),
                key.to_bytes().unwrap().as_slice()
            );
            if let Some((expected, result)) = expected {
                assert_eq!((alg, Ok(())), (expected, result));
                let case = &vectors()[index(alg)];
                assert_eq!(key.verifying_key().as_bytes(), case.pk.as_slice());
                assert_eq!(p8.as_slice(), case.sk_pkcs8.as_slice());
            }
        }
        Err(e) => {
            assert!(
                matches!(e, Error::InvalidEncoding | Error::InvalidKey),
                "{e:?}"
            );
            if let Some((_, result)) = expected {
                assert_eq!(result, Err(e));
            }
        }
    }
}

/// The `OP_SPKI` operation: fuzzed DER, or the `SubjectPublicKeyInfo` of an
/// Appendix E key built with a fault (0 none, 1 NULL parameters, 2 an
/// unused bit, 3 an OID outside the range, 4 trailing data), then
/// mutated.
pub(super) fn spki_op(input: &mut Input<'_>) {
    let (der, expected) = if input.bool() {
        let alg = algorithm(input);
        let case = &vectors()[index(alg)];
        let fault = input.choose(5);
        let params: &[u8] = if fault == 1 { &[0x05, 0x00] } else { &[] };
        let unused = u8::from(fault == 2);
        let arc = (fault == 3).then_some(36);
        let mut der = tlv(
            0x30,
            &[
                alg_id(alg, arc, params),
                tlv(0x03, &[&[unused][..], &case.pk].concat()),
            ]
            .concat(),
        );
        if fault == 4 {
            der.push(0);
        }
        let built = der.clone();
        mutate(input, &mut der);
        let result = match fault {
            0 => Ok(alg),
            1 | 3 => Err(Error::InvalidKey),
            _ => Err(Error::InvalidEncoding),
        };
        let untouched = der == built;
        (der, untouched.then_some(result))
    } else {
        (input.field().to_vec(), None)
    };
    match VerifyingKey::from_spki_der(&der) {
        Ok(vk) => {
            assert_eq!(vk.to_spki_der().unwrap(), der);
            let alg = vk.algorithm();
            assert_eq!(VerifyingKey::from_bytes(alg, vk.as_bytes()).unwrap(), vk);
            if let Some(result) = expected {
                assert_eq!(result, Ok(alg));
            }
        }
        Err(e) => {
            assert!(
                matches!(e, Error::InvalidEncoding | Error::InvalidKey),
                "{e:?}"
            );
            if let Some(result) = expected {
                assert_eq!(result, Err(e));
            }
        }
    }
}

/// Splits a certificate into its DER `tbsCertificate`, the DER
/// `subjectPublicKeyInfo` and the signature octets.
fn split_certificate(der: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let raw = |r: &mut Reader<'_>| {
        let before = r.remaining();
        r.read_any().expect("a well-formed certificate");
        before.len() - r.remaining().len()
    };
    let mut cert = Reader::new(der).read_sequence().expect("a certificate");
    let all = cert.remaining();
    let tbs = &all[..raw(&mut cert)];
    cert.read_sequence().expect("signatureAlgorithm");
    let sig = cert.read_bit_string_octets().expect("signatureValue");
    let mut t = Reader::new(tbs).read_sequence().expect("tbsCertificate");
    for _ in 0..6 {
        raw(&mut t); // version, serialNumber, signature, issuer, validity, subject
    }
    let rest = t.remaining();
    let spki = &rest[..raw(&mut t)];
    (tbs, spki, sig)
}

/// The `OP_CERT` operation: an Appendix E certificate's public key is ours
/// and its self-signature verifies, and fails with fuzzed flips in the
/// signed part or the signature.
pub(super) fn cert_op(input: &mut Input<'_>) {
    let alg = algorithm(input);
    let case = &vectors()[index(alg)];
    let (tbs, spki, sig) = split_certificate(&case.x5c);
    let vk = VerifyingKey::from_spki_der(spki).unwrap();
    assert_eq!(vk.as_bytes(), case.pk.as_slice());
    let (mut tbs2, mut sig2) = (tbs.to_vec(), sig.to_vec());
    for _ in 0..input.choose(3) {
        if input.bool() {
            flip_one(input, &mut tbs2);
        } else {
            flip_one(input, &mut sig2);
        }
    }
    // Two flips of one byte may cancel out: compare with the originals.
    let unchanged = tbs2 == tbs && sig2 == sig;
    assert_eq!(
        vk.verify(&tbs2, b"", &sig2).is_ok(),
        unchanged,
        "{}",
        alg.name()
    );
}
