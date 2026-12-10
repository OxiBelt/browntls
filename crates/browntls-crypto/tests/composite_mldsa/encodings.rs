//! `SubjectPublicKeyInfo` and PKCS #8 encodings (RFC 10073 §5).

use browntls_crypto::Error;
use browntls_crypto::composite_mldsa::{Algorithm, SigningKey, VerifyingKey};

use crate::{parse_certificate, vector_key, vectors};

/// DER TLV with a definite length (test helper).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn alg_id(alg: Algorithm, params: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(0x06, alg.oid()), params.to_vec()].concat())
}

fn spki(alg: Algorithm, params: &[u8], bits: &[u8]) -> Vec<u8> {
    tlv(0x30, &[alg_id(alg, params), tlv(0x03, bits)].concat())
}

#[test]
fn spki_encoding() {
    let v = vectors();
    for alg in Algorithm::ALL {
        let c = v.case(alg);
        let vk = VerifyingKey::from_bytes(alg, &c.pk).unwrap();
        let der = vk.to_spki_der().unwrap();
        let bits = [&[0u8][..], &c.pk].concat();
        assert_eq!(der, spki(alg, &[], &bits));
        assert_eq!(parse_certificate(&c.x5c).spki, der.as_slice());
        assert_eq!(VerifyingKey::from_spki_der(&der).unwrap(), vk);

        // NULL parameters, unused bits, trailing data, another OID.
        assert_eq!(
            VerifyingKey::from_spki_der(&spki(alg, &[0x05, 0x00], &bits)).unwrap_err(),
            Error::InvalidKey
        );
        let unused = [&[1u8][..], &c.pk].concat();
        assert_eq!(
            VerifyingKey::from_spki_der(&spki(alg, &[], &unused)).unwrap_err(),
            Error::InvalidEncoding
        );
        assert!(VerifyingKey::from_spki_der(&[der.as_slice(), &[0]].concat()).is_err());
        let other = Algorithm::ALL[(alg as usize + 9) % 18];
        assert!(VerifyingKey::from_spki_der(&spki(other, &[], &bits)).is_err());
        let mut unknown = der.clone();
        let pos = der.windows(8).position(|w| w == alg.oid()).unwrap() + 7;
        unknown[pos] = 36;
        assert_eq!(
            VerifyingKey::from_spki_der(&unknown).unwrap_err(),
            Error::InvalidKey
        );
        // A truncated SubjectPublicKeyInfo is refused.
        assert!(VerifyingKey::from_spki_der(&der[..der.len() - 1]).is_err());
    }
}

#[test]
fn pkcs8_encoding() {
    let v = vectors();
    for alg in [
        Algorithm::MlDsa44Rsa2048PssSha256,
        Algorithm::MlDsa44Ed25519Sha512,
        Algorithm::MlDsa65EcdsaBrainpoolP256r1Sha512,
        Algorithm::MlDsa87Ed448Shake256,
        Algorithm::MlDsa87EcdsaP521Sha512,
    ] {
        let c = v.case(alg);
        let sk = &c.sk;
        let key = vector_key(alg);
        let octets = tlv(0x04, sk);
        let pk_bits = tlv(0x81, &[&[0u8][..], &c.pk].concat());
        let p8 = |version: u8, params: &[u8], rest: &[&[u8]]| {
            tlv(
                0x30,
                &[
                    &[0x02, 0x01, version][..],
                    &alg_id(alg, params),
                    &octets,
                    &rest.concat(),
                ]
                .concat(),
            )
        };
        assert_eq!(p8(0, &[], &[]), c.sk_pkcs8);
        let ok = |der: &[u8]| {
            let k = SigningKey::from_pkcs8_der(der).unwrap();
            assert_eq!(k.verifying_key(), key.verifying_key());
        };
        // Version 2 with a matching public key, attributes in either
        // version.
        ok(&p8(1, &[], &[&pk_bits]));
        let attr = tlv(
            0xa0,
            &tlv(
                0x30,
                &[tlv(0x06, &[0x2a, 0x03]), tlv(0x31, &tlv(0x04, b"x"))].concat(),
            ),
        );
        ok(&p8(0, &[], &[&attr]));
        ok(&p8(1, &[], &[&attr, &pk_bits]));

        let err = |der: &[u8]| SigningKey::from_pkcs8_der(der).unwrap_err();
        // Public key with version 1 (encoded 0), with unused bits, wrong.
        assert_eq!(err(&p8(0, &[], &[&pk_bits])), Error::InvalidEncoding);
        let unused = tlv(0x81, &[&[1u8][..], &c.pk].concat());
        assert_eq!(err(&p8(1, &[], &[&unused])), Error::InvalidEncoding);
        let mut wrong = c.pk.clone();
        wrong[0] ^= 1;
        let wrong_bits = tlv(0x81, &[&[0u8][..], &wrong].concat());
        assert_eq!(err(&p8(1, &[], &[&wrong_bits])), Error::InvalidKey);
        // Version 2 (encoded), parameters, attributes after the public key,
        // malformed attributes, trailing data.
        assert_eq!(err(&p8(2, &[], &[])), Error::InvalidEncoding);
        assert_eq!(err(&p8(0, &[0x05, 0x00], &[])), Error::InvalidKey);
        assert!(SigningKey::from_pkcs8_der(&p8(1, &[], &[&pk_bits, &attr])).is_err());
        let empty_set = tlv(
            0xa0,
            &tlv(0x30, &[tlv(0x06, &[0x2a, 0x03]), tlv(0x31, &[])].concat()),
        );
        assert_eq!(err(&p8(0, &[], &[&empty_set])), Error::InvalidEncoding);
        assert!(SigningKey::from_pkcs8_der(&[c.sk_pkcs8.as_slice(), &[0]].concat()).is_err());
        // The private key of another algorithm under this OID.
        let other = if alg == Algorithm::MlDsa44Ed25519Sha512 {
            Algorithm::MlDsa65Ed25519Sha512
        } else {
            Algorithm::MlDsa44Ed25519Sha512
        };
        let mut swapped = c.sk_pkcs8.clone();
        let pos = swapped.windows(8).position(|w| w == alg.oid()).unwrap() + 7;
        swapped[pos] = other.oid()[7];
        if other == Algorithm::MlDsa65Ed25519Sha512 {
            // Same component types: a valid key of the other algorithm.
            let k = SigningKey::from_pkcs8_der(&swapped).unwrap();
            assert_eq!(k.algorithm(), other);
        } else {
            assert_eq!(err(&swapped), Error::InvalidKey);
        }
    }
}
