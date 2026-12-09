//! The RFC 9909 encodings: PKCS #8 `OneAsymmetricKey` (§7) and
//! `SubjectPublicKeyInfo` (§5) against the harness's own DER, and the
//! Appendix C examples.

use browntls_crypto::Error;
use browntls_crypto::slhdsa::{Algorithm, ParameterSet, SigningKey, VerifyingKey};

use super::{C1_PUBLIC, C2_PRIVATE, C3_CERT, FAST, TABLE, exact, flip, index, mutate, oracle};
use crate::input::Input;

// ---------------------------------------------------------------------------
// The harness's DER
// ---------------------------------------------------------------------------

/// A DER TLV with a minimal definite length.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(contents);
    out
}

/// The DER contents of the RFC 9909 OID with index `j`: `id-slh-dsa-*`
/// (`2.16.840.1.101.3.4.3.20` to `.31`) for `j < 12`, and
/// `id-hash-slh-dsa-*` (`.35` to `.46`) for `12 <= j < 24`, each in
/// [`ParameterSet::ALL`] order.
fn oid(j: usize) -> [u8; 9] {
    let last = if j < 12 { 20 + j } else { 35 + j - 12 };
    let last = u8::try_from(last).expect("an index below 24");
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]
}

/// The algorithm of OID index `j` (see [`oid`]).
fn oid_algorithm(j: usize) -> Algorithm {
    let set = ParameterSet::ALL[j % 12];
    if j < 12 {
        Algorithm::pure(set)
    } else {
        Algorithm::hash(set)
    }
}

/// The OID index of `alg`, if RFC 9909 assigns it one (HashSLH-DSA only
/// with the pre-hash function of the harness's table).
fn oid_index(alg: Algorithm) -> Option<usize> {
    let i = index(alg.parameter_set());
    match alg.pre_hash() {
        None => Some(i),
        Some(ph) if ph == TABLE[i].3 => Some(12 + i),
        Some(_) => None,
    }
}

/// `AlgorithmIdentifier { oid, params }` (`params` already encoded).
fn algorithm_id(oid: &[u8], params: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&tlv(0x06, oid)[..], params].concat())
}

/// A `OneAsymmetricKey` from its parts (`alg` and `extra` already encoded).
fn one_asymmetric_key(version: u8, alg: &[u8], private_key: &[u8], extra: &[u8]) -> Vec<u8> {
    let contents = [
        &tlv(0x02, &[version])[..],
        alg,
        &tlv(0x04, private_key),
        extra,
    ]
    .concat();
    tlv(0x30, &contents)
}

/// A `SubjectPublicKeyInfo` from its parts.
fn spki(alg: &[u8], unused_bits: u8, pk: &[u8]) -> Vec<u8> {
    let bits = [&[unused_bits][..], pk].concat();
    tlv(0x30, &[alg, &tlv(0x03, &bits)].concat())
}

/// A TLV split off its input: the tag, the whole TLV, its contents and the
/// rest of the input.
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Splits one TLV off `data` (lengths of up to four octets).
fn read_tlv(data: &[u8]) -> Option<Tlv<'_>> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0, |acc, &b| acc << 8 | usize::from(b));
        (len, &rest[n..])
    };
    let header = data.len() - rest.len();
    (rest.len() >= len).then(|| (tag, &data[..header + len], &rest[..len], &rest[len..]))
}

// ---------------------------------------------------------------------------
// Invariants of accepted keys
// ---------------------------------------------------------------------------

/// What every public key must satisfy, however it was loaded: its
/// algorithm has an RFC 9909 OID, `to_spki_der` writes the harness's
/// encoding (which parses back to the key) and refuses a buffer one byte
/// short without touching it.
fn check_verifying_key(vk: &VerifyingKey) {
    let alg = vk.algorithm();
    let j = oid_index(alg).expect("a decoded key has an RFC 9909 OID");
    let oid = oid(j);
    assert_eq!(alg.oid(), Some(&oid[..]));
    assert_eq!(Algorithm::from_oid(&oid), Some(alg));
    let expected = spki(&algorithm_id(&oid, &[]), 0, vk.as_bytes());
    let mut out = [0u8; VerifyingKey::MAX_SPKI_LEN];
    let len = vk.to_spki_der(&mut out).expect("encodes");
    assert_eq!((len, vk.spki_len()), (expected.len(), expected.len()));
    assert_eq!(&out[..len], &expected[..]);
    assert_eq!(VerifyingKey::from_spki_der(&expected).as_ref(), Ok(vk));
    let mut short = vec![0xa5; len - 1];
    assert_eq!(vk.to_spki_der(&mut short), Err(Error::InvalidLength));
    assert!(short.iter().all(|&b| b == 0xa5));
}

/// What every private key must satisfy, however it was loaded: it is the
/// oracle's key for its seeds (so `PK.root` was checked), `to_pkcs8_der`
/// writes the harness's `version` 0 encoding, which parses back to the
/// same key, and refuses a buffer one byte short without touching it; its
/// public key satisfies [`check_verifying_key`].
fn check_signing_key(key: &SigningKey) {
    let alg = key.algorithm();
    let set = alg.parameter_set();
    let n = set.n();
    let bytes = key.as_bytes();
    assert_eq!(bytes.len(), 4 * n);
    assert_eq!(
        oracle::keygen(set, &bytes[..n], &bytes[n..2 * n], &bytes[2 * n..3 * n]),
        bytes
    );
    let j = oid_index(alg).expect("a decoded key has an RFC 9909 OID");
    let expected = one_asymmetric_key(0, &algorithm_id(&oid(j), &[]), bytes, &[]);
    let mut out = [0u8; SigningKey::MAX_PKCS8_LEN];
    let len = key.to_pkcs8_der(&mut out).expect("encodes");
    assert_eq!((len, key.pkcs8_len()), (expected.len(), expected.len()));
    assert_eq!(&out[..len], &expected[..]);
    let reloaded = SigningKey::from_pkcs8_der(&expected).expect("parses back");
    assert_eq!(reloaded.as_bytes(), bytes);
    assert_eq!(reloaded.algorithm(), alg);
    let mut short = vec![0xa5; len - 1];
    assert_eq!(key.to_pkcs8_der(&mut short), Err(Error::InvalidLength));
    assert!(short.iter().all(|&b| b == 0xa5));
    check_verifying_key(key.verifying_key());
}

/// Both decoders on one input: at most one accepts, errors are of the
/// documented kinds, and accepted keys satisfy the invariants. An accepted
/// SPKI is its own re-encoding; an accepted private key of exactly the
/// encoded length (no attributes, no `publicKey`) is too, with `version`
/// set to 0.
fn decode_both(der: &[u8]) -> (Option<SigningKey>, Option<VerifyingKey>) {
    let private = SigningKey::from_pkcs8_der(der);
    let public = VerifyingKey::from_spki_der(der);
    assert!(private.is_err() || public.is_err(), "both decoders accept");
    for e in [private.as_ref().err(), public.as_ref().err()]
        .into_iter()
        .flatten()
    {
        assert!(
            matches!(e, Error::InvalidEncoding | Error::InvalidKey),
            "{e:?}"
        );
    }
    if let Ok(key) = &private {
        check_signing_key(key);
        if der.len() == key.pkcs8_len() {
            let mut out = [0u8; SigningKey::MAX_PKCS8_LEN];
            let len = key.to_pkcs8_der(&mut out).expect("encodes");
            // Strict DER: the outer length has one or two octets, then
            // the INTEGER header.
            let at = if der[1] < 0x80 { 4 } else { 5 };
            let mut expected = der.to_vec();
            expected[at] = 0;
            assert_eq!(&out[..len], &expected[..]);
        }
    }
    if let Ok(vk) = &public {
        check_verifying_key(vk);
        let mut out = [0u8; VerifyingKey::MAX_SPKI_LEN];
        let len = vk.to_spki_der(&mut out).expect("encodes");
        assert_eq!(&out[..len], der);
    }
    (private.ok(), public.ok())
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Both decoders on fuzzed DER or a mutated Appendix C example.
pub(super) fn pkcs8_op(input: &mut Input<'_>) {
    let mut der = match input.choose(4) {
        0 => input.field().to_vec(),
        1 => C1_PUBLIC.to_vec(),
        2 => C2_PRIVATE.to_vec(),
        _ => C3_CERT.to_vec(),
    };
    mutate(input, &mut der);
    let (private, public) = decode_both(&der);
    if der == C2_PRIVATE {
        let key = private.expect("the Appendix C.2 key loads");
        assert_eq!(key.algorithm(), Algorithm::pure(ParameterSet::Sha2_128s));
        let mut out = [0u8; VerifyingKey::MAX_SPKI_LEN];
        let len = key.verifying_key().to_spki_der(&mut out).expect("encodes");
        assert_eq!(&out[..len], C1_PUBLIC, "the Appendix C.1 public key");
    }
    if der == C1_PUBLIC {
        assert!(public.is_some(), "the Appendix C.1 key loads");
    }
}

/// A `OneAsymmetricKey` built from fuzzed choices against a model of the
/// documented rules, in the order they apply.
pub(super) fn build_op(input: &mut Input<'_>) {
    let set = FAST[input.choose(FAST.len())];
    let i = index(set);
    let own = if input.bool() { 12 + i } else { i };
    let n = set.n();
    let seeds = exact(input, 3 * n);
    let genuine = oracle::keygen(set, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..]);

    let version = u8::try_from(input.choose(3)).unwrap_or(0);
    let alg_mode = input.choose(4);
    let other = if alg_mode == 2 { input.choose(24) } else { own };
    let attr_mode = input.choose(3);
    let pk_mode = input.choose(4);
    let pk_byte = if pk_mode >= 2 { input.byte() } else { 0 };
    let truncate = input.bool();
    let mut private_key = genuine.clone();
    flip(input, &mut private_key);
    let only_prf = private_key[..n] == genuine[..n] && private_key[2 * n..] == genuine[2 * n..];
    if truncate {
        private_key.pop();
    }

    let alg = match alg_mode {
        1 => algorithm_id(&oid(own), &[0x05, 0x00]),
        // ML-DSA-44, an OID of the same arc that is not SLH-DSA
        3 => algorithm_id(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11], &[]),
        _ => algorithm_id(&oid(other), &[]),
    };
    let mut extra = Vec::new();
    match attr_mode {
        1 => {
            let value = tlv(0x0c, b"attribute");
            let attribute = tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x31, &value)].concat(),
            );
            extra.extend(tlv(0xa0, &attribute));
        }
        // an attribute with an empty SET of values
        2 => extra.extend(tlv(
            0xa0,
            &tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x31, &[])].concat(),
            ),
        )),
        _ => {}
    }
    let mut pk = genuine[2 * n..].to_vec();
    let mut unused = 0;
    match pk_mode {
        2 => {
            let at = usize::from(pk_byte) % pk.len();
            pk[at] ^= 1;
        }
        3 => unused = 1 + pk_byte % 7,
        _ => {}
    }
    if pk_mode != 0 {
        extra.extend(tlv(0x81, &[&[unused][..], &pk].concat()));
    }
    let der = one_asymmetric_key(version, &alg, &private_key, &extra);

    let other_set = ParameterSet::ALL[other % 12];
    let expected = if version > 1 {
        Err(Error::InvalidEncoding)
    } else if alg_mode == 1 || alg_mode == 3 {
        Err(Error::InvalidKey)
    } else if attr_mode == 2 || (pk_mode != 0 && version == 0) || pk_mode == 3 {
        Err(Error::InvalidEncoding)
    } else if truncate || other_set != set || !only_prf || pk_mode == 2 {
        // The wrong length, another set's (or a wrong) `PK.root`, then a
        // `publicKey` that is not the key's.
        Err(Error::InvalidKey)
    } else {
        Ok(oid_algorithm(other))
    };

    let result = SigningKey::from_pkcs8_der(&der);
    assert_eq!(
        result.as_ref().map(SigningKey::algorithm).map_err(|e| *e),
        expected
    );
    if let Ok(key) = &result {
        assert_eq!(key.as_bytes(), &private_key[..]);
        check_signing_key(key);
    }
    assert!(VerifyingKey::from_spki_der(&der).is_err());
}

/// `from_spki_der` on fuzzed DER, on a `SubjectPublicKeyInfo` built from
/// fuzzed choices against a model, or on the Appendix C.1 key; each with
/// fuzzed mutations.
pub(super) fn spki_op(input: &mut Input<'_>) {
    let (mut der, expected) = match input.choose(3) {
        0 => (input.field().to_vec(), None),
        1 => {
            let (der, expected) = build_spki(input);
            (der, Some(expected))
        }
        _ => (
            C1_PUBLIC.to_vec(),
            Some(Ok(Algorithm::pure(ParameterSet::Sha2_128s))),
        ),
    };
    let original = der.clone();
    mutate(input, &mut der);
    decode_both(&der);
    if der == original
        && let Some(expected) = expected
    {
        assert_eq!(
            VerifyingKey::from_spki_der(&der).map(|vk| vk.algorithm()),
            expected
        );
    }
}

/// A `SubjectPublicKeyInfo` of a fast set's key with one fuzzed fault, and
/// what decoding it gives.
fn build_spki(input: &mut Input<'_>) -> (Vec<u8>, Result<Algorithm, Error>) {
    let set = FAST[input.choose(FAST.len())];
    let i = index(set);
    let own = if input.bool() { 12 + i } else { i };
    let n = set.n();
    let seeds = exact(input, 3 * n);
    let sk = oracle::keygen(set, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..]);
    let pk = &sk[2 * n..];
    let plain = algorithm_id(&oid(own), &[]);
    match input.choose(6) {
        0 => (spki(&plain, 0, pk), Ok(oid_algorithm(own))),
        1 => (
            spki(&algorithm_id(&oid(own), &[0x05, 0x00]), 0, pk),
            Err(Error::InvalidKey),
        ),
        2 => (spki(&plain, 1, pk), Err(Error::InvalidEncoding)),
        3 => (spki(&plain, 0, &pk[1..]), Err(Error::InvalidKey)),
        // Another set's OID: a public key carries no check beyond its
        // length.
        4 => {
            let j = input.choose(24);
            let expected = if TABLE[j % 12].1 == n {
                Ok(oid_algorithm(j))
            } else {
                Err(Error::InvalidKey)
            };
            (spki(&algorithm_id(&oid(j), &[]), 0, pk), expected)
        }
        _ => {
            let mut unknown = oid(own);
            unknown[8] = 0x32;
            (
                spki(&algorithm_id(&unknown, &[]), 0, pk),
                Err(Error::InvalidKey),
            )
        }
    }
}

/// The Appendix C.3 self-signed certificate with fuzzed flips: the
/// signature over `tbsCertificate` verifies exactly when the oracle's
/// does, and always when untouched.
pub(super) fn cert_op(input: &mut Input<'_>) {
    let mut der = C3_CERT.to_vec();
    flip(input, &mut der);
    let Some((0x30, _, contents, [])) = read_tlv(&der) else {
        return;
    };
    let Some((0x30, tbs, _, rest)) = read_tlv(contents) else {
        return;
    };
    let Some((0x30, _, sig_alg, rest)) = read_tlv(rest) else {
        return;
    };
    let Some((0x03, _, [0, sig @ ..], [])) = read_tlv(rest) else {
        return;
    };
    let vk = VerifyingKey::from_spki_der(C1_PUBLIC).expect("the Appendix C.1 key");
    let ours = vk.verify(tbs, b"", sig).is_ok();
    let theirs = oracle::verify(ParameterSet::Sha2_128s, vk.as_bytes(), &[&[0, 0], tbs], sig);
    assert_eq!(Some(ours), theirs, "verdict");
    if der == C3_CERT {
        assert!(ours, "the Appendix C.3 self-signature");
        let Some((0x06, _, oid, [])) = read_tlv(sig_alg) else {
            panic!("the signature algorithm has no OID");
        };
        assert_eq!(Algorithm::from_oid(oid), Some(vk.algorithm()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_der() {
        for n in [0usize, 0x7f, 0x80, 0xff, 0x100, 0x1_0000] {
            let v = vec![7u8; n];
            let enc = tlv(0x04, &v);
            let (tag, whole, contents, rest) = read_tlv(&enc).expect("parses");
            assert_eq!(
                (tag, whole, contents, rest),
                (0x04, &enc[..], &v[..], &[][..])
            );
        }
        // The harness's encodings of the Appendix C key are the RFC's.
        let key = SigningKey::from_pkcs8_der(C2_PRIVATE).expect("loads");
        let alg = algorithm_id(&oid(0), &[]);
        assert_eq!(one_asymmetric_key(0, &alg, key.as_bytes(), &[]), C2_PRIVATE);
        assert_eq!(spki(&alg, 0, key.verifying_key().as_bytes()), C1_PUBLIC);
        for j in 0..24 {
            assert_eq!(oid_algorithm(j).oid(), Some(&oid(j)[..]));
            assert_eq!(oid_index(oid_algorithm(j)), Some(j));
        }
    }
}
