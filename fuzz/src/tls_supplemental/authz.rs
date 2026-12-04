//! RFC 5878 authorization data: construction against a model, and the
//! configurations a handshake draws from.

use browntls_core::crypto::hash::HashAlgorithm;
use browntls_core::supplemental::{
    AuthorizationData, AuthzConfig, AuthzDataFormat, MAX_AUTHORIZATION_DATA_ENTRIES,
    MAX_AUTHORIZATION_DATA_LEN, SupplementalDataError,
};

use crate::input::{Input, put_field};

/// The four formats, by bit.
const FORMATS: [AuthzDataFormat; 4] = [
    AuthzDataFormat::X509AttrCert,
    AuthzDataFormat::SamlAssertion,
    AuthzDataFormat::X509AttrCertUrl,
    AuthzDataFormat::SamlAssertionUrl,
];

/// The formats whose bits are set in the low four bits of `mask`.
pub(super) fn formats(mask: u8) -> Vec<AuthzDataFormat> {
    FORMATS
        .iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, f)| *f)
        .collect()
}

/// A sample entry of each format; `side` tells the client's (0) from the
/// server's (1) apart.
pub(super) fn sample(format: AuthzDataFormat, side: u8) -> AuthorizationData {
    let built = match format {
        AuthzDataFormat::X509AttrCert => AuthorizationData::x509_attr_cert(&[0x30, 0x01, side]),
        AuthzDataFormat::SamlAssertion => AuthorizationData::saml_assertion(&[b'<', side, b'>']),
        AuthzDataFormat::X509AttrCertUrl => AuthorizationData::x509_attr_cert_url(
            "http://ac.example/",
            HashAlgorithm::SHA256,
            &[side; 32],
        ),
        _ => AuthorizationData::saml_assertion_url(
            "https://idp.example/",
            HashAlgorithm::SHA512,
            &[side; 64],
        ),
    };
    built.expect("a valid sample")
}

/// The configuration that provides the samples of the formats in
/// `provide` and accepts those in `accept`.
pub(super) fn config(provide: u8, accept: u8, side: u8) -> AuthzConfig {
    let data = formats(provide)
        .into_iter()
        .map(|f| sample(f, side))
        .collect();
    AuthzConfig::new(data, &formats(accept)).expect("a valid configuration")
}

/// The hash length of `alg` in `URLandHash`, if RFC 5878 §3.3 lists it.
fn model_hash_len(alg: u8) -> Option<usize> {
    [16, 20, 28, 32, 48, 64]
        .get(usize::from(alg).checked_sub(1)?)
        .copied()
}

/// One entry built from the input against a model of the constructors;
/// with its length on the wire when it was built.
fn build_entry(input: &mut Input) -> Option<(AuthorizationData, usize)> {
    let kind = input.choose(4);
    let field = input.field();
    if kind < 2 {
        let built = match kind {
            0 => AuthorizationData::x509_attr_cert(field),
            _ => AuthorizationData::saml_assertion(field),
        };
        let expected = match field.len() {
            0 => Err(SupplementalDataError::EmptyAuthorizationData),
            n if n > MAX_AUTHORIZATION_DATA_LEN => {
                Err(SupplementalDataError::AuthorizationDataTooLarge)
            }
            _ => Ok(()),
        };
        return check(
            built,
            expected,
            FORMATS[kind],
            || 3 + field.len(),
            |data| {
                assert_eq!(data.object(), Some(field));
                assert_eq!((data.url(), data.hash()), (None, None));
            },
        );
    }
    let alg = input.byte() % 9;
    let hash_len = usize::from(input.byte() % 72);
    let hash = input.bytes(hash_len);
    let url = core::str::from_utf8(field).ok()?;
    let hash_algorithm = HashAlgorithm::from(alg);
    let built = match kind {
        2 => AuthorizationData::x509_attr_cert_url(url, hash_algorithm, hash),
        _ => AuthorizationData::saml_assertion_url(url, hash_algorithm, hash),
    };
    let expected = if url.is_empty() || !url.bytes().all(|b| b.is_ascii_graphic()) {
        Err(SupplementalDataError::InvalidAuthzUrl)
    } else if url.len() > MAX_AUTHORIZATION_DATA_LEN {
        Err(SupplementalDataError::AuthorizationDataTooLarge)
    } else {
        match model_hash_len(alg) {
            None => Err(SupplementalDataError::UnsupportedAuthzHash),
            Some(_) if alg <= 2 => Err(SupplementalDataError::WeakAuthzHash),
            Some(n) if n != hash.len() => Err(SupplementalDataError::InvalidAuthzHashLength),
            Some(_) => Ok(()),
        }
    };
    check(
        built,
        expected,
        FORMATS[kind],
        || 4 + url.len() + hash.len(),
        |data| {
            assert_eq!(data.url(), Some(url));
            assert_eq!(data.hash(), Some((hash_algorithm, hash)));
            assert_eq!(data.object(), None);
        },
    )
}

fn check(
    built: Result<AuthorizationData, SupplementalDataError>,
    expected: Result<(), SupplementalDataError>,
    format: AuthzDataFormat,
    len: impl FnOnce() -> usize,
    fields: impl FnOnce(&AuthorizationData),
) -> Option<(AuthorizationData, usize)> {
    match (built, expected) {
        (Ok(data), Ok(())) => {
            assert_eq!(data.format(), format);
            fields(&data);
            let _ = format!("{data:?}");
            Some((data, len()))
        }
        (Err(err), Err(want)) => {
            assert_eq!(err, want);
            assert!(!err.to_string().is_empty());
            None
        }
        (got, want) => panic!("{format:?}: {got:?} vs {want:?}"),
    }
}

/// Builds up to 18 entries and an accept mask from the input, then a
/// configuration of them, against a model of its bounds.
pub(super) fn build(input: &mut Input) {
    let count = input.choose(MAX_AUTHORIZATION_DATA_ENTRIES + 3);
    let accept = input.byte();
    let mut entries = Vec::new();
    let mut len = 0;
    for _ in 0..count {
        if let Some((entry, entry_len)) = build_entry(input) {
            entries.push(entry);
            len += entry_len;
        }
    }
    let accept = [formats(accept), formats(accept >> 4)].concat();
    let expected =
        match entries.len() > MAX_AUTHORIZATION_DATA_ENTRIES || len > MAX_AUTHORIZATION_DATA_LEN {
            true => Err(SupplementalDataError::AuthorizationDataTooLarge),
            false => Ok(()),
        };
    match (AuthzConfig::new(entries.clone(), &accept), expected) {
        (Ok(config), Ok(())) => {
            assert_eq!(config.provide(), entries);
            let mut once = Vec::new();
            for f in accept {
                if !once.contains(&f) {
                    once.push(f);
                }
            }
            assert_eq!(config.accept(), once);
        }
        (Err(err), Err(want)) => assert_eq!(err, want),
        (got, want) => panic!("AuthzConfig: {got:?} vs {want:?}"),
    }
}

/// Seeds for [`build`]: each constructor valid and not, and a
/// configuration with too many entries.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let mut entry = |kind: u8, field: &[u8], alg: u8, hash_len: u8| {
        let mut seed = vec![2, 1, 0x35, kind];
        put_field(&mut seed, field);
        if kind >= 2 {
            seed.extend_from_slice(&[alg, hash_len]);
            seed.extend(std::iter::repeat_n(0x5a, usize::from(hash_len)));
        }
        seeds.push(seed);
    };
    entry(0, &[0x30, 0], 0, 0);
    entry(1, b"<Assertion/>", 0, 0);
    entry(1, b"", 0, 0);
    entry(2, b"http://ac.example/", 4, 32);
    entry(3, b"https://idp.example/", 6, 64);
    entry(2, b"http://a/", 2, 20);
    entry(3, b"http://a/", 0, 0);
    entry(2, b"http://a/", 5, 47);
    entry(3, b"http://a b/", 4, 32);
    let mut many = vec![2, (MAX_AUTHORIZATION_DATA_ENTRIES + 1) as u8, 0];
    for _ in 0..=MAX_AUTHORIZATION_DATA_ENTRIES {
        many.extend_from_slice(&[1, 0, 1, b'x']);
    }
    seeds.push(many);
    seeds
}
