use super::*;
use crate::msgs::enums::{ExtensionType, NamedGroup};

#[derive(Debug)]
struct NoUsers;

impl PwdStore for NoUsers {
    fn lookup(&self, _: &str) -> Option<PwdRecord> {
        None
    }
}

#[test]
fn credentials_are_prepared_and_checked() {
    let creds = PwdCredentials::new("fred\u{3000}x", "barney").unwrap();
    assert_eq!(creds.username(), "fred x");
    assert!(!creds.protects_username());
    assert!(PwdCredentials::new("", "x").is_err());
    assert!(PwdCredentials::new("x", "").is_err());
    assert!(PwdCredentials::new("a\u{0}b", "x").is_err());
    assert!(PwdCredentials::new(&"a".repeat(256), "x").is_err());
    assert!(PwdCredentials::new(&"a".repeat(255), "x").is_ok());
    let debug = alloc::format!("{creds:?}");
    assert!(!debug.contains("barney"));
    assert!(!debug.contains("fred"));
    assert!(debug.contains("username_len: 6"));
}

#[test]
fn records() {
    let record = PwdRecord::new("fred", "barney", &[1, 2, 3]).unwrap();
    assert_eq!(record.salt(), &[1, 2, 3]);
    assert_eq!(
        record.base(),
        &*browntls_crypto::pwd::salted_base(&[1, 2, 3], b"fred", b"barney")
    );
    assert!(PwdRecord::new("fred", "barney", &[]).is_err());
    assert!(PwdRecord::new("fred", "barney", &[0; 256]).is_err());
    let again = PwdRecord::from_parts(record.salt().to_vec(), *record.base()).unwrap();
    assert_eq!(again.base(), record.base());
    assert!(PwdRecord::from_parts(alloc::vec![], [0; 32]).is_err());
    let generated = PwdRecord::generate("fred", "barney").unwrap();
    assert_eq!(generated.salt().len(), SALT_LEN);
    assert!(!alloc::format!("{generated:?}").contains("base:"));
    assert!(SimulatedUsers::new([0; 32], 0).is_err());
    assert!(SimulatedUsers::new([0; 32], 256).is_err());
}

#[test]
fn curve_choice() {
    let config = PwdServerConfig::new(Arc::new(NoUsers)).unwrap();
    let groups = [
        NamedGroup::X25519,
        NamedGroup::secp521r1,
        NamedGroup::secp384r1,
    ];
    assert_eq!(choose_curve(&config, Some(&groups)), Some(Curve::P384));
    assert_eq!(choose_curve(&config, Some(&[NamedGroup::X25519])), None);
    assert_eq!(choose_curve(&config, None), Some(Curve::P256));
    let config = config.with_curves(&[Curve::P521]).unwrap();
    assert_eq!(choose_curve(&config, Some(&groups)), Some(Curve::P521));
    assert_eq!(choose_curve(&config, None), None);
    assert!(config.with_curves(&[]).is_err());
}

#[test]
fn name_extensions() {
    let creds = PwdCredentials::new("fred", "barney").unwrap();
    let (ty, body) = client_extension(&creds).unwrap();
    assert_eq!(ty, ExtensionType::PwdClear);
    assert_eq!(body.bytes(), b"\x04fred");

    let key = ProtectionKey::generate(Curve::P256, &browntls_crypto::rand::OsRng).unwrap();
    let creds = creds
        .with_username_protection(Curve::P256, key.public_key())
        .unwrap();
    assert!(creds.protects_username());
    let (ty, body) = client_extension(&creds).unwrap();
    assert_eq!(ty, ExtensionType::PwdProtect);
    let protected = exchange::read_pwd_name(body.bytes()).unwrap();
    assert_eq!(protected.len(), 32 + 16 + PROTECTED_PADDING);
    let mut out = [0u8; 255];
    let len = key.recover(&protected, &mut out).unwrap();
    assert_eq!(&out[..4], b"fred");
    assert!(out[4..len].iter().all(|b| *b == 0));
    // A fresh protection every time.
    let (_, again) = client_extension(&creds).unwrap();
    assert_ne!(again.bytes(), body.bytes());

    let long = PwdCredentials::new(&"a".repeat(208), "x").unwrap();
    assert!(
        long.clone()
            .with_username_protection(Curve::P256, key.public_key())
            .is_err()
    );
    assert_eq!(max_protected_username_len(Curve::P256), 207);
    assert_eq!(max_protected_username_len(Curve::P384), 191);
    assert_eq!(max_protected_username_len(Curve::P521), 173);
    let creds = PwdCredentials::new("fred", "barney").unwrap();
    assert!(
        creds
            .clone()
            .with_username_protection(Curve::P384, &[4; 97])
            .is_err()
    );
    assert!(
        creds
            .with_username_protection(Curve::P256, &[4; 65])
            .is_err()
    );
}

#[test]
fn suites_rank_as_forward_secret() {
    use crate::crypto::native::cipher_suite;
    // GCM in the preferred tier, CCM in the non-preferred one; neither in
    // the tiers of suites without forward secrecy (`PSK`).
    for suite in cipher_suite::ALL_PWD_CIPHER_SUITES {
        assert!(suite.uses_kx_group());
        assert!(suite.preference_tier() < 2);
    }
    assert_eq!(
        cipher_suite::TLS_ECCPWD_WITH_AES_128_GCM_SHA256.preference_tier(),
        0
    );
    assert_eq!(
        cipher_suite::TLS_ECCPWD_WITH_AES_128_CCM_SHA256.preference_tier(),
        1
    );
}

#[test]
fn password_suites_never_claim_fips() {
    use crate::crypto::native::cipher_suite;
    for suite in cipher_suite::ALL_PWD_CIPHER_SUITES
        .iter()
        .chain(cipher_suite::ALL_SRP_CIPHER_SUITES)
    {
        assert!(!suite.fips(), "{suite:?}");
    }
}
