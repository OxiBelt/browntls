//! Tests of the public SRP configuration API.

use super::{DEFAULT_SALT_LEN, Group, SrpVerifier, draw_salt, no_leading_zero};

#[test]
fn salt_map_covers_one_to_255() {
    let mut seen = [false; 256];
    for b in 0..=255u8 {
        let mut salt = [b, 0];
        no_leading_zero(&mut salt);
        assert_ne!(salt[0], 0);
        assert_eq!(salt[1], 0);
        seen[usize::from(salt[0])] = true;
    }
    assert!(seen[1..].iter().all(|s| *s));
    no_leading_zero(&mut []);
}

#[test]
fn drawn_salt_never_starts_with_zero() {
    let salt = draw_salt(|b| {
        b.fill(0);
        Ok(())
    })
    .unwrap();
    assert_eq!(salt[0], 1);
    assert!(salt[1..].iter().all(|b| *b == 0));
    let v = SrpVerifier::generate(Group::Srp2048, "alice", "pw").unwrap();
    assert_ne!(v.salt()[0], 0);
    assert_eq!(v.salt().len(), DEFAULT_SALT_LEN);
}
