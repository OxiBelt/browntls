//! Tests of the public SRP configuration API.

use super::{Group, SrpVerifier, no_leading_zero};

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
fn generated_salt_never_starts_with_zero() {
    // The map above is the real check; this only ties it to `generate`.
    for _ in 0..64 {
        let v = SrpVerifier::generate(Group::Srp2048, "alice", "pw").unwrap();
        assert_ne!(v.salt()[0], 0);
    }
}
