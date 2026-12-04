//! Simulated salts and verifiers for unknown users (RFC 5054 §2.5.1.3).
//!
//! Both come from HMAC-SHA256 under the server's seed, in counter mode:
//! block `i` is `HMAC(seed, label || 0x00 || i || name)`. The verifier is
//! the group's element length of such output with its top bit cleared
//! (so below `N`, whose top bit is set) and its bottom bit set (so not
//! zero). The client never sees `v`, only `B = k v + g^b`, which is
//! uniformly distributed whatever `v` is, and the server's work is that of
//! a real user apart from this derivation, which costs about as much as
//! a store lookup.

use alloc::vec;

use browntls_crypto::hash::Sha256;
use browntls_crypto::hmac::Hmac;

use super::{Group, SrpVerifier};

fn expand(seed: &[u8; 32], label: &[u8], name: &[u8], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let mut mac = Hmac::<Sha256>::new(seed);
        mac.update(label);
        mac.update(&[0]);
        mac.update(&(i as u32).to_be_bytes());
        mac.update(name);
        let block = mac.finalize();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

pub(super) fn verifier(seed: &[u8; 32], group: Group, salt_len: usize, name: &[u8]) -> SrpVerifier {
    let mut salt = vec![0u8; salt_len];
    expand(seed, b"browntls srp salt", name, &mut salt);
    super::no_leading_zero(&mut salt);
    let mut verifier = vec![0u8; group.element_len()];
    expand(seed, b"browntls srp verifier", name, &mut verifier);
    verifier[0] &= 0x7f;
    if let Some(last) = verifier.last_mut() {
        *last |= 1;
    }
    SrpVerifier {
        group,
        salt,
        verifier,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_per_name_and_seed() {
        let seed = [7u8; 32];
        let a = verifier(&seed, Group::Srp3072, 16, b"mallory");
        let b = verifier(&seed, Group::Srp3072, 16, b"mallory");
        let c = verifier(&seed, Group::Srp3072, 16, b"mallorz");
        let d = verifier(&[8u8; 32], Group::Srp3072, 16, b"mallory");
        assert_eq!(a.salt(), b.salt());
        assert_eq!(a.verifier(), b.verifier());
        assert_ne!(a.salt(), c.salt());
        assert_ne!(a.salt(), d.salt());
        assert_eq!(a.salt().len(), 16);
        assert_eq!(a.verifier().len(), 384);
        assert!(a.verifier()[0] < 0x80);
        // A long salt crosses HMAC blocks.
        let long = verifier(&seed, Group::Srp2048, 255, b"x");
        assert_eq!(long.salt().len(), 255);
        assert_ne!(long.salt()[..32], long.salt()[32..64]);
    }

    #[test]
    fn salt_never_starts_with_zero() {
        let seed = [7u8; 32];
        for i in 0..2048u32 {
            let name = i.to_be_bytes();
            assert_ne!(verifier(&seed, Group::Srp2048, 1, &name).salt()[0], 0);
        }
    }
}
