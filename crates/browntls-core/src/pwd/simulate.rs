//! Simulated salts and bases for unknown users (RFC 8492 §4.5.1.1).
//!
//! Both come from HMAC-SHA256 under the server's seed, in counter mode:
//! block `i` is `HMAC(seed, label || 0x00 || i || name)`. The client sees
//! the salt, which is the same for a name on every connection, and the
//! server's commit, which is uniformly distributed whatever the base is;
//! the handshake then fails at the client's Finished as for a wrong
//! password.

use alloc::vec;

use browntls_crypto::hash::Sha256;
use browntls_crypto::hmac::Hmac;
use browntls_crypto::zeroize::zeroize_bytes;

use super::PwdRecord;

fn expand(seed: &[u8; 32], label: &[u8], name: &[u8], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let mut mac = Hmac::<Sha256>::new(seed);
        mac.update(label);
        mac.update(&[0]);
        mac.update(&(i as u32).to_be_bytes());
        mac.update(name);
        let mut block = mac.finalize();
        chunk.copy_from_slice(&block[..chunk.len()]);
        zeroize_bytes(&mut block);
    }
}

pub(super) fn record(seed: &[u8; 32], salt_len: usize, name: &[u8]) -> PwdRecord {
    let mut salt = vec![0u8; salt_len];
    expand(seed, b"browntls pwd salt", name, &mut salt);
    // The base is written in place: the record wipes it on drop, and no
    // copy is left behind.
    let mut record = PwdRecord {
        salt,
        base: [0u8; 32],
    };
    expand(seed, b"browntls pwd base", name, &mut record.base);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_per_name_and_seed() {
        let seed = [7u8; 32];
        let a = record(&seed, 32, b"mallory");
        let b = record(&seed, 32, b"mallory");
        let c = record(&seed, 32, b"mallorz");
        let d = record(&[8u8; 32], 32, b"mallory");
        assert_eq!(a.salt(), b.salt());
        assert_eq!(a.base(), b.base());
        assert_ne!(a.salt(), c.salt());
        assert_ne!(a.base(), c.base());
        assert_ne!(a.salt(), d.salt());
        assert_ne!(a.salt(), &a.base()[..]);
        // A long salt crosses HMAC blocks.
        let long = record(&seed, 255, b"x");
        assert_eq!(long.salt().len(), 255);
        assert_ne!(long.salt()[..32], long.salt()[32..64]);
    }
}
