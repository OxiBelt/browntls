//! AES-CMAC (RFC 4493, NIST SP 800-38B) and AES-SIV, deterministic
//! authenticated encryption with the S2V construction (RFC 5297).
//!
//! TLS-PWD (RFC 8492 §4.3) encrypts user names with AES-SIV, with no
//! associated data and no nonce. [`AesSiv`] takes a 256-bit key (two
//! AES-128 keys, `AES-SIV-CMAC-256`), a 384-bit key (two AES-192 keys,
//! `AES-SIV-CMAC-384`) or a 512-bit key (two AES-256 keys,
//! `AES-SIV-CMAC-512`).
//!
//! The first half of the key keys S2V (CMAC), the second half keys CTR
//! (RFC 5297 §2.6). The counter is the synthetic IV with bits 31 and 63
//! cleared and is incremented in its last 32 bits (RFC 5297 §2.5), so a
//! message is limited to 2^32 blocks; longer ones are refused. Every step
//! is constant time in the key and the data; the tag comparison of
//! [`AesSiv::open_in_place`] is constant time and a failed open wipes the
//! buffer.

use crate::Error;
use crate::aes::{Aes128, Aes192, Aes256, BLOCK_LEN};
use crate::zeroize::zeroize_bytes;

/// Length of the synthetic IV, which is also the authentication tag.
pub const TAG_LEN: usize = 16;

/// The most associated-data components S2V takes besides the plaintext
/// (RFC 5297 §2.6: at most 126 components including a nonce).
pub const MAX_AD_COMPONENTS: usize = 126;

/// The longest message, in bytes: 2^32 blocks of the 32-bit counter.
const MAX_MESSAGE_LEN: u64 = (1u64 << 32) * BLOCK_LEN as u64;

/// An AES key of any length.
enum Cipher {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl Cipher {
    fn new(key: &[u8]) -> Result<Self, Error> {
        if let Ok(key) = <&[u8; 16]>::try_from(key) {
            Ok(Self::A128(Aes128::new(key)))
        } else if let Ok(key) = <&[u8; 24]>::try_from(key) {
            Ok(Self::A192(Aes192::new(key)))
        } else if let Ok(key) = <&[u8; 32]>::try_from(key) {
            Ok(Self::A256(Aes256::new(key)))
        } else {
            Err(Error::InvalidKey)
        }
    }

    fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        match self {
            Self::A128(k) => k.encrypt_block(block),
            Self::A192(k) => k.encrypt_block(block),
            Self::A256(k) => k.encrypt_block(block),
        }
    }

    fn ctr32_xor(&self, counter: &[u8; BLOCK_LEN], in_out: &mut [u8]) {
        match self {
            Self::A128(k) => k.ctr32_xor(counter, in_out),
            Self::A192(k) => k.ctr32_xor(counter, in_out),
            Self::A256(k) => k.ctr32_xor(counter, in_out),
        }
    }
}

/// Doubling in GF(2^128) with the CMAC polynomial (RFC 5297 §2.3), in
/// constant time.
fn dbl(block: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    let v = u128::from_be_bytes(*block);
    let carry = (v >> 127) as u8;
    let mut out = (v << 1).to_be_bytes();
    out[BLOCK_LEN - 1] ^= 0x87 & 0u8.wrapping_sub(carry);
    out
}

fn xor_into(dst: &mut [u8; BLOCK_LEN], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// A streaming AES-CMAC computation (RFC 4493) under a borrowed key.
struct Cmac<'a> {
    cipher: &'a Cipher,
    k1: [u8; BLOCK_LEN],
    k2: [u8; BLOCK_LEN],
    state: [u8; BLOCK_LEN],
    /// The last, possibly partial, block, held back until `finish`.
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
}

impl<'a> Cmac<'a> {
    fn new(cipher: &'a Cipher) -> Self {
        let mut l = [0u8; BLOCK_LEN];
        cipher.encrypt_block(&mut l);
        let k1 = dbl(&l);
        let k2 = dbl(&k1);
        zeroize_bytes(&mut l);
        Self {
            cipher,
            k1,
            k2,
            state: [0; BLOCK_LEN],
            buf: [0; BLOCK_LEN],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == BLOCK_LEN {
                xor_into(&mut self.state, &self.buf);
                self.cipher.encrypt_block(&mut self.state);
                self.buf_len = 0;
            }
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    fn finish(mut self) -> [u8; BLOCK_LEN] {
        if self.buf_len == BLOCK_LEN {
            xor_into(&mut self.buf, &self.k1.clone());
        } else {
            self.buf[self.buf_len] = 0x80;
            self.buf[self.buf_len + 1..].fill(0);
            xor_into(&mut self.buf, &self.k2.clone());
        }
        xor_into(&mut self.state, &self.buf);
        self.cipher.encrypt_block(&mut self.state);
        self.state
    }
}

impl Drop for Cmac<'_> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.k1);
        zeroize_bytes(&mut self.k2);
        zeroize_bytes(&mut self.state);
        zeroize_bytes(&mut self.buf);
    }
}

/// AES-CMAC (RFC 4493 for a 16-byte key; SP 800-38B for a 24- or 32-byte
/// key).
///
/// # Errors
///
/// [`Error::InvalidKey`] for a key that is not 16, 24 or 32 bytes.
pub fn aes_cmac(key: &[u8], message: &[u8]) -> Result<[u8; TAG_LEN], Error> {
    let cipher = Cipher::new(key)?;
    let mut mac = Cmac::new(&cipher);
    mac.update(message);
    Ok(mac.finish())
}

/// An AES-SIV key (RFC 5297): 32 bytes (`AES-SIV-CMAC-256`), 48 bytes
/// (`AES-SIV-CMAC-384`) or 64 bytes (`AES-SIV-CMAC-512`). The expanded
/// keys are wiped on drop by the AES types.
pub struct AesSiv {
    mac: Cipher,
    ctr: Cipher,
}

impl AesSiv {
    /// Splits `key` into its S2V and CTR halves.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for a key that is not 32, 48 or 64 bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if !matches!(key.len(), 32 | 48 | 64) {
            return Err(Error::InvalidKey);
        }
        let (k1, k2) = key.split_at(key.len() / 2);
        Ok(Self {
            mac: Cipher::new(k1)?,
            ctr: Cipher::new(k2)?,
        })
    }

    /// S2V over the associated-data components and the plaintext
    /// (RFC 5297 §2.4); the caller has checked the component count.
    fn s2v(&self, ad: &[&[u8]], plaintext: &[u8]) -> [u8; TAG_LEN] {
        let mut d = {
            let mut mac = Cmac::new(&self.mac);
            mac.update(&[0u8; BLOCK_LEN]);
            mac.finish()
        };
        for component in ad {
            let mut mac = Cmac::new(&self.mac);
            mac.update(component);
            let c = mac.finish();
            d = dbl(&d);
            xor_into(&mut d, &c);
        }
        let mut mac = Cmac::new(&self.mac);
        if plaintext.len() >= BLOCK_LEN {
            // T = Sn xorend D.
            let (head, tail) = plaintext.split_at(plaintext.len() - BLOCK_LEN);
            mac.update(head);
            let mut last = d;
            xor_into(&mut last, tail);
            mac.update(&last);
            zeroize_bytes(&mut last);
        } else {
            // T = dbl(D) xor pad(Sn).
            let mut t = dbl(&d);
            let mut padded = [0u8; BLOCK_LEN];
            padded[..plaintext.len()].copy_from_slice(plaintext);
            padded[plaintext.len()] = 0x80;
            xor_into(&mut t, &padded);
            mac.update(&t);
            zeroize_bytes(&mut t);
            zeroize_bytes(&mut padded);
        }
        zeroize_bytes(&mut d);
        mac.finish()
    }

    fn check(ad: &[&[u8]], len: usize) -> Result<(), Error> {
        if ad.len() > MAX_AD_COMPONENTS || len as u64 > MAX_MESSAGE_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }

    /// The CTR counter from the synthetic IV (RFC 5297 §2.5).
    fn counter(v: &[u8; TAG_LEN]) -> [u8; BLOCK_LEN] {
        let mut q = *v;
        q[8] &= 0x7f;
        q[12] &= 0x7f;
        q
    }

    /// Encrypts `in_out` in place and returns the synthetic IV, which the
    /// output places before the ciphertext (`V || C`, RFC 5297 §2.6).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for more than [`MAX_AD_COMPONENTS`]
    /// associated-data components or a message over 2^32 blocks.
    pub fn seal_in_place(&self, ad: &[&[u8]], in_out: &mut [u8]) -> Result<[u8; TAG_LEN], Error> {
        Self::check(ad, in_out.len())?;
        let v = self.s2v(ad, in_out);
        self.ctr.ctr32_xor(&Self::counter(&v), in_out);
        Ok(v)
    }

    /// Decrypts `in_out` in place and checks it against the synthetic IV
    /// `v` (RFC 5297 §2.7). The comparison is constant time; on failure
    /// `in_out` is zeroed.
    ///
    /// # Errors
    ///
    /// [`Error::DecryptFailed`] when the IV does not match, and
    /// [`Error::InvalidLength`] as for [`Self::seal_in_place`].
    pub fn open_in_place(
        &self,
        ad: &[&[u8]],
        v: &[u8; TAG_LEN],
        in_out: &mut [u8],
    ) -> Result<(), Error> {
        Self::check(ad, in_out.len())?;
        self.ctr.ctr32_xor(&Self::counter(v), in_out);
        let mut t = self.s2v(ad, in_out);
        let ok = crate::ct::eq(&t, v);
        zeroize_bytes(&mut t);
        if ok {
            Ok(())
        } else {
            zeroize_bytes(in_out);
            Err(Error::DecryptFailed)
        }
    }
}

impl core::fmt::Debug for AesSiv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesSiv(..)")
    }
}

#[cfg(test)]
mod tests;
