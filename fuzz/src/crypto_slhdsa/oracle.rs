//! The RustCrypto `slh-dsa` crate as the independent implementation, and
//! the RustCrypto hash crates for the HashSLH-DSA pre-hash.

use browntls_crypto::slhdsa::{ParameterSet, PreHash};
use hmac::digest::Digest;
use shake::{ExtendableOutput as _, Update as _, XofReader as _};

/// Runs `$f::<P>` for the `slh-dsa` type of `$set`.
macro_rules! with_set {
    ($set:expr, $f:ident ( $($arg:expr),* )) => {
        match $set {
            ParameterSet::Sha2_128s => $f::<slh_dsa::Sha2_128s>($($arg),*),
            ParameterSet::Sha2_128f => $f::<slh_dsa::Sha2_128f>($($arg),*),
            ParameterSet::Sha2_192s => $f::<slh_dsa::Sha2_192s>($($arg),*),
            ParameterSet::Sha2_192f => $f::<slh_dsa::Sha2_192f>($($arg),*),
            ParameterSet::Sha2_256s => $f::<slh_dsa::Sha2_256s>($($arg),*),
            ParameterSet::Sha2_256f => $f::<slh_dsa::Sha2_256f>($($arg),*),
            ParameterSet::Shake128s => $f::<slh_dsa::Shake128s>($($arg),*),
            ParameterSet::Shake128f => $f::<slh_dsa::Shake128f>($($arg),*),
            ParameterSet::Shake192s => $f::<slh_dsa::Shake192s>($($arg),*),
            ParameterSet::Shake192f => $f::<slh_dsa::Shake192f>($($arg),*),
            ParameterSet::Shake256s => $f::<slh_dsa::Shake256s>($($arg),*),
            ParameterSet::Shake256f => $f::<slh_dsa::Shake256f>($($arg),*),
        }
    };
}

fn keygen_with<P: slh_dsa::ParameterSet>(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Vec<u8> {
    slh_dsa::SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
        .to_bytes()
        .to_vec()
}

fn sign_with<P: slh_dsa::ParameterSet>(sk: &[u8], msg: &[&[u8]], opt_rand: &[u8]) -> Vec<u8> {
    let key = slh_dsa::SigningKey::<P>::try_from(sk).expect("a private key of the right length");
    key.slh_sign_internal(msg, Some(opt_rand))
        .to_bytes()
        .to_vec()
}

fn verify_with<P: slh_dsa::ParameterSet>(pk: &[u8], msg: &[&[u8]], sig: &[u8]) -> Option<bool> {
    let vk = slh_dsa::VerifyingKey::<P>::try_from(pk).ok()?;
    Some(
        slh_dsa::Signature::<P>::try_from(sig)
            .is_ok_and(|sig| vk.slh_verify_internal(msg, &sig).is_ok()),
    )
}

/// `slh_keygen_internal`: the private key `SK.seed || SK.prf || PK.seed ||
/// PK.root` (seeds of `n` bytes).
pub(super) fn keygen(set: ParameterSet, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Vec<u8> {
    with_set!(set, keygen_with(sk_seed, sk_prf, pk_seed))
}

/// `slh_sign_internal` of `M'` (the concatenation of `msg`) with the raw
/// private key and `opt_rand` (`n` bytes).
pub(super) fn sign(set: ParameterSet, sk: &[u8], msg: &[&[u8]], opt_rand: &[u8]) -> Vec<u8> {
    with_set!(set, sign_with(sk, msg, opt_rand))
}

/// `slh_verify_internal` of `M'`; `None` if `pk` has the wrong length. A
/// signature of the wrong length is `Some(false)`.
pub(super) fn verify(set: ParameterSet, pk: &[u8], msg: &[&[u8]], sig: &[u8]) -> Option<bool> {
    with_set!(set, verify_with(pk, msg, sig))
}

fn xof<const RATE: usize>(msg: &[u8], len: usize) -> Vec<u8> {
    let mut h = shake::Shake::<RATE>::default();
    h.update(msg);
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

/// `PH_M` of HashSLH-DSA (FIPS 205 Algorithm 23).
pub(super) fn pre_hash(ph: PreHash, msg: &[u8]) -> Vec<u8> {
    match ph {
        PreHash::Sha224 => sha2::Sha224::digest(msg).to_vec(),
        PreHash::Sha256 => sha2::Sha256::digest(msg).to_vec(),
        PreHash::Sha384 => sha2::Sha384::digest(msg).to_vec(),
        PreHash::Sha512 => sha2::Sha512::digest(msg).to_vec(),
        PreHash::Sha3_256 => sha3::Sha3_256::digest(msg).to_vec(),
        PreHash::Sha3_384 => sha3::Sha3_384::digest(msg).to_vec(),
        PreHash::Sha3_512 => sha3::Sha3_512::digest(msg).to_vec(),
        PreHash::Shake128 => xof::<168>(msg, 32),
        PreHash::Shake256 => xof::<136>(msg, 64),
    }
}
