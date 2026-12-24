//! The pool of contexts: AEAD keys expanded once and used for one operation
//! after another.

use std::collections::VecDeque;
use std::fmt;
use std::mem;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use browntls_crypto::aead::Aead as _;
use browntls_crypto::ccm::{Aes128Ccm, Aes256Ccm};
use browntls_crypto::chacha::ChaCha20Poly1305;
use browntls_crypto::ct;
use browntls_crypto::gcm::{Aes128Gcm, Aes256Gcm};
use browntls_crypto::zeroize::{Zeroizing, zeroize_bytes};

use super::{PoolError, processors};

/// The length of an AEAD nonce, in bytes.
pub const NONCE_LEN: usize = browntls_crypto::aead::NONCE_LEN;
/// The length of an AEAD tag, in bytes.
pub const TAG_LEN: usize = browntls_crypto::aead::TAG_LEN;

/// An AEAD algorithm of the pools: those of TLS record protection, with
/// 96-bit nonces and 128-bit tags (RFC 5116).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Aead {
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305 (RFC 8439).
    ChaCha20Poly1305,
    /// AES-128-CCM (RFC 5116 §5.3).
    Aes128Ccm,
    /// AES-256-CCM (RFC 5116 §5.4).
    Aes256Ccm,
}

impl Aead {
    /// The length of a key, in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128Ccm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::Aes256Ccm => 32,
        }
    }
}

/// An expanded key of one of the algorithms.
enum Cipher {
    // Boxed: an expanded AES-GCM key takes more than 1.5 KiB.
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
    Aes128Ccm(Box<Aes128Ccm>),
    Aes256Ccm(Box<Aes256Ccm>),
}

/// Calls a method of the [`browntls_crypto::aead::Aead`] in a [`Cipher`].
macro_rules! each {
    ($cipher:expr, $c:ident => $call:expr) => {
        match $cipher {
            Cipher::Aes128Gcm($c) => $call,
            Cipher::Aes256Gcm($c) => $call,
            Cipher::ChaCha20Poly1305($c) => $call,
            Cipher::Aes128Ccm($c) => $call,
            Cipher::Aes256Ccm($c) => $call,
        }
    };
}

impl Cipher {
    fn new(algorithm: Aead, key: &[u8]) -> Result<Self, PoolError> {
        fn expand<T: browntls_crypto::aead::Aead>(key: &[u8]) -> Result<Box<T>, PoolError> {
            T::new(key).map(Box::new).map_err(|_| PoolError::InvalidKey)
        }
        Ok(match algorithm {
            Aead::Aes128Gcm => Self::Aes128Gcm(expand(key)?),
            Aead::Aes256Gcm => Self::Aes256Gcm(expand(key)?),
            Aead::ChaCha20Poly1305 => Self::ChaCha20Poly1305(expand(key)?),
            Aead::Aes128Ccm => Self::Aes128Ccm(expand(key)?),
            Aead::Aes256Ccm => Self::Aes256Ccm(expand(key)?),
        })
    }
}

/// A key and its expansion.
struct Context {
    algorithm: Aead,
    /// A copy of the key, to tell it from others; wiped on drop, as the
    /// expansion is.
    key: Zeroizing<Vec<u8>>,
    cipher: Cipher,
}

impl Context {
    /// Whether this is the context of `key` for `algorithm`, comparing the
    /// keys in constant time.
    fn is(&self, algorithm: Aead, key: &[u8]) -> bool {
        self.algorithm == algorithm && ct::eq(&self.key, key)
    }
}

/// AEAD contexts, keys expanded once and used for one operation after
/// another.
///
/// Expanding a key (the AES key schedule and the powers of the GHASH key
/// of AES-GCM, say) takes about as long as protecting a short message.
/// [`context`](Self::context) gives a context of an earlier operation with
/// the same algorithm and key where the pool keeps one, and expands the
/// key otherwise; the context goes back to the pool when it is dropped.
/// A context cannot be told from a new one, except by the time it saves.
///
/// To take a context never waits: the pool limits only how many contexts
/// it keeps that are not in use, the one used least recently going first.
/// How many are in use at the same time is up to the caller, for example
/// with a [`SmartQueryPool`](super::SmartQueryPool).
///
/// A context that is not in use keeps its key in memory, the key itself
/// and its expansion, until it is dropped: when the pool makes room, by
/// [`clear`](Self::clear), or with the last handle to the pool. Both are
/// wiped then. Keep only keys there whose lifetime allows that, and clear
/// the pool when they must go. Whether a key was found shows in the time
/// that [`context`](Self::context) takes.
///
/// ```
/// use browntls_tokio::pool::{Aead, SmartContextPool};
///
/// let contexts = SmartContextPool::new(8);
/// let key = [7; 32];
/// let mut record = b"hello".to_vec();
/// let sealer = contexts.context(Aead::ChaCha20Poly1305, &key)?;
/// let tag = sealer.seal_in_place(&[0; 12], b"header", &mut record)?;
/// drop(sealer);
///
/// // The same key again: the expanded key is taken from the pool.
/// let opener = contexts.context(Aead::ChaCha20Poly1305, &key)?;
/// opener.open_in_place(&[0; 12], b"header", &mut record, &tag)?;
/// assert_eq!(record, b"hello");
/// # Ok::<(), browntls_tokio::pool::PoolError>(())
/// ```
///
/// # Record buffers
///
/// The pool also lends record buffers to the [unbuffered](crate::unbuffered)
/// streams given it with `context_pool`: such a stream holds a buffer for
/// received or outgoing records only while it has bytes there, and gives
/// it back, wiped, once they are processed or written. Idle connections
/// then hold no buffers, and busy ones reuse those of others. The pool
/// keeps up to [`max_idle`](Self::max_idle) buffers that are not in use.
///
/// Cloning gives another handle to the same pool.
#[derive(Clone)]
pub struct SmartContextPool {
    shared: Arc<Shared>,
}

struct Shared {
    /// The most contexts that are kept, and the most record buffers.
    max_idle: usize,
    /// The contexts not in use, the one used last at the end.
    idle: Mutex<VecDeque<Context>>,
    /// Record buffers not in use, wiped wherever they held records.
    buffers: Mutex<Vec<Vec<u8>>>,
}

/// The largest record buffer that is kept, by its allocation: room for
/// the records of the largest write of an unbuffered stream (four of 16 KiB
/// of plaintext, with their expansion) and some to spare.
const MAX_BUFFER_LEN: usize = 80 * 1024;

/// Locks `mutex`. No code that can panic runs with the lock.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl fmt::Debug for SmartContextPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartContextPool")
            .field("max_idle", &self.shared.max_idle)
            .field("idle", &self.idle())
            .field("idle_buffers", &self.idle_buffers())
            .finish()
    }
}

impl Default for SmartContextPool {
    /// A pool that keeps up to as many contexts as the system has
    /// processors.
    fn default() -> Self {
        Self::new(processors().get())
    }
}

impl SmartContextPool {
    /// A pool that keeps up to `max_idle` contexts that are not in use,
    /// and as many record buffers. With 0, every context and every buffer
    /// is a new one.
    #[must_use]
    pub fn new(max_idle: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                max_idle,
                idle: Mutex::default(),
                buffers: Mutex::default(),
            }),
        }
    }

    /// The most contexts the pool keeps that are not in use, and the most
    /// record buffers.
    #[must_use]
    pub fn max_idle(&self) -> usize {
        self.shared.max_idle
    }

    /// The number of contexts the pool keeps now.
    #[must_use]
    pub fn idle(&self) -> usize {
        lock(&self.shared.idle).len()
    }

    /// The number of record buffers the pool keeps now; see
    /// [`unbuffered::TlsConnector::context_pool`](crate::unbuffered::TlsConnector::context_pool).
    #[must_use]
    pub fn idle_buffers(&self) -> usize {
        lock(&self.shared.buffers).len()
    }

    /// Drops, and so wipes, every context the pool keeps, and frees its
    /// record buffers (which hold only zeros). Contexts and buffers in use
    /// come back later.
    pub fn clear(&self) {
        let idle = mem::take(&mut *lock(&self.shared.idle));
        let buffers = mem::take(&mut *lock(&self.shared.buffers));
        drop(idle);
        drop(buffers);
    }

    /// A record buffer that the pool kept, or an empty one.
    pub(crate) fn lend_buffer(&self) -> Vec<u8> {
        lock(&self.shared.buffers).pop().unwrap_or_default()
    }

    /// Takes back a record buffer of which no more than the first `dirty`
    /// bytes were written: they are wiped, and the buffer is kept if the
    /// pool has room and it is not too large.
    pub(crate) fn return_buffer(&self, mut buffer: Vec<u8>, dirty: usize) {
        let dirty = dirty.min(buffer.len());
        zeroize_bytes(&mut buffer[..dirty]);
        if buffer.is_empty() || buffer.capacity() > MAX_BUFFER_LEN {
            return;
        }
        let mut buffers = lock(&self.shared.buffers);
        if buffers.len() < self.shared.max_idle {
            buffers.push(buffer);
        }
    }

    /// A context of `algorithm` with `key`: one the pool kept, or a new
    /// one.
    ///
    /// # Errors
    ///
    /// [`PoolError::InvalidKey`] if `key` does not have
    /// [`Aead::key_len`] bytes.
    pub fn context(&self, algorithm: Aead, key: &[u8]) -> Result<SmartContext, PoolError> {
        if key.len() != algorithm.key_len() {
            return Err(PoolError::InvalidKey);
        }
        let mut idle = lock(&self.shared.idle);
        // Every key is compared, in constant time; the time still tells how
        // many contexts are kept and roughly where the one found was.
        let mut found = None;
        for (i, context) in idle.iter().enumerate() {
            if context.is(algorithm, key) {
                found = Some(i);
            }
        }
        let context = found.and_then(|i| idle.remove(i));
        drop(idle);
        let context = match context {
            Some(context) => context,
            None => Context {
                algorithm,
                key: Zeroizing(key.to_vec()),
                cipher: Cipher::new(algorithm, key)?,
            },
        };
        Ok(SmartContext {
            context: Some(context),
            contexts: self.clone(),
        })
    }

    /// Keeps `context` for later, instead of the one used least recently
    /// if there are already as many as the pool keeps, and instead of
    /// another context of the same key.
    fn keep(&self, context: Context) {
        // The next user might meet a context that a panic left half used.
        if self.shared.max_idle == 0 || thread::panicking() {
            return;
        }
        let mut idle = lock(&self.shared.idle);
        let mut same = None;
        for (i, kept) in idle.iter().enumerate() {
            if kept.is(context.algorithm, &context.key) {
                same = Some(i);
            }
        }
        let gone = match same {
            Some(i) => idle.remove(i),
            None if idle.len() >= self.shared.max_idle => idle.pop_front(),
            None => None,
        };
        idle.push_back(context);
        // Wiped after the lock.
        drop(idle);
        drop(gone);
    }
}

/// An AEAD context of a [`SmartContextPool`], which it goes back to when it
/// is dropped.
///
/// The methods are those of an AEAD with 96-bit nonces and 128-bit tags.
/// Never use a nonce twice with one key: the pool does not know which
/// nonces were used.
pub struct SmartContext {
    /// Always there until the drop.
    context: Option<Context>,
    contexts: SmartContextPool,
}

impl fmt::Debug for SmartContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartContext")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

/// The error of an AEAD operation.
fn aead_error(error: browntls_crypto::Error) -> PoolError {
    match error {
        browntls_crypto::Error::DecryptFailed => PoolError::Decrypt,
        _ => PoolError::InvalidLength,
    }
}

impl SmartContext {
    fn cipher(&self) -> &Cipher {
        match &self.context {
            Some(context) => &context.cipher,
            None => unreachable!("a context is there until it is dropped"),
        }
    }

    /// The algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Aead {
        match &self.context {
            Some(context) => context.algorithm,
            None => unreachable!("a context is there until it is dropped"),
        }
    }

    /// Encrypts `in_out` in place, and returns the tag.
    ///
    /// # Errors
    ///
    /// [`PoolError::InvalidLength`] if `in_out` is longer than the
    /// algorithm allows (AES-CCM: 2^24 - 1 bytes).
    pub fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], PoolError> {
        each!(self.cipher(), c => c.seal_in_place(nonce, aad, in_out)).map_err(aead_error)
    }

    /// Checks `tag` and decrypts `in_out` in place. On failure `in_out` is
    /// zeroed: no plaintext is released that was not authentic.
    ///
    /// # Errors
    ///
    /// [`PoolError::Decrypt`] if the message or the associated data is not
    /// authentic, [`PoolError::InvalidLength`] as for
    /// [`seal_in_place`](Self::seal_in_place).
    pub fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), PoolError> {
        each!(self.cipher(), c => c.open_in_place(nonce, aad, in_out, tag)).map_err(aead_error)
    }

    /// Encrypts `plaintext`: the ciphertext followed by the tag.
    ///
    /// # Errors
    ///
    /// As [`seal_in_place`](Self::seal_in_place).
    pub fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PoolError> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = match self.seal_in_place(nonce, aad, &mut out) {
            Ok(tag) => tag,
            Err(error) => {
                // The copy of the plaintext goes, wiped.
                zeroize_bytes(&mut out);
                return Err(error);
            }
        };
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Decrypts `sealed`, a ciphertext followed by its tag.
    ///
    /// # Errors
    ///
    /// [`PoolError::Decrypt`] if it is shorter than a tag or not authentic,
    /// [`PoolError::InvalidLength`] as for
    /// [`seal_in_place`](Self::seal_in_place).
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, PoolError> {
        let Some(split) = sealed.len().checked_sub(TAG_LEN) else {
            return Err(PoolError::Decrypt);
        };
        let (ciphertext, tag) = sealed.split_at(split);
        let mut tag_bytes = [0; TAG_LEN];
        tag_bytes.copy_from_slice(tag);
        let mut out = ciphertext.to_vec();
        self.open_in_place(nonce, aad, &mut out, &tag_bytes)?;
        Ok(out)
    }
}

impl Drop for SmartContext {
    fn drop(&mut self) {
        if let Some(context) = self.context.take() {
            self.contexts.keep(context);
        }
    }
}

#[cfg(test)]
mod tests;
