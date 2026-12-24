//! The message part of `tls_tokio_pool`: `SmartContextPool` contexts
//! against a model of the contexts it keeps, and `SmartPool` queries that
//! seal and open on a runtime's threads for blocking work.
//!
//! Input: a byte for the contexts (bits 0-1 how many are kept, bit 2 the
//! default), two option bytes for the `SmartPool` (as for the query part,
//! at most two permits), a byte for its contexts (bit 0 its own pool of
//! one context), then up to 40 operations ([`MessageOp`]) ended by the byte
//! 255.
//!
//! Checked properties:
//! * a context seals and opens as a new context of its key does, in place
//!   or not; a damaged message or tag fails with `PoolError::Decrypt` and
//!   leaves zeros where the plaintext would be; a key of the wrong length
//!   is refused;
//! * the pool keeps as many contexts as a model says that evicts the one
//!   used least recently, keeps one for each key and none with a limit of
//!   zero (which contexts it keeps, the unit tests check);
//! * a query gives what a context gives for its inputs, waits while the
//!   input holds every permit, and is refused with `PoolError::Full` then
//!   exactly when as many queries as allowed wait; a query made outside a
//!   runtime fails with `PoolError::NoRuntime`;
//! * every query ends, and the pool is idle after the last one.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use browntls_tokio::pool::{
    Aead, NONCE_LEN, PoolError, SmartContext, SmartContextPool, SmartPool, SmartQuery,
    SmartQueryPermit, SmartQueryPool, TAG_LEN,
};

use super::END;
use crate::input::Input;

const MAX_OPS: usize = 40;
const MAX_CONTEXTS: usize = 4;
const MAX_QUERIES: usize = 6;
/// How long the pool may take to end its queries.
const LIMIT: Duration = Duration::from_secs(20);
const ALGORITHMS: [Aead; 5] = [
    Aead::Aes128Gcm,
    Aead::Aes256Gcm,
    Aead::ChaCha20Poly1305,
    Aead::Aes128Ccm,
    Aead::Aes256Ccm,
];
const AAD: &[u8] = b"associated data";

/// Each operation is a byte, then its arguments.
#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum MessageOp {
    /// `algorithm, key`: takes a context; bit 7 of `key` a key one byte
    /// short.
    Take,
    /// `index`: gives a context back.
    Give,
    /// `index, length, nonce, damage`: seals and opens with a context.
    Use,
    /// Clears the contexts.
    Clear,
    /// `algorithm, key, flags, priority (i8), length`: a query; bit 0 of
    /// the flags opens a sealed message, bit 1 damages it, bit 2 a key one
    /// byte short.
    Query,
    /// Takes a permit of the `SmartPool`, if one is free.
    Hold,
    /// `index`: gives a permit back.
    Release,
    /// `index, flags`: awaits a query (one poll while a permit is held),
    /// or with bit 0 drops it.
    Await,
}

const OPS: [MessageOp; 8] = [
    MessageOp::Take,
    MessageOp::Give,
    MessageOp::Use,
    MessageOp::Clear,
    MessageOp::Query,
    MessageOp::Hold,
    MessageOp::Release,
    MessageOp::Await,
];

/// The key with this number for `algorithm`, or one byte shorter.
fn key(algorithm: Aead, id: u8, short: bool) -> Vec<u8> {
    let len = algorithm.key_len() - usize::from(short);
    (0..len).map(|i| (i as u8).wrapping_mul(31) ^ id).collect()
}

fn message(len: u8) -> Vec<u8> {
    (0..usize::from(len) * 3).map(|i| (i * 7) as u8).collect()
}

/// What a new context of `algorithm` and `key` gives.
fn expected(algorithm: Aead, key: &[u8]) -> SmartContext {
    SmartContextPool::new(0)
        .context(algorithm, key)
        .expect("a key of the right length")
}

fn cx() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

pub(super) fn run(input: &mut Input<'_>) {
    let flags = input.byte();
    let contexts = if flags & 4 == 0 {
        SmartContextPool::new(usize::from(flags & 3))
    } else {
        SmartContextPool::default()
    };
    let _ = format!("{contexts:?}");
    let options = super::options(input, 2);
    let pool = if input.byte() & 1 == 0 {
        SmartPool::new(options)
    } else {
        SmartPool::with_pools(SmartQueryPool::new(options), SmartContextPool::new(1))
    };
    assert_eq!(pool.queries().options(), options);
    let _ = format!("{pool:?} {:?}", pool.contexts());
    let outside = pool.seal(Aead::Aes128Gcm, &[0; 16], [0; NONCE_LEN], AAD, AAD, 0);
    let _ = format!("{outside:?}");
    assert_eq!(block(outside), Err(PoolError::NoRuntime));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let _inside = runtime.enter();
    let mut world = World {
        model: Kept {
            max_idle: contexts.max_idle(),
            idle: Vec::new(),
        },
        contexts,
        held: Vec::new(),
        pool,
        permits: Vec::new(),
        queries: Vec::new(),
    };
    for _ in 0..MAX_OPS {
        let code = input.byte();
        if input.is_empty() || code == END {
            break;
        }
        world.step(OPS[usize::from(code) % OPS.len()], input);
        world.model.check(&world.contexts);
    }
    world.finish();
}

/// Waits for a future that is ready, or ready once a runtime's threads
/// for blocking work are done.
fn block<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let began = Instant::now();
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx()) {
            return output;
        }
        assert!(began.elapsed() < LIMIT, "a query never ended");
        std::thread::sleep(Duration::from_micros(50));
    }
}

/// The contexts the pool should keep, by algorithm and key number.
struct Kept {
    max_idle: usize,
    /// The one used last at the end.
    idle: Vec<(Aead, u8)>,
}

impl Kept {
    fn take(&mut self, context: (Aead, u8)) {
        self.idle.retain(|&kept| kept != context);
    }

    fn give(&mut self, context: (Aead, u8)) {
        if self.max_idle == 0 {
            return;
        }
        self.take(context);
        if self.idle.len() >= self.max_idle {
            self.idle.remove(0);
        }
        self.idle.push(context);
    }

    fn check(&self, contexts: &SmartContextPool) {
        assert_eq!(contexts.idle(), self.idle.len(), "kept contexts");
    }
}

struct World {
    contexts: SmartContextPool,
    model: Kept,
    held: Vec<((Aead, u8), SmartContext)>,
    pool: SmartPool,
    permits: Vec<SmartQueryPermit>,
    /// Queries and what they should give.
    queries: Vec<(SmartQuery, Result<Vec<u8>, PoolError>)>,
}

impl World {
    fn step(&mut self, op: MessageOp, input: &mut Input<'_>) {
        match op {
            MessageOp::Take => {
                let algorithm = *input.pick(&ALGORITHMS);
                let id = input.byte();
                let (short, id) = (id & 0x80 != 0, id & 3);
                let result = self.contexts.context(algorithm, &key(algorithm, id, short));
                if short {
                    assert_eq!(result.err(), Some(PoolError::InvalidKey));
                    return;
                }
                let context = result.expect("a key of the right length");
                assert_eq!(context.algorithm(), algorithm);
                let _ = format!("{context:?}");
                self.model.take((algorithm, id));
                if self.held.len() == MAX_CONTEXTS {
                    self.give(0);
                }
                self.held.push(((algorithm, id), context));
            }
            MessageOp::Give => {
                let index = usize::from(input.byte());
                if !self.held.is_empty() {
                    self.give(index % self.held.len());
                }
            }
            MessageOp::Use => {
                let index = usize::from(input.byte());
                let len = input.byte();
                let nonce = [input.byte(); NONCE_LEN];
                let damage = input.byte();
                if !self.held.is_empty() {
                    let ((algorithm, id), context) = &self.held[index % self.held.len()];
                    let fresh = expected(*algorithm, &key(*algorithm, *id, false));
                    use_context(context, &fresh, &message(len), &nonce, damage);
                }
            }
            MessageOp::Clear => {
                self.contexts.clear();
                self.model.idle.clear();
            }
            MessageOp::Query => self.query(input),
            MessageOp::Hold => {
                let mut acquire = std::pin::pin!(self.pool.queries().acquire(0));
                if let Poll::Ready(Ok(permit)) = acquire.as_mut().poll(&mut cx()) {
                    self.permits.push(permit);
                }
            }
            MessageOp::Release => {
                let index = usize::from(input.byte());
                if !self.permits.is_empty() {
                    drop(self.permits.remove(index % self.permits.len()));
                }
            }
            MessageOp::Await => {
                let index = usize::from(input.byte());
                let flags = input.byte();
                if self.queries.is_empty() {
                    return;
                }
                let (mut query, expected) = self.queries.remove(index % self.queries.len());
                if flags & 1 != 0 {
                    return drop(query);
                }
                if self.permits.is_empty() {
                    assert_eq!(block(query), expected);
                } else if let Poll::Ready(result) = Pin::new(&mut query).poll(&mut cx()) {
                    assert_eq!(result, expected);
                } else {
                    self.queries.push((query, expected));
                }
            }
        }
    }

    fn give(&mut self, index: usize) {
        let (context, _) = self.held.remove(index);
        self.model.give(context);
    }

    fn query(&mut self, input: &mut Input<'_>) {
        let algorithm = *input.pick(&ALGORITHMS);
        let id = input.byte() & 3;
        let flags = input.byte();
        let priority = i64::from(input.byte() as i8);
        let plaintext = message(input.byte());
        if self.queries.len() == MAX_QUERIES {
            return;
        }
        let nonce = [id; NONCE_LEN];
        let fresh = expected(algorithm, &key(algorithm, id, false));
        let sealed = fresh
            .seal(&nonce, AAD, &plaintext)
            .expect("a short message");
        let key = key(algorithm, id, flags & 4 != 0);
        let queries = self.pool.queries();
        let blocked = self.permits.len() == queries.options().max_running.get();
        let full = queries
            .options()
            .max_waiting
            .is_some_and(|max| queries.waiting() >= max);
        let (query, mut expected) = if flags & 1 == 0 {
            let query = self
                .pool
                .seal(algorithm, &key, nonce, AAD, plaintext, priority);
            (query, Ok(sealed))
        } else {
            let mut sealed = sealed;
            let expected = if flags & 2 == 0 {
                Ok(plaintext)
            } else {
                let at = usize::from(flags >> 3) % sealed.len();
                sealed[at] ^= 1;
                Err(PoolError::Decrypt)
            };
            (
                self.pool
                    .open(algorithm, &key, nonce, AAD, sealed, priority),
                expected,
            )
        };
        if flags & 4 != 0 {
            expected = Err(PoolError::InvalidKey);
        } else if blocked && full {
            expected = Err(PoolError::Full);
        }
        if let Err(error) = &expected {
            assert!(!error.to_string().is_empty());
        }
        let mut query = query;
        if let Poll::Ready(result) = Pin::new(&mut query).poll(&mut cx()) {
            // A free permit lets it run at once; and a full queue is only
            // certain while the input holds every permit.
            let refused = result == Err(PoolError::Full);
            assert!(result == expected || (refused && !blocked && full));
            return;
        }
        assert!(expected.is_ok() || expected == Err(PoolError::Decrypt));
        self.queries.push((query, expected));
    }

    fn finish(mut self) {
        self.permits.clear();
        for (query, expected) in self.queries.drain(..) {
            assert_eq!(block(query), expected);
        }
        let queries = self.pool.queries().clone();
        block(std::future::poll_fn(|_| {
            if (queries.running(), queries.waiting()) == (0, 0) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }));
        assert!(self.pool.contexts().idle() <= self.pool.contexts().max_idle());
        drop(self.held);
    }
}

/// Seals and opens `plaintext` with `context`, which must agree with
/// `fresh`, and damaged copies.
fn use_context(
    context: &SmartContext,
    fresh: &SmartContext,
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
    damage: u8,
) {
    let sealed = context
        .seal(nonce, AAD, plaintext)
        .expect("a short message");
    assert_eq!(
        sealed,
        fresh.seal(nonce, AAD, plaintext).expect("a short message")
    );
    let mut in_place = plaintext.to_vec();
    let tag = context
        .seal_in_place(nonce, AAD, &mut in_place)
        .expect("a short message");
    assert_eq!([&in_place[..], &tag[..]].concat(), sealed);
    assert_eq!(context.open(nonce, AAD, &sealed).as_deref(), Ok(plaintext));
    let short = &sealed[..usize::from(damage) % TAG_LEN];
    assert_eq!(context.open(nonce, AAD, short), Err(PoolError::Decrypt));
    let mut damaged = sealed.clone();
    let at = usize::from(damage) % damaged.len();
    damaged[at] ^= 0x80;
    assert_eq!(context.open(nonce, AAD, &damaged), Err(PoolError::Decrypt));
    let mut bad_tag = tag;
    bad_tag[usize::from(damage) % TAG_LEN] ^= 1;
    let result = context.open_in_place(nonce, AAD, &mut in_place, &bad_tag);
    assert_eq!(result, Err(PoolError::Decrypt));
    assert!(in_place.iter().all(|&b| b == 0), "plaintext was released");
}
