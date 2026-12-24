//! Whole messages, sealed and opened on the threads of tokio.

use std::fmt;
use std::future::Future;
use std::mem;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::thread;

use browntls_crypto::zeroize::Zeroizing;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use super::contexts::NONCE_LEN;
use super::queries::Place;
use super::{Aead, PoolError, QueryOptions, SmartContextPool, SmartQueryPool};

/// Seals and opens whole messages in the background, those that matter
/// most first.
///
/// [`seal`](Self::seal) and [`open`](Self::open) put a query into a
/// [`SmartQueryPool`] and return a [`SmartQuery`] to await. When its turn
/// comes, it runs on a thread for blocking work of the tokio runtime, with
/// a context of a [`SmartContextPool`]: a key used again is not expanded
/// again. Sealing and opening queries share one order, and the order of
/// any other work that takes permits of the same [`SmartQueryPool`], TLS
/// streams included.
///
/// ```
/// use browntls_tokio::pool::{Aead, QueryOptions, SmartPool};
///
/// # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
/// let pool = SmartPool::new(QueryOptions::default());
/// let key = [9; 16];
/// // A backup can wait for the answer to a request.
/// let backup = pool.seal(Aead::Aes128Gcm, &key, [1; 12], b"", vec![0; 100_000], 1);
/// let answer = pool.seal(Aead::Aes128Gcm, &key, [2; 12], b"", "hello", 10);
/// let answer = answer.await?;
/// let backup = backup.await?;
/// let opened = pool.open(Aead::Aes128Gcm, &key, [2; 12], b"", answer, 10).await?;
/// assert_eq!(opened, b"hello");
/// assert_eq!(backup.len(), 100_000 + 16);
/// # Ok::<(), browntls_tokio::pool::PoolError>(())
/// # }).unwrap();
/// ```
///
/// Each query runs in the runtime that made it. The pool counts it as
/// running from its turn on, also while the runtime has no free thread for
/// it: leave the runtime at least as many threads for blocking work
/// (`max_blocking_threads`, by default 512) as the pool runs queries, besides
/// those that other work keeps busy. A thread that ran a query takes the
/// next ones of its runtime for up to 10 ms before it hands its permit on,
/// which saves a hand-over per short message.
///
/// Cloning gives another handle to the same pool.
#[derive(Clone, Debug, Default)]
pub struct SmartPool {
    queries: SmartQueryPool,
    contexts: SmartContextPool,
}

/// Which way a query goes.
#[derive(Clone, Copy)]
enum Direction {
    Seal,
    Open,
}

impl SmartPool {
    /// A pool with `options`, which keeps as many contexts as it runs
    /// queries at the same time.
    #[must_use]
    pub fn new(options: QueryOptions) -> Self {
        Self::with_pools(
            SmartQueryPool::new(options),
            SmartContextPool::new(options.max_running.get()),
        )
    }

    /// A pool on top of `queries` and `contexts`, which other work can use
    /// as well.
    #[must_use]
    pub const fn with_pools(queries: SmartQueryPool, contexts: SmartContextPool) -> Self {
        Self { queries, contexts }
    }

    /// The queries of this pool. Work that has a permit from there counts
    /// among them.
    #[must_use]
    pub const fn queries(&self) -> &SmartQueryPool {
        &self.queries
    }

    /// The contexts of this pool.
    #[must_use]
    pub const fn contexts(&self) -> &SmartContextPool {
        &self.contexts
    }

    /// Encrypts `plaintext` with `algorithm` and `key` when it is the turn
    /// of `priority`: the ciphertext followed by the tag.
    ///
    /// The query is in the pool when this returns, whether it is awaited or
    /// not. The key is copied, and the copy wiped once the query ran or
    /// left; the inputs can be anything that owns bytes, such as a
    /// `Vec<u8>`, an `Arc<[u8]>` or a `&'static [u8]`. Never use a nonce
    /// twice with one key.
    ///
    /// The context of the key, the key itself included, stays in
    /// [`contexts`](Self::contexts) for the next query with that key, until
    /// the pool makes room or is cleared: call
    /// `contexts().clear()` when a key must leave memory.
    pub fn seal<A, T>(
        &self,
        algorithm: Aead,
        key: &[u8],
        nonce: [u8; NONCE_LEN],
        aad: A,
        plaintext: T,
        priority: i64,
    ) -> SmartQuery
    where
        A: AsRef<[u8]> + Send + 'static,
        T: AsRef<[u8]> + Send + 'static,
    {
        self.submit(
            Direction::Seal,
            algorithm,
            key,
            nonce,
            aad,
            plaintext,
            priority,
        )
    }

    /// Decrypts `sealed`, a ciphertext followed by its tag, when it is the
    /// turn of `priority`; see [`seal`](Self::seal).
    pub fn open<A, T>(
        &self,
        algorithm: Aead,
        key: &[u8],
        nonce: [u8; NONCE_LEN],
        aad: A,
        sealed: T,
        priority: i64,
    ) -> SmartQuery
    where
        A: AsRef<[u8]> + Send + 'static,
        T: AsRef<[u8]> + Send + 'static,
    {
        self.submit(
            Direction::Open,
            algorithm,
            key,
            nonce,
            aad,
            sealed,
            priority,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit<A, T>(
        &self,
        direction: Direction,
        algorithm: Aead,
        key: &[u8],
        nonce: [u8; NONCE_LEN],
        aad: A,
        input: T,
        priority: i64,
    ) -> SmartQuery
    where
        A: AsRef<[u8]> + Send + 'static,
        T: AsRef<[u8]> + Send + 'static,
    {
        if key.len() != algorithm.key_len() {
            return SmartQuery::failed(PoolError::InvalidKey);
        }
        let Ok(runtime) = Handle::try_current() else {
            return SmartQuery::failed(PoolError::NoRuntime);
        };
        let (reply, result) = oneshot::channel::<thread::Result<Done>>();
        let contexts = self.contexts.clone();
        let key = Zeroizing(key.to_vec());
        let job = Box::new(move || {
            let cancelled = reply.is_closed();
            // The inputs are dropped in there too: their drops are the
            // caller's code.
            let done = catch_unwind(AssertUnwindSafe(move || {
                if cancelled {
                    drop((aad, input));
                    return Err(PoolError::NotRun);
                }
                let context = contexts.context(algorithm, &key)?;
                let output = match direction {
                    Direction::Seal => context.seal(&nonce, aad.as_ref(), input.as_ref()),
                    Direction::Open => context.open(&nonce, aad.as_ref(), input.as_ref()),
                };
                output.map(Zeroizing)
            }));
            // Its drop could panic in turn.
            if let Err(Err(panic)) = reply.send(done) {
                mem::forget(panic);
            }
        });
        match self.queries.enter_job(priority, runtime, job) {
            Ok(place) => SmartQuery {
                state: State::Entered {
                    result,
                    _place: place,
                },
            },
            Err(error) => SmartQuery::failed(error),
        }
    }
}

type Done = Result<Zeroizing<Vec<u8>>, PoolError>;

/// A query of a [`SmartPool`]: a future of the sealed or opened bytes.
///
/// Dropping it cancels the query: one that waits leaves the pool at once,
/// and one that runs is not stopped, but its result is wiped if not taken.
///
/// # Errors
///
/// [`PoolError::Decrypt`] if an opened message is not authentic,
/// [`PoolError::InvalidKey`] and [`PoolError::InvalidLength`] for inputs
/// the algorithm refuses; the other errors say that the query did not run.
///
/// # Panics
///
/// If the query panics, which only the methods of its inputs should ever
/// do, awaiting it panics as well. Like many futures, it may also panic if
/// it is polled again after it has given its result.
#[must_use = "dropping a query cancels it"]
pub struct SmartQuery {
    state: State,
}

enum State {
    Entered {
        result: oneshot::Receiver<thread::Result<Done>>,
        /// Takes the query out of the queue when it is dropped.
        _place: Place,
    },
    Failed(PoolError),
}

impl SmartQuery {
    const fn failed(error: PoolError) -> Self {
        Self {
            state: State::Failed(error),
        }
    }
}

impl fmt::Debug for SmartQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartQuery").finish_non_exhaustive()
    }
}

impl Future for SmartQuery {
    type Output = Result<Vec<u8>, PoolError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = match &mut self.get_mut().state {
            State::Entered { result, .. } => ready!(Pin::new(result).poll(cx)),
            State::Failed(error) => return Poll::Ready(Err(error.clone())),
        };
        Poll::Ready(match result {
            Ok(Ok(done)) => done.map(|mut output| mem::take(&mut output.0)),
            Ok(Err(panic)) => resume_unwind(panic),
            Err(_) => Err(PoolError::NotRun),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use browntls_crypto::zeroize::Zeroize;

    use super::*;

    struct WipeFlag(Arc<AtomicBool>);

    impl Zeroize for WipeFlag {
        fn zeroize(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn queued_done_owns_zeroizing_output() {
        let done: Done = Ok(Zeroizing(vec![0x42; 16]));
        let (reply, result) = oneshot::channel::<thread::Result<Done>>();
        reply.send(Ok(done)).unwrap();
        drop(result);
    }

    #[test]
    fn completed_unread_reply_zeroizes_its_payload() {
        let wiped = Arc::new(AtomicBool::new(false));
        let (reply, result) = oneshot::channel::<Zeroizing<WipeFlag>>();
        reply.send(Zeroizing(WipeFlag(wiped.clone()))).unwrap();
        assert!(!wiped.load(Ordering::SeqCst));
        drop(result);
        assert!(wiped.load(Ordering::SeqCst));
    }

    #[test]
    fn closed_reply_zeroizes_its_payload() {
        let wiped = Arc::new(AtomicBool::new(false));
        let (reply, result) = oneshot::channel::<Zeroizing<WipeFlag>>();
        drop(result);
        drop(reply.send(Zeroizing(WipeFlag(wiped.clone()))));
        assert!(wiped.load(Ordering::SeqCst));
    }
}
