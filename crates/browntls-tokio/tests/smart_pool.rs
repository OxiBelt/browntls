//! `SmartPool`: whole messages sealed and opened on Tokio's threads for
//! blocking work, by priority.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use browntls_tokio::pool::{
    Aead, PoolError, PriorityOrder, QueryOptions, SmartContextPool, SmartPool, SmartQuery,
    SmartQueryPool,
};
use tokio::task::yield_now;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);
const KEY: [u8; 32] = [0x42; 32];

fn one_at_a_time(order: PriorityOrder, max_waiting: Option<usize>) -> SmartPool {
    SmartPool::new(QueryOptions {
        max_running: NonZeroUsize::MIN,
        max_waiting,
        order,
    })
}

/// A plaintext that records when a query reads it.
struct Logged {
    id: i64,
    log: Arc<Mutex<Vec<i64>>>,
}

impl AsRef<[u8]> for Logged {
    fn as_ref(&self) -> &[u8] {
        self.log.lock().unwrap().push(self.id);
        b"logged"
    }
}

/// The thread that ran the last query frees its permit only after the
/// query has its result.
async fn until_idle(queries: &SmartQueryPool) {
    timeout(LIMIT, async {
        while (queries.running(), queries.waiting()) != (0, 0) {
            yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn until_waiting(queries: &SmartQueryPool, n: usize) {
    timeout(LIMIT, async {
        while queries.waiting() != n {
            yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn a_completed_open_can_be_dropped_before_it_is_polled() {
    let pool = SmartPool::new(QueryOptions::default());
    let nonce = [3; 12];
    let sealed = pool
        .seal(Aead::Aes128Gcm, &KEY[..16], nonce, b"", b"secret", 0)
        .await
        .unwrap();
    until_idle(pool.queries()).await;

    let unread = pool.open(Aead::Aes128Gcm, &KEY[..16], nonce, b"", sealed.clone(), 0);
    until_idle(pool.queries()).await;
    drop(unread);

    let opened = pool
        .open(Aead::Aes128Gcm, &KEY[..16], nonce, b"", sealed, 0)
        .await
        .unwrap();
    assert_eq!(opened, b"secret");
}

struct PausedOpen {
    sealed: Vec<u8>,
    entered: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
}

impl AsRef<[u8]> for PausedOpen {
    fn as_ref(&self) -> &[u8] {
        self.entered.store(true, Ordering::Release);
        let deadline = std::time::Instant::now() + LIMIT;
        while !self.release.load(Ordering::Acquire) {
            assert!(
                std::time::Instant::now() < deadline,
                "open was not released"
            );
            std::thread::yield_now();
        }
        &self.sealed
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_running_open_finishes_after_its_query_is_dropped() {
    let pool = SmartPool::new(QueryOptions::default());
    let nonce = [4; 12];
    let sealed = pool
        .seal(Aead::Aes128Gcm, &KEY[..16], nonce, b"", b"secret", 0)
        .await
        .unwrap();
    until_idle(pool.queries()).await;

    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let query = pool.open(
        Aead::Aes128Gcm,
        &KEY[..16],
        nonce,
        b"",
        PausedOpen {
            sealed: sealed.clone(),
            entered: entered.clone(),
            release: release.clone(),
        },
        0,
    );
    timeout(LIMIT, async {
        while !entered.load(Ordering::Acquire) {
            yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(query);
    release.store(true, Ordering::Release);
    until_idle(pool.queries()).await;

    let opened = pool
        .open(Aead::Aes128Gcm, &KEY[..16], nonce, b"", sealed, 0)
        .await
        .unwrap();
    assert_eq!(opened, b"secret");
}

#[tokio::test(flavor = "current_thread")]
async fn aborting_a_task_drops_its_completed_unpolled_open() {
    let pool = SmartPool::new(QueryOptions::default());
    let nonce = [5; 12];
    let sealed = pool
        .seal(Aead::Aes128Gcm, &KEY[..16], nonce, b"", b"secret", 0)
        .await
        .unwrap();
    until_idle(pool.queries()).await;

    let query = pool.open(Aead::Aes128Gcm, &KEY[..16], nonce, b"", sealed, 0);
    let (entered, started) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        entered.send(()).unwrap();
        std::future::pending::<()>().await;
        drop(query);
    });
    started.await.unwrap();
    until_idle(pool.queries()).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_round_trip_with_every_algorithm() {
    let pool = SmartPool::new(QueryOptions::default());
    for algorithm in [
        Aead::Aes128Gcm,
        Aead::Aes256Gcm,
        Aead::ChaCha20Poly1305,
        Aead::Aes128Ccm,
        Aead::Aes256Ccm,
    ] {
        let key = &KEY[..algorithm.key_len()];
        let message: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
        let sealed = pool
            .seal(algorithm, key, [5; 12], b"aad", message.clone(), 0)
            .await
            .unwrap();
        let opened = pool
            .open(algorithm, key, [5; 12], &b"aad"[..], sealed.clone(), 0)
            .await
            .unwrap();
        assert_eq!(opened, message);
        let mut bad = sealed;
        bad[100] ^= 0x80;
        let result = pool.open(algorithm, key, [5; 12], b"aad", bad, 0).await;
        assert_eq!(result, Err(PoolError::Decrypt));
    }
    // The contexts were kept, one per key and algorithm.
    assert_eq!(pool.contexts().idle(), 5.min(pool.contexts().max_idle()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_run_by_priority_in_either_order() {
    for (order, expected) in [
        (PriorityOrder::Descending, [9, 4, 4, 0, -6]),
        (PriorityOrder::Ascending, [-6, 0, 4, 4, 9]),
    ] {
        let pool = one_at_a_time(order, None);
        let permit = pool.queries().acquire(i64::MAX).await.unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let queries: Vec<_> = [4, -6, 9, 0, 4]
            .into_iter()
            .map(|id| {
                let plaintext = Logged {
                    id,
                    log: log.clone(),
                };
                pool.seal(Aead::Aes256Gcm, &KEY, [0; 12], b"", plaintext, id)
            })
            .collect();
        until_waiting(pool.queries(), 5).await;
        assert!(log.lock().unwrap().is_empty());
        drop(permit);
        for query in queries {
            assert_eq!(timeout(LIMIT, query).await.unwrap().unwrap().len(), 6 + 16);
        }
        assert_eq!(*log.lock().unwrap(), expected);
        until_idle(pool.queries()).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn refusals() {
    let pool = one_at_a_time(PriorityOrder::default(), Some(1));
    let short = pool.seal(Aead::Aes256Gcm, &KEY[..31], [0; 12], b"", b"x", 0);
    assert_eq!(short.await, Err(PoolError::InvalidKey));
    let permit = pool.queries().acquire(0).await.unwrap();
    let waiting = pool.seal(Aead::Aes256Gcm, &KEY, [0; 12], b"", b"x", 0);
    let full = pool.seal(Aead::Aes256Gcm, &KEY, [0; 12], b"", b"x", 100);
    assert_eq!(full.await, Err(PoolError::Full));
    // A query that is dropped leaves the queue.
    assert_eq!(pool.queries().waiting(), 1);
    drop(waiting);
    assert_eq!(pool.queries().waiting(), 0);
    drop(permit);
    let too_long = pool.seal(
        Aead::Aes128Ccm,
        &KEY[..16],
        [0; 12],
        b"",
        vec![0; 1 << 24],
        0,
    );
    assert_eq!(too_long.await, Err(PoolError::InvalidLength));
    let short = pool.open(Aead::Aes128Ccm, &KEY[..16], [0; 12], b"", vec![0; 15], 0);
    assert_eq!(short.await, Err(PoolError::Decrypt));
}

#[test]
fn a_query_needs_a_runtime() {
    let pool = SmartPool::default();
    let query = pool.seal(Aead::ChaCha20Poly1305, &KEY, [0; 12], b"", b"x", 0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    assert_eq!(runtime.block_on(query), Err(PoolError::NoRuntime));
}

#[test]
fn queries_of_a_runtime_that_shut_down_do_not_run_and_hold_nobody_up() {
    let pool = one_at_a_time(PriorityOrder::default(), None);
    let gone = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let live = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_time()
        .build()
        .unwrap();
    let permit = live.block_on(pool.queries().acquire(0)).unwrap();
    // Enough to overflow the stack, if each one that cannot start passed
    // its permit on from inside the one before.
    let queries: Vec<_> = {
        let _inside = gone.enter();
        (0..20_000)
            .map(|_| pool.seal(Aead::Aes128Gcm, &KEY[..16], [0; 12], b"", b"x", 0))
            .collect()
    };
    let last = {
        let _inside = live.enter();
        pool.seal(Aead::Aes128Gcm, &KEY[..16], [0; 12], b"", b"x", -1)
    };
    drop(gone);
    drop(permit);
    live.block_on(async {
        for query in queries {
            assert_eq!(query.await, Err(PoolError::NotRun));
        }
        assert_eq!(timeout(LIMIT, last).await.unwrap().unwrap().len(), 17);
        until_idle(pool.queries()).await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_that_panics_panics_its_caller_only() {
    struct Panics;
    impl AsRef<[u8]> for Panics {
        fn as_ref(&self) -> &[u8] {
            panic!("in the plaintext");
        }
    }
    let pool = one_at_a_time(PriorityOrder::default(), None);
    let query = pool.seal(Aead::Aes128Gcm, &KEY[..16], [0; 12], b"", Panics, 0);
    let result = tokio::spawn(query).await;
    assert!(result.unwrap_err().is_panic());
    // A context a panic went through is not kept.
    assert_eq!(pool.contexts().idle(), 0);
    let fine = pool.seal(Aead::Aes128Gcm, &KEY[..16], [0; 12], b"", b"x", 0);
    assert_eq!(fine.await.unwrap().len(), 17);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_pools_are_one_order() {
    let queries = SmartQueryPool::new(QueryOptions {
        max_running: NonZeroUsize::MIN,
        ..QueryOptions::default()
    });
    let pool = SmartPool::with_pools(queries.clone(), SmartContextPool::new(1));
    let permit = queries.acquire(0).await.unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let low = pool.seal(
        Aead::Aes128Gcm,
        &KEY[..16],
        [0; 12],
        b"",
        Logged {
            id: 1,
            log: log.clone(),
        },
        1,
    );
    let other = {
        let queries = queries.clone();
        let log = log.clone();
        tokio::spawn(async move {
            let _permit = queries.acquire(5).await.unwrap();
            log.lock().unwrap().push(5);
        })
    };
    until_waiting(&queries, 2).await;
    drop(permit);
    low.await.unwrap();
    other.await.unwrap();
    assert_eq!(*log.lock().unwrap(), [5, 1]);
}

/// The runtime of each query that ran, and the name of its thread.
type Threads = Arc<Mutex<Vec<(&'static str, Option<String>)>>>;

/// A plaintext that records the thread that reads it.
struct Where {
    runtime: &'static str,
    log: Threads,
}

impl AsRef<[u8]> for Where {
    fn as_ref(&self) -> &[u8] {
        let thread = std::thread::current().name().map(str::to_owned);
        self.log.lock().unwrap().push((self.runtime, thread));
        b"where"
    }
}

#[test]
fn a_thread_runs_only_the_queries_of_its_own_runtime() {
    let pool = one_at_a_time(PriorityOrder::default(), None);
    let named = |name: &'static str| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name(name)
            .enable_time()
            .build()
            .unwrap()
    };
    let runtimes = [("pool-a", named("pool-a")), ("pool-b", named("pool-b"))];
    let permit = runtimes[0].1.block_on(pool.queries().acquire(0)).unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    // In the order of their priorities: a, b, a. The thread that runs the
    // first must leave the second to a thread of the other runtime.
    let queries: Vec<_> = [(0, 3), (1, 2), (0, 1)]
        .into_iter()
        .map(|(which, priority)| {
            let (name, runtime) = &runtimes[which];
            let _inside = runtime.enter();
            let plaintext = Where {
                runtime: name,
                log: log.clone(),
            };
            let query = pool.seal(
                Aead::Aes128Gcm,
                &KEY[..16],
                [0; 12],
                b"",
                plaintext,
                priority,
            );
            (which, query)
        })
        .collect();
    drop(permit);
    for (which, query) in queries {
        let sealed = runtimes[which].1.block_on(timeout_query(query)).unwrap();
        assert_eq!(sealed.len(), 5 + 16);
    }
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 3);
    for (runtime, thread) in log.iter() {
        assert_eq!(
            thread.as_deref(),
            Some(*runtime),
            "a query ran on another runtime"
        );
    }
}

async fn timeout_query(query: SmartQuery) -> Result<Vec<u8>, PoolError> {
    timeout(LIMIT, query).await.unwrap()
}
