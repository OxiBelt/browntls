//! The pool of queries: which encryption or decryption goes next.

use std::collections::BTreeMap;
use std::fmt;
use std::future;
use std::mem;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use super::{PoolError, processors};

/// Which of the waiting queries goes first.
///
/// Queries of the same priority go in the order in which they came.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PriorityOrder {
    /// The one with the largest number: 10 goes before 1, and 1 before -5.
    #[default]
    Descending,
    /// The one with the smallest number: -5 goes before 1, and 1 before 10.
    Ascending,
}

impl PriorityOrder {
    /// A number that is the smaller, the earlier the priority goes.
    const fn rank(self, priority: i64) -> i64 {
        match self {
            // Unlike a negation, this has no overflow.
            Self::Descending => !priority,
            Self::Ascending => priority,
        }
    }
}

/// The options of a [`SmartQueryPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QueryOptions {
    /// The most queries that run at the same time (default: the number of
    /// processors).
    pub max_running: NonZeroUsize,
    /// The most queries that wait. One that comes when there are as many is
    /// refused with [`PoolError::Full`], whatever its priority. `None`, the
    /// default, is unlimited.
    pub max_waiting: Option<usize>,
    /// Which priority goes first (default: the largest number).
    pub order: PriorityOrder,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            max_running: processors(),
            max_waiting: None,
            order: PriorityOrder::default(),
        }
    }
}

/// Decides which encryption and decryption operations run, by their
/// priority.
///
/// A query is any piece of work that asks for a [`SmartQueryPermit`] and
/// keeps it as long as it works. When all permits are in use, queries
/// wait, and each permit that is given back goes to the waiting query that
/// is first by [`QueryOptions::order`]. A query that has its permit is
/// never interrupted.
///
/// The streams of this crate take a permit for each read and write when
/// they are given a pool (`query_pool` on the connectors and acceptors,
/// `set_query_pool` on the streams): the records that a read decrypts and
/// a write encrypts wait for their turn. Other work can take permits of
/// the same pool, and is then in the same order:
///
/// ```
/// use std::num::NonZeroUsize;
///
/// use browntls_tokio::pool::{PriorityOrder, QueryOptions, SmartQueryPool};
///
/// # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
/// let queries = SmartQueryPool::new(QueryOptions {
///     max_running: NonZeroUsize::new(2).unwrap(),
///     order: PriorityOrder::Ascending, // -5 before 1, 1 before 10
///     ..QueryOptions::default()
/// });
///
/// let permit = queries.acquire(10).await?;
/// // Encrypt or decrypt something here, then give the permit back.
/// drop(permit);
/// # Ok::<(), browntls_tokio::pool::PoolError>(())
/// # }).unwrap();
/// ```
///
/// The order is strict: while queries keep coming that go before it, a
/// query waits for ever. Where that must not happen, let the numbers depend
/// on the time as well, for example a deadline with
/// [`PriorityOrder::Ascending`].
///
/// Cloning gives another handle to the same pool.
#[derive(Clone)]
pub struct SmartQueryPool {
    shared: Arc<Shared>,
}

struct Shared {
    options: QueryOptions,
    state: Mutex<State>,
}

/// The rank of a query and the number of queries that came before it.
type Key = (i64, u64);

/// Queries wait only while all permits are in use.
struct State {
    waiting: BTreeMap<Key, Arc<Ticket>>,
    /// The permits in use, those handed to a waiting query included.
    running: usize,
    /// The number of queries that have waited.
    came: u64,
}

/// Locks `mutex`. No code of a caller runs with the lock: not a waker, not
/// the drop of a permit.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Hands the permit of a query that ended to the first query that still
    /// waits, or frees it.
    fn pass_on(self: &Arc<Self>) {
        loop {
            let mut state = lock(&self.state);
            let Some((_, ticket)) = state.waiting.pop_first() else {
                state.running -= 1;
                return;
            };
            drop(state);
            if ticket.grant(self) {
                return;
            }
            // That query left after it was taken out of the queue.
        }
    }
}

/// Where a waiting query gets its permit.
#[derive(Default)]
struct Ticket {
    slot: Mutex<Slot>,
}

#[derive(Default)]
struct Slot {
    /// The permit, from its grant until the query takes it.
    permit: Option<SmartQueryPermit>,
    /// The tasks to wake at the grant: a stream registers its reads and
    /// its writes apart, so that either of them can take the permit.
    wakers: [Option<Waker>; 2],
    /// The query left: a grant passes it by.
    left: bool,
}

impl Ticket {
    /// Gives the query a permit and wakes it; `false` if it left.
    fn grant(&self, shared: &Arc<Shared>) -> bool {
        let mut slot = lock(&self.slot);
        if slot.left {
            return false;
        }
        slot.permit = Some(SmartQueryPermit {
            shared: Arc::clone(shared),
        });
        let wakers = mem::take(&mut slot.wakers);
        drop(slot);
        wake_all(wakers);
        true
    }
}

/// Wakes `wakers`. A panic of a waker has been reported, and must not stop
/// the pool: the permits must go on.
fn wake_all(wakers: [Option<Waker>; 2]) {
    for waker in wakers.into_iter().flatten() {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| waker.wake())) {
            // Its drop could panic in turn.
            mem::forget(panic);
        }
    }
}

impl fmt::Debug for SmartQueryPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = lock(&self.shared.state);
        let (running, waiting) = (state.running, state.waiting.len());
        drop(state);
        f.debug_struct("SmartQueryPool")
            .field("options", &self.shared.options)
            .field("running", &running)
            .field("waiting", &waiting)
            .finish()
    }
}

impl Default for SmartQueryPool {
    fn default() -> Self {
        Self::new(QueryOptions::default())
    }
}

impl SmartQueryPool {
    /// A pool with `options`.
    #[must_use]
    pub fn new(options: QueryOptions) -> Self {
        Self {
            shared: Arc::new(Shared {
                options,
                state: Mutex::new(State {
                    waiting: BTreeMap::new(),
                    running: 0,
                    came: 0,
                }),
            }),
        }
    }

    /// The options of the pool.
    #[must_use]
    pub fn options(&self) -> QueryOptions {
        self.shared.options
    }

    /// The number of queries that have a permit, or have been handed one.
    #[must_use]
    pub fn running(&self) -> usize {
        lock(&self.shared.state).running
    }

    /// The number of queries that wait for a permit.
    #[must_use]
    pub fn waiting(&self) -> usize {
        lock(&self.shared.state).waiting.len()
    }

    /// Waits for a permit to run a query with this `priority`.
    ///
    /// The query comes to the pool when the future is first polled, and
    /// leaves it when the future is dropped. A permit goes to its query at
    /// once, so a future that is polled no longer, but not dropped either,
    /// may hold one back from all others.
    ///
    /// Hold the permit only for work that keeps a processor busy, not while
    /// waiting for input.
    ///
    /// # Errors
    ///
    /// [`PoolError::Full`] if there are already
    /// [`QueryOptions::max_waiting`] queries waiting.
    pub async fn acquire(&self, priority: i64) -> Result<SmartQueryPermit, PoolError> {
        match self.enter(priority)? {
            Entered::Now(permit) => Ok(permit),
            Entered::Waiting(mut waiting) => Ok(future::poll_fn(|cx| waiting.poll(cx, 0)).await),
        }
    }

    /// Takes a permit now, or puts the query in the queue.
    pub(crate) fn enter(&self, priority: i64) -> Result<Entered, PoolError> {
        let options = &self.shared.options;
        let mut state = lock(&self.shared.state);
        if state.running < options.max_running.get() {
            // Nobody waits while a permit is free.
            state.running += 1;
            drop(state);
            return Ok(Entered::Now(SmartQueryPermit {
                shared: Arc::clone(&self.shared),
            }));
        }
        if options
            .max_waiting
            .is_some_and(|max| state.waiting.len() >= max)
        {
            return Err(PoolError::Full);
        }
        let key = (options.order.rank(priority), state.came);
        state.came += 1;
        let ticket = Arc::new(Ticket::default());
        state.waiting.insert(key, Arc::clone(&ticket));
        drop(state);
        Ok(Entered::Waiting(Waiting {
            shared: Arc::clone(&self.shared),
            key,
            ticket,
            done: false,
        }))
    }
}

/// What [`SmartQueryPool::enter`] gives.
pub(crate) enum Entered {
    /// A permit was free.
    Now(SmartQueryPermit),
    /// The query waits.
    Waiting(Waiting),
}

/// A query in the queue. Dropping it takes the query out, and passes on a
/// permit that it was handed and did not take.
pub(crate) struct Waiting {
    shared: Arc<Shared>,
    key: Key,
    ticket: Arc<Ticket>,
    /// The query took its permit.
    done: bool,
}

impl Waiting {
    /// The permit once it is the query's turn. Until then, the waker of
    /// `cx` is kept in place `which` (0 or 1), and woken at the grant
    /// together with the one in the other place.
    pub(crate) fn poll(&mut self, cx: &Context<'_>, which: usize) -> Poll<SmartQueryPermit> {
        // Cloned and dropped without the lock: wakers are the caller's code.
        let waker = cx.waker().clone();
        let mut slot = lock(&self.ticket.slot);
        if let Some(permit) = slot.permit.take() {
            drop(slot);
            self.done = true;
            return Poll::Ready(permit);
        }
        let old = slot.wakers[which].replace(waker);
        drop(slot);
        drop(old);
        Poll::Pending
    }
}

impl fmt::Debug for Waiting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Waiting")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Drop for Waiting {
    /// Also wakes the tasks that wait in this place: a stream that changes
    /// its priority, say, gives up the place where its other half waits,
    /// which then has to come again.
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // If it is still there, it has not been handed a permit.
        let ticket = lock(&self.shared.state).waiting.remove(&self.key);
        let mut slot = lock(&self.ticket.slot);
        slot.left = true;
        let permit = slot.permit.take();
        let wakers = mem::take(&mut slot.wakers);
        drop(slot);
        // After the locks: the permit goes on to the next query.
        drop(permit);
        drop(ticket);
        wake_all(wakers);
    }
}

/// The right to run one query of a [`SmartQueryPool`], until it is
/// dropped.
#[must_use = "the query may run only as long as the permit is held"]
pub struct SmartQueryPermit {
    shared: Arc<Shared>,
}

impl fmt::Debug for SmartQueryPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartQueryPermit").finish_non_exhaustive()
    }
}

impl Drop for SmartQueryPermit {
    fn drop(&mut self) {
        self.shared.pass_on();
    }
}

#[cfg(test)]
mod tests;
