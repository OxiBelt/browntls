//! `browntls_tokio::pool`: the queries of a `SmartQueryPool` against a model
//! of their order, then AEAD contexts and messages sealed and opened in
//! turns, then TLS streams that take their turns in a pool.
//!
//! Input: two option bytes for the first pool (bits 0-1 of the first byte
//! the permits less one, bit 2 the ascending order; the second byte, if
//! below 4, the most queries that wait), up to 48 query operations
//! ([`QueryOp`]) ended by the byte 255, then the message part
//! (`messages.rs`), then the stream part (`streams.rs`).
//!
//! The futures are polled with a no-op waker, one poll per operation.
//!
//! Checked properties:
//! * a permit goes to the waiting query that is first by its priority (the
//!   largest number, or the smallest in ascending order) and, among equal
//!   priorities, by its arrival; never to a query that left;
//! * a query is refused with `PoolError::Full` exactly when as many queries
//!   as allowed wait, and runs at once exactly when a permit is free;
//! * the pool's counts of running and waiting queries agree with the
//!   model, and both are zero once every permit and query is dropped;
//! * on the messages (`messages.rs`): contexts agree with new ones and
//!   are kept as modelled; queries give what a context gives;
//! * on the streams (`streams.rs`): everything written arrives, in order,
//!   whatever the turns, priorities and pools the input gives the streams;
//!   a full queue fails an operation only as documented;
//! * nothing panics, and no poll loops forever.

mod messages;
mod seeds;
mod streams;

use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use browntls_tokio::pool::{
    PoolError, PriorityOrder, QueryOptions, SmartQueryPermit, SmartQueryPool,
};

use crate::input::Input;
pub use seeds::seeds;

const MAX_QUERY_OPS: usize = 48;
const MAX_FUTURES: usize = 6;
/// Ends the query part of the input.
const END: u8 = 255;

/// Each operation is a byte, then its arguments.
#[derive(Clone, Copy)]
#[repr(u8)]
enum QueryOp {
    /// `priority (i8)`: a new `acquire`, polled once.
    Acquire,
    /// `slot`: one poll of a waiting `acquire`.
    Poll,
    /// `slot`: drops a waiting `acquire`.
    Leave,
    /// `index`: drops a permit.
    Release,
}

const QUERY_OPS: [QueryOp; 4] = [
    QueryOp::Acquire,
    QueryOp::Poll,
    QueryOp::Leave,
    QueryOp::Release,
];

/// The `tls_tokio_pool` fuzz target.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let options = options(&mut input, 4);
    queries(options, &mut input);
    messages::run(&mut input);
    streams::run(&mut input);
}

/// Pool options from two bytes: up to `max_running` permits.
fn options(input: &mut Input<'_>, max_running: usize) -> QueryOptions {
    let flags = input.byte();
    let waiting = input.byte();
    QueryOptions {
        max_running: NonZeroUsize::new(usize::from(flags & 3) % max_running + 1)
            .unwrap_or(NonZeroUsize::MIN),
        max_waiting: (waiting < 4).then_some(usize::from(waiting)),
        order: if flags & 4 == 0 {
            PriorityOrder::Descending
        } else {
            PriorityOrder::Ascending
        },
    }
}

type Acquire<'a> = Pin<Box<dyn Future<Output = Result<SmartQueryPermit, PoolError>> + 'a>>;

/// What the pool should do.
struct Model {
    options: QueryOptions,
    /// Permits in use, those handed to a waiting query included.
    running: usize,
    /// Waiting queries: rank, arrival, id.
    waiting: Vec<(i64, u64, usize)>,
    /// Queries handed a permit that they have not taken.
    granted: Vec<usize>,
    came: u64,
}

impl Model {
    fn rank(&self, priority: i64) -> i64 {
        match self.options.order {
            PriorityOrder::Descending => !priority,
            PriorityOrder::Ascending => priority,
        }
    }

    /// A permit is given back.
    fn release(&mut self) {
        let first = (0..self.waiting.len()).min_by_key(|&i| (self.waiting[i].0, self.waiting[i].1));
        match first {
            Some(i) => {
                let (_, _, id) = self.waiting.remove(i);
                self.granted.push(id);
            }
            None => self.running -= 1,
        }
    }

    fn check(&self, pool: &SmartQueryPool) {
        assert_eq!(pool.running(), self.running, "running queries");
        assert_eq!(pool.waiting(), self.waiting.len(), "waiting queries");
        assert!(self.running <= self.options.max_running.get());
    }
}

fn poll(acquire: &mut Acquire<'_>) -> Poll<Result<SmartQueryPermit, PoolError>> {
    acquire
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

/// The query part: operations on one pool, against the model.
fn queries(options: QueryOptions, input: &mut Input<'_>) {
    let pool = SmartQueryPool::new(options);
    assert_eq!(pool.options(), options);
    let _ = format!("{pool:?}");
    let mut model = Model {
        options,
        running: 0,
        waiting: Vec::new(),
        granted: Vec::new(),
        came: 0,
    };
    let mut futures: Vec<(usize, Acquire<'_>)> = Vec::new();
    let mut permits: Vec<SmartQueryPermit> = Vec::new();
    let mut next_id = 0;
    for _ in 0..MAX_QUERY_OPS {
        let code = input.byte();
        if input.is_empty() || code == END {
            break;
        }
        match QUERY_OPS[usize::from(code) % QUERY_OPS.len()] {
            QueryOp::Acquire => {
                let priority = i64::from(input.byte() as i8);
                if futures.len() == MAX_FUTURES {
                    continue;
                }
                let mut acquire: Acquire<'_> = Box::pin(pool.acquire(priority));
                let result = poll(&mut acquire);
                if model.running < options.max_running.get() {
                    let Poll::Ready(Ok(permit)) = result else {
                        panic!("a free permit was not taken");
                    };
                    let _ = format!("{permit:?}");
                    model.running += 1;
                    permits.push(permit);
                } else if options
                    .max_waiting
                    .is_some_and(|max| model.waiting.len() >= max)
                {
                    assert!(matches!(result, Poll::Ready(Err(PoolError::Full))));
                    assert!(!PoolError::Full.to_string().is_empty());
                } else {
                    assert!(result.is_pending(), "a query did not wait");
                    model
                        .waiting
                        .push((model.rank(priority), model.came, next_id));
                    model.came += 1;
                    futures.push((next_id, acquire));
                    next_id += 1;
                }
            }
            QueryOp::Poll => {
                let slot = input.byte();
                if futures.is_empty() {
                    continue;
                }
                let i = usize::from(slot) % futures.len();
                let id = futures[i].0;
                match poll(&mut futures[i].1) {
                    Poll::Ready(Ok(permit)) => {
                        let at = model.granted.iter().position(|&g| g == id);
                        let Some(at) = at else {
                            panic!("a permit went to a query out of turn");
                        };
                        model.granted.remove(at);
                        permits.push(permit);
                        drop(futures.remove(i));
                    }
                    Poll::Ready(Err(err)) => panic!("a waiting query failed: {err}"),
                    Poll::Pending => {
                        assert!(!model.granted.contains(&id), "a granted query waits");
                    }
                }
            }
            QueryOp::Leave => {
                let slot = input.byte();
                if futures.is_empty() {
                    continue;
                }
                let (id, acquire) = futures.remove(usize::from(slot) % futures.len());
                drop(acquire);
                if let Some(at) = model.granted.iter().position(|&g| g == id) {
                    model.granted.remove(at);
                    model.release();
                } else {
                    model.waiting.retain(|&(_, _, w)| w != id);
                }
            }
            QueryOp::Release => {
                let index = input.byte();
                if permits.is_empty() {
                    continue;
                }
                drop(permits.remove(usize::from(index) % permits.len()));
                model.release();
            }
        }
        model.check(&pool);
    }
    drop(futures);
    drop(permits);
    assert_eq!((pool.running(), pool.waiting()), (0, 0), "the pool is idle");
}
