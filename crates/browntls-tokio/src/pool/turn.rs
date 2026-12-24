//! The turns of a stream in a [`SmartQueryPool`]: each read and each write
//! that may decrypt or encrypt records waits for a permit.

use std::fmt;
use std::io;
use std::task::{Context, Poll};

use super::queries::{Entered, Waiting};
use super::{SmartQueryPermit, SmartQueryPool};

/// Which operation of a stream waits. Reads and writes keep their wakers
/// apart, so that the halves of a split stream, polled by two tasks, are
/// both woken at the grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    Read = 0,
    Write = 1,
}

/// The pool of a stream, if it has one, its priority, and the place of
/// the stream in the queue.
#[derive(Default)]
pub(crate) struct QueryTurn {
    query: Option<StreamQuery>,
}

struct StreamQuery {
    pool: SmartQueryPool,
    priority: i64,
    /// One place for the reads and the writes of the stream: whichever
    /// polls first after the grant takes the permit, and the other waits
    /// again if it still has work. A permit handed to a stream is so never
    /// left with an operation that its task stopped polling, while the
    /// task waits for the other one.
    waiting: Option<Waiting>,
}

impl fmt::Debug for QueryTurn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.query {
            None => f.write_str("None"),
            Some(query) => f
                .debug_struct("QueryTurn")
                .field("priority", &query.priority)
                .field("waiting", &query.waiting.is_some())
                .finish(),
        }
    }
}

impl QueryTurn {
    /// Turns for the streams of a connector or acceptor that was given
    /// `query`.
    pub(crate) fn new(query: Option<&(SmartQueryPool, i64)>) -> Self {
        Self {
            query: query.map(|(pool, priority)| StreamQuery {
                pool: pool.clone(),
                priority: *priority,
                waiting: None,
            }),
        }
    }

    /// Sets the pool and the priority, or takes the stream out of its pool
    /// with `None`. A place in the queue is given up.
    pub(crate) fn set(&mut self, query: Option<(SmartQueryPool, i64)>) {
        *self = Self::new(query.as_ref());
    }

    /// The priority, if the stream has a pool.
    pub(crate) fn priority(&self) -> Option<i64> {
        self.query.as_ref().map(|query| query.priority)
    }

    /// Changes the priority; a stream without a pool keeps none, and
    /// `false` says so. A place in the queue is given up: the next
    /// operation waits with the new priority.
    pub(crate) fn set_priority(&mut self, priority: i64) -> bool {
        match &mut self.query {
            Some(query) => {
                query.priority = priority;
                query.waiting = None;
                true
            }
            None => false,
        }
    }

    /// The permit for one poll of `operation`: `None` at once without a
    /// pool, `Pending` while other queries go first.
    ///
    /// The error, of kind [`io::ErrorKind::QuotaExceeded`] around
    /// [`PoolError::Full`](super::PoolError::Full), leaves the stream as it
    /// was: the operation can be tried again.
    pub(crate) fn poll(
        &mut self,
        cx: &Context<'_>,
        operation: Operation,
    ) -> Poll<io::Result<Option<SmartQueryPermit>>> {
        let Some(query) = &mut self.query else {
            return Poll::Ready(Ok(None));
        };
        let waiting = match &mut query.waiting {
            Some(waiting) => waiting,
            None => match query.pool.enter(query.priority) {
                Ok(Entered::Now(permit)) => return Poll::Ready(Ok(Some(permit))),
                Ok(Entered::Waiting(waiting)) => query.waiting.insert(waiting),
                Err(err) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::QuotaExceeded, err)));
                }
            },
        };
        let permit = ready!(waiting.poll(cx, operation as usize));
        query.waiting = None;
        Poll::Ready(Ok(Some(permit)))
    }
}
