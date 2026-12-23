//! Pools that decide which encryption and decryption operations go first.
//!
//! An operation, here a *query*, has a priority, a number. When there are
//! more queries than may run at the same time, the one with the largest
//! number goes first, or the one with the smallest ([`PriorityOrder`]).
//! Queries of the same priority go in the order in which they came.
//!
//! | Level | Type | What it does |
//! |---|---|---|
//! | high | [`SmartPool`] | seals and opens whole messages in the background: give it the input, await the output |
//! | low | [`SmartQueryPool`] | tells any work when it is its turn: the reads and writes of TLS streams, or the application's own |
//! | low | [`SmartContextPool`] | lends AEAD contexts, keys expanded once and used again, and the record buffers of unbuffered streams |
//!
//! [`SmartPool`] is made of the other two. They can also be shared: TLS
//! streams in the [`SmartQueryPool`] of a [`SmartPool`] are in one order
//! with its messages.
//!
//! [`SmartQueryPool`] hands out the permits. The streams of this crate,
//! buffered and [unbuffered](crate::unbuffered), take one for each read and
//! each write once they are given a pool, with the priority of the stream:
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use browntls_tokio::browntls::ServerConfig;
//! use browntls_tokio::pool::{QueryOptions, SmartQueryPool};
//! use browntls_tokio::TlsAcceptor;
//! use tokio::net::TcpStream;
//!
//! # async fn run(config: Arc<ServerConfig>, tcp: TcpStream) -> std::io::Result<()> {
//! let queries = SmartQueryPool::new(QueryOptions::default());
//! // Interactive connections before bulk transfers.
//! let interactive = TlsAcceptor::from(config.clone()).query_pool(queries.clone(), 10);
//! let bulk = TlsAcceptor::from(config).query_pool(queries, 1);
//! let mut tls = interactive.accept(tcp).await?;
//! // A stream can change its priority later.
//! tls.set_query_priority(5);
//! # let _ = bulk;
//! # Ok(())
//! # }
//! ```
//!
//! # What waits for a turn
//!
//! A permit covers one poll of a stream's `poll_read`, `poll_fill_buf`,
//! `poll_write` or `poll_write_vectored`: the records that the read
//! decrypts, or that the write encrypts, and the transport I/O of that
//! poll. It is given back when the poll returns, so a stream holds none
//! while it waits for its transport or for the application. A read that
//! finds no input took a turn all the same. Handshakes, flushes and
//! `shutdown` (which encrypts `close_notify` only) do not wait.
//!
//! Priorities decide which *stream* goes first, never which record of a
//! stream: each direction of a connection protects its records in the
//! order of their sequence numbers, which no pool changes. Two operations
//! of one stream, a read and a write, share one place in the queue:
//! whichever is polled first after the grant takes the permit.
//!
//! Refreshing the traffic keys, heartbeat requests and the early-data
//! readers do not wait either.
//!
//! A permit goes to its stream at once. **A stream that waits for its turn
//! and is then not polled again, and not dropped either, keeps that permit
//! from every other query of the pool** until it is polled or dropped: with
//! one permit, the whole pool stops. That happens when a read or write
//! that waits is given up while the stream lives on, for example a read
//! inside `tokio::time::timeout` or a `select!` branch, or a waiting read
//! half that is dropped while its write half lives. Poll such a stream
//! again soon (the next read or write does), drop it, or take it out of the
//! pool first (`set_query_pool(None)`).
//!
//! When [`QueryOptions::max_waiting`] queries already wait, the operation
//! fails with [`io::ErrorKind::QuotaExceeded`] around [`PoolError::Full`],
//! and leaves the stream as it was: it can be tried again. Helpers that
//! make several polls, such as `write_all`, `read_exact` and `io::copy`,
//! lose what they did before the error, so a retry of `write_all` may
//! send its first part twice: leave `max_waiting` unbounded for streams
//! used that way, or write with single calls.
//!
//! # Kernel TLS
//!
//! A connection handed to the kernel ([`crate::kernel`],
//! `browntls-ktls`) has its records protected by the kernel, which no pool
//! of this crate reaches: kernel TLS offload is not supported. A stream
//! leaves its pool when `into_kernel_handoff` is called, and the handoff
//! futures do not wait for a turn.
//!
//! [`io::ErrorKind::QuotaExceeded`]: std::io::ErrorKind::QuotaExceeded

use std::fmt;
use std::num::NonZeroUsize;
use std::thread;

mod contexts;
mod jobs;
mod queries;
pub(crate) mod turn;

pub use contexts::{Aead, NONCE_LEN, SmartContext, SmartContextPool, TAG_LEN};
pub use jobs::{SmartPool, SmartQuery};
pub use queries::{PriorityOrder, QueryOptions, SmartQueryPermit, SmartQueryPool};

/// Why a query of a pool has no result.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PoolError {
    /// As many queries as [`QueryOptions::max_waiting`] were waiting.
    Full,
    /// The key does not have the length of the algorithm's keys.
    InvalidKey,
    /// The message is longer than the algorithm allows.
    InvalidLength,
    /// The message or its associated data is not authentic; nothing of it
    /// was released.
    Decrypt,
    /// The query was not made in the context of a tokio runtime.
    NoRuntime,
    /// The tokio runtime did not run the query: it shut down first.
    NotRun,
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("too many queries are waiting"),
            Self::InvalidKey => f.write_str("the key does not fit the algorithm"),
            Self::InvalidLength => f.write_str("the message is too long for the algorithm"),
            Self::Decrypt => f.write_str("the message is not authentic"),
            Self::NoRuntime => f.write_str("no tokio runtime runs the caller of the pool"),
            Self::NotRun => f.write_str("the tokio runtime did not run the query"),
        }
    }
}

impl std::error::Error for PoolError {}

/// The number of processors, or 1 if the system does not tell.
fn processors() -> NonZeroUsize {
    thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)
}
