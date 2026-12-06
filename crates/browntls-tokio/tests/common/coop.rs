//! Cooperative scheduling helpers: a transport that takes no part in
//! Tokio's task budget, and checks of how the polls of a task went.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The operations Tokio lets a task complete before it must yield.
pub const BUDGET: usize = 128;

/// One direction of an in-memory connection.
#[derive(Debug, Default)]
pub struct Channel {
    pub bytes: VecDeque<u8>,
    pub closed: bool,
    pub reader: Option<Waker>,
}

/// One end of an in-memory connection that, unlike `tokio::io::duplex`,
/// takes no part in the task budget: writes always complete, and reads
/// complete whenever bytes are queued.
#[derive(Debug)]
pub struct RawPipe {
    pub incoming: Arc<Mutex<Channel>>,
    pub outgoing: Arc<Mutex<Channel>>,
    /// The most bytes one read returns.
    pub max_read: usize,
    /// How many reads returned bytes.
    pub reads: Arc<AtomicUsize>,
}

/// A connected pair; the first end's reads return at most `max_read` bytes.
pub fn raw_pair(max_read: usize) -> (RawPipe, RawPipe) {
    let a_to_b = Arc::new(Mutex::new(Channel::default()));
    let b_to_a = Arc::new(Mutex::new(Channel::default()));
    (
        RawPipe {
            incoming: b_to_a.clone(),
            outgoing: a_to_b.clone(),
            max_read,
            reads: Arc::default(),
        },
        RawPipe {
            incoming: a_to_b,
            outgoing: b_to_a,
            max_read: usize::MAX,
            reads: Arc::default(),
        },
    )
}

impl AsyncRead for RawPipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut channel = self.incoming.lock().unwrap();
        if channel.bytes.is_empty() {
            if channel.closed {
                return Poll::Ready(Ok(()));
            }
            channel.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let len = buf.remaining().min(self.max_read).min(channel.bytes.len());
        for byte in channel.bytes.drain(..len) {
            buf.put_slice(&[byte]);
        }
        self.reads.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

/// Checks how the polls of a task went: `counts` holds, for each poll, how
/// many steps it completed, and there were more steps to do than `limit`.
/// With the `coop` feature the fullest poll stops at `limit` exactly (no
/// later, and no earlier: nothing takes more than its unit); without the
/// feature some poll goes past it, since nothing stops it.
pub fn assert_budgeted(counts: &[usize], limit: usize) {
    let most = counts.iter().copied().max().unwrap();
    if cfg!(feature = "coop") {
        assert_eq!(most, limit, "the fullest poll: {counts:?}");
    } else {
        assert!(most > limit, "no poll went past {limit}: {counts:?}");
    }
}

/// Polls `future` to completion in a task of its own. Returns its output
/// and how many transport reads (counted by `reads`) each poll made.
pub async fn count_reads_per_poll<F>(future: F, reads: Arc<AtomicUsize>) -> (F::Output, Vec<usize>)
where
    F: Future + Send + 'static,
    F::Output: Send,
{
    tokio::spawn(async move {
        let mut future = Box::pin(future);
        let mut counts = Vec::new();
        let output = poll_fn(|cx| {
            let before = reads.load(Ordering::Relaxed);
            let poll = future.as_mut().poll(cx);
            counts.push(reads.load(Ordering::Relaxed) - before);
            poll
        })
        .await;
        (output, counts)
    })
    .await
    .unwrap()
}

/// Takes every unit left in the budget of the task being polled. Returns
/// how many there were.
pub fn drain_budget(cx: &mut Context<'_>) -> usize {
    let mut units = 0;
    while let Poll::Ready(unit) = tokio::task::coop::poll_proceed(cx) {
        unit.made_progress();
        units += 1;
    }
    units
}

/// Reads `len` bytes from `stream`, offering each read all of the buffer
/// that is left and reading on within one poll for as long as reads
/// complete.
pub async fn read_filling<S: AsyncRead + Unpin>(mut stream: S, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let mut filled = 0;
    poll_fn(|cx| {
        while filled < len {
            let mut buf = ReadBuf::new(&mut bytes[filled..]);
            match Pin::new(&mut stream).poll_read(cx, &mut buf) {
                Poll::Ready(result) => {
                    result.unwrap();
                    assert!(!buf.filled().is_empty(), "end of file");
                    filled += buf.filled().len();
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(())
    })
    .await;
    bytes
}

/// How the polls of a task went that read many more one-byte records than
/// the budget allows in one poll: see [`assert_budgeted`]; and the first
/// read is free in every poll, not only in the first.
pub fn assert_budgeted_in_every_poll(counts: &[usize]) {
    assert_budgeted(counts, 1 + BUDGET);
    if cfg!(feature = "coop") {
        let (_last, full) = counts.split_last().unwrap();
        assert!(full.iter().all(|&count| count == 1 + BUDGET), "{counts:?}");
    }
}

/// A TLS 1.3 record of one byte of application data.
pub const SMALL_RECORD: usize = 5 + 1 + 1 + 16;

impl AsyncWrite for RawPipe {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut channel = self.outgoing.lock().unwrap();
        channel.bytes.extend(buf);
        if let Some(waker) = channel.reader.take() {
            waker.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut channel = self.outgoing.lock().unwrap();
        channel.closed = true;
        if let Some(waker) = channel.reader.take() {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}
