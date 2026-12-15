//! A transport whose reads stop after a byte budget and whose writes can
//! be held back, for the kernel handoff tests, and reads that do not wait.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

/// What a [`Gated`] transport lets through.
pub struct GateState {
    /// Bytes the reader may still take; `None` is no limit.
    read_budget: Option<usize>,
    /// Reads fail with `ConnectionReset` once the budget is spent.
    reset_when_spent: bool,
    /// Reads report end of file, whatever is still on the way.
    cut: bool,
    /// Whether writes go through.
    write_open: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

/// The test's handle on a [`Gated`] transport.
#[derive(Clone)]
pub struct Gate(Arc<Mutex<GateState>>);

impl Gate {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(GateState {
            read_budget: None,
            reset_when_spent: false,
            cut: false,
            write_open: true,
            read_waker: None,
            write_waker: None,
        })))
    }

    /// Lets the reader take `budget` more bytes (`None`: everything).
    pub fn allow_read(&self, budget: Option<usize>) {
        let mut state = self.0.lock().unwrap();
        state.read_budget = budget;
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
    }

    /// Makes reads fail once the byte budget is spent, instead of waiting.
    pub fn reset_when_spent(&self) {
        self.0.lock().unwrap().reset_when_spent = true;
    }

    /// Ends the reader's side of the transport here.
    pub fn cut(&self) {
        let mut state = self.0.lock().unwrap();
        state.cut = true;
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
    }

    pub fn set_write_open(&self, open: bool) {
        let mut state = self.0.lock().unwrap();
        state.write_open = open;
        if let Some(waker) = state.write_waker.take() {
            waker.wake();
        }
    }
}

/// A transport whose reads stop after a byte budget and whose writes can be
/// held back, to leave a connection with a part of a record or with
/// records it could not write.
pub struct Gated<IO = DuplexStream> {
    pub inner: IO,
    pub gate: Gate,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Gated<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let gate = self.gate.clone();
        let mut state = gate.0.lock().unwrap();
        if state.cut {
            return Poll::Ready(Ok(()));
        }
        let take = match state.read_budget {
            Some(0) if state.reset_when_spent => {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            Some(0) => {
                state.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Some(budget) => buf.remaining().min(budget),
            None => buf.remaining(),
        };
        let mut limited = ReadBuf::new(buf.initialize_unfilled_to(take));
        let result = Pin::new(&mut self.inner).poll_read(cx, &mut limited);
        let n = limited.filled().len();
        buf.advance(n);
        if let Some(budget) = &mut state.read_budget {
            *budget -= n;
        }
        result
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Gated<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        {
            let mut state = self.gate.0.lock().unwrap();
            if !state.write_open {
                state.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Whatever the transport has ready now, without waiting.
pub async fn read_available<R: AsyncRead + Unpin>(io: &mut R) -> Vec<u8> {
    let mut out = Vec::new();
    poll_fn(|cx| {
        loop {
            let mut chunk = [0u8; 4096];
            let mut buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut *io).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                    out.extend_from_slice(buf.filled());
                }
                _ => return Poll::Ready(()),
            }
        }
    })
    .await;
    out
}

/// Polls a read once and expects it to wait.
pub async fn read_stalls<R: AsyncRead + Unpin>(io: &mut R) {
    let mut chunk = [0u8; 64];
    poll_fn(|cx| {
        let mut buf = ReadBuf::new(&mut chunk);
        assert!(
            Pin::new(&mut *io).poll_read(cx, &mut buf).is_pending(),
            "the read did not wait"
        );
        Poll::Ready(())
    })
    .await;
}
