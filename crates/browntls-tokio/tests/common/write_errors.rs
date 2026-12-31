//! Ordinary accepted-write accounting shared by the two stream adapters.

use std::error::Error;
use std::fmt;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

#[derive(Debug)]
struct InterruptedWrite(Arc<()>);

impl fmt::Display for InterruptedWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("one interrupted transport write")
    }
}

impl Error for InterruptedWrite {}

/// The next nonempty transport write accepts nothing and is interrupted.
#[derive(Default)]
pub(super) struct Interrupt {
    armed: AtomicBool,
    injected: AtomicUsize,
    polls: AtomicUsize,
    identity: Arc<()>,
}

impl Interrupt {
    fn arm(&self) {
        assert_eq!(self.injected.load(Ordering::SeqCst), 0);
        assert!(!self.armed.swap(true, Ordering::SeqCst));
    }

    fn assert_error(&self, error: io::Error) {
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let marker = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<InterruptedWrite>())
            .expect("the original transport error payload must be retained");
        assert!(Arc::ptr_eq(&marker.0, &self.identity));
    }
}

/// A conforming in-memory transport with one recoverable write error.
pub(super) struct InterruptedTransport {
    inner: DuplexStream,
    interrupt: Arc<Interrupt>,
}

impl InterruptedTransport {
    pub(super) fn new(inner: DuplexStream) -> (Self, Arc<Interrupt>) {
        let interrupt = Arc::new(Interrupt::default());
        (
            Self {
                inner,
                interrupt: interrupt.clone(),
            },
            interrupt,
        )
    }
}

impl AsyncRead for InterruptedTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.interrupt.polls.fetch_add(1, Ordering::SeqCst);
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for InterruptedTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.interrupt.polls.fetch_add(1, Ordering::SeqCst);
        if !buf.is_empty() && this.interrupt.armed.swap(false, Ordering::SeqCst) {
            this.interrupt.injected.fetch_add(1, Ordering::SeqCst);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                InterruptedWrite(this.interrupt.identity.clone()),
            )));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.interrupt.polls.fetch_add(1, Ordering::SeqCst);
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.interrupt.polls.fetch_add(1, Ordering::SeqCst);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum WriteCase {
    Scalar,
    Vectored,
    WriteAll,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Followup {
    Write,
    Vectored,
    Flush,
    Shutdown,
}

impl WriteCase {
    pub(super) fn followups(self) -> &'static [Followup] {
        match self {
            Self::Scalar => &[Followup::Write],
            Self::Vectored => &[Followup::Vectored],
            Self::WriteAll => &[Followup::Flush, Followup::Shutdown],
        }
    }
}

pub(super) async fn exercise<W, R>(
    writer: &mut W,
    reader: &mut R,
    interrupt: &Interrupt,
    case: WriteCase,
    followup: Followup,
) where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let payload = b"accepted exactly once";
    interrupt.arm();
    match case {
        WriteCase::Scalar => {
            assert_eq!(writer.write(payload).await.unwrap(), payload.len());
        }
        WriteCase::Vectored => {
            let slices = [IoSlice::new(&payload[..8]), IoSlice::new(&payload[8..])];
            assert_eq!(writer.write_vectored(&slices).await.unwrap(), payload.len());
        }
        WriteCase::WriteAll => writer.write_all(payload).await.unwrap(),
    }
    assert_eq!(interrupt.injected.load(Ordering::SeqCst), 1);

    // Empty writes neither drive I/O nor consume the retained error.
    let polls = interrupt.polls.load(Ordering::SeqCst);
    assert_eq!(writer.write(&[]).await.unwrap(), 0);
    assert_eq!(writer.write_vectored(&[]).await.unwrap(), 0);
    assert_eq!(
        writer.write_vectored(&[IoSlice::new(&[])]).await.unwrap(),
        0
    );
    assert_eq!(interrupt.polls.load(Ordering::SeqCst), polls);

    // New caller bytes must not be consumed while surfacing the error.
    let unaccepted = b"not accepted on the error";
    let error = match followup {
        Followup::Write => writer.write(unaccepted).await.unwrap_err(),
        Followup::Vectored => {
            let slices = [
                IoSlice::new(&unaccepted[..4]),
                IoSlice::new(&unaccepted[4..]),
            ];
            writer.write_vectored(&slices).await.unwrap_err()
        }
        Followup::Flush => writer.flush().await.unwrap_err(),
        Followup::Shutdown => writer.shutdown().await.unwrap_err(),
    };
    interrupt.assert_error(error);

    // Even a failed shutdown must report the stored error before closing.
    assert_eq!(writer.write(&[]).await.unwrap(), 0);
    writer.flush().await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(interrupt.injected.load(Ordering::SeqCst), 1);

    // Read through a clean TLS EOF: a matching prefix could hide duplicates.
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    assert_eq!(received.as_slice(), payload.as_slice());
}
