//! Blocking `Read` and `Write` views of an asynchronous transport, for
//! `browntls-core`'s `read_tls` and `write_tls`.
//!
//! Part of the polling core in [`super`], adapted from tokio-rustls
//! (`src/common/mod.rs`, Copyright (c) 2017 quininer kel, MIT OR
//! Apache-2.0), used here under Apache-2.0.

use std::io::{self, IoSlice, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::coalesce;

/// Gives `browntls-core`'s blocking `read_tls` an [`AsyncRead`], turning
/// `Pending` into `WouldBlock`.
pub(crate) struct SyncReadAdapter<'a, 'b, T> {
    pub(crate) io: &'a mut T,
    pub(crate) cx: &'a mut Context<'b>,
}

impl<T: AsyncRead + Unpin> Read for SyncReadAdapter<'_, '_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut buf) {
            Poll::Ready(Ok(())) => Ok(buf.filled().len()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// Gives `browntls-core`'s blocking `write_tls` an [`AsyncWrite`], turning
/// `Pending` into `WouldBlock`. The records `write_tls` offers go to a
/// transport with a vectored write as they are, and to any other gathered
/// into one write (see [`coalesce`]).
pub(crate) struct SyncWriteAdapter<'a, 'b, T> {
    pub(crate) io: &'a mut T,
    pub(crate) cx: &'a mut Context<'b>,
}

impl<T: AsyncWrite + Unpin> SyncWriteAdapter<'_, '_, T> {
    fn poll_with<U>(
        &mut self,
        f: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<U>>,
    ) -> io::Result<U> {
        match f(Pin::new(&mut *self.io), self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<T: AsyncWrite + Unpin> Write for SyncWriteAdapter<'_, '_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.poll_with(|io, cx| io.poll_write(cx, buf))
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.poll_with(|io, cx| {
            if io.is_write_vectored() {
                io.poll_write_vectored(cx, bufs)
            } else {
                coalesce::poll_write_coalesced(io, cx, bufs)
            }
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.poll_with(|io, cx| io.poll_flush(cx))
    }
}
