//! The `AsyncRead`, `AsyncBufRead` and `AsyncWrite` bodies shared by the
//! client and server streams, and the alert a failed acceptor sends.
//!
//! Part of the polling core in [`super`], adapted from tokio-rustls
//! (`src/common/mod.rs`, Copyright (c) 2017 quininer kel, MIT OR
//! Apache-2.0), used here under Apache-2.0.

use std::io::{self, BufRead as _, IoSlice};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};

use browntls_core::{ConnectionCommon, SideData};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{Stream, StreamState, SyncWriteAdapter, write_after_shutdown};

/// `AsyncBufRead::poll_fill_buf` for a stream in `st`.
pub(crate) fn poll_fill_buf<'a, IO, C, SD>(
    io: &'a mut IO,
    session: &'a mut C,
    st: &mut StreamState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<&'a [u8]>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData + 'a,
{
    if !st.state.readable() {
        return Poll::Ready(Ok(&[]));
    }
    let stream = Stream::new(io, session).set_read_before(st.read_before);
    match stream.poll_fill_buf(cx, st) {
        Poll::Ready(Ok(chunk)) => {
            if chunk.is_empty() {
                st.state.shutdown_read();
            }
            Poll::Ready(Ok(chunk))
        }
        other => other,
    }
}

/// `AsyncRead::poll_read`: copies plaintext into `buf`, then keeps filling
/// while more is ready without waiting. An error met after some bytes were
/// copied is kept and returned by the next read.
pub(crate) fn poll_read<IO, C, SD>(
    io: &mut IO,
    session: &mut C,
    st: &mut StreamState,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    if let Some(err) = st.deferred_error.take() {
        return Poll::Ready(Err(err));
    }
    let mut copied = false;
    while buf.remaining() > 0 {
        match poll_fill_buf(io, session, st, cx) {
            Poll::Ready(Ok(chunk)) => {
                if chunk.is_empty() {
                    break;
                }
                let len = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..len]);
                session.reader().consume(len);
                copied = true;
            }
            Poll::Ready(Err(err)) if copied => {
                st.deferred_error = Some(err);
                break;
            }
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending if copied => break,
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

/// A write of nothing for a stream in `st`: no I/O, and `BrokenPipe` after
/// `shutdown`. The stream checks a kept handshake failure first.
pub(crate) fn empty_write(st: &StreamState) -> io::Result<usize> {
    st.state
        .writeable()
        .then_some(0)
        .ok_or_else(write_after_shutdown)
}

/// `AsyncWrite::poll_write` for a stream in `st`.
pub(crate) fn poll_write<IO, C, SD>(
    io: &mut IO,
    session: &mut C,
    st: &mut StreamState,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    if !buf.is_empty() {
        st.check_write_error()?;
    }
    if !st.state.writeable() {
        return Poll::Ready(Err(write_after_shutdown()));
    }
    let mut stream = Stream::new(io, session);
    let poll = stream.as_mut_pin().poll_write(cx, buf);
    let wrote = stream.wrote;
    if let Some(err) = stream.deferred_write_error {
        st.deferred_write_error = Some(err);
    }
    st.settle(cx, wrote, poll)
}

/// `AsyncWrite::poll_write_vectored` for a stream in `st`.
pub(crate) fn poll_write_vectored<IO, C, SD>(
    io: &mut IO,
    session: &mut C,
    st: &mut StreamState,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
) -> Poll<io::Result<usize>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    if bufs.iter().any(|buf| !buf.is_empty()) {
        st.check_write_error()?;
    }
    if !st.state.writeable() {
        return Poll::Ready(Err(write_after_shutdown()));
    }
    let mut stream = Stream::new(io, session);
    let poll = stream.as_mut_pin().poll_write_vectored(cx, bufs);
    let wrote = stream.wrote;
    if let Some(err) = stream.deferred_write_error {
        st.deferred_write_error = Some(err);
    }
    st.settle(cx, wrote, poll)
}

/// `AsyncWrite::poll_flush`: writes every queued TLS byte and flushes the
/// transport.
pub(crate) fn poll_flush<IO, C, SD>(
    io: &mut IO,
    session: &mut C,
    st: &mut StreamState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    st.check_write_error()?;
    let mut stream = Stream::new(io, session);
    let poll = stream.as_mut_pin().poll_flush(cx);
    let wrote = stream.wrote;
    st.settle(cx, wrote, poll)
}

/// `AsyncWrite::poll_shutdown`: queues `close_notify` (once), writes it and
/// anything queued before it, then shuts the transport's write side.
pub(crate) fn poll_shutdown<IO, C, SD>(
    io: &mut IO,
    session: &mut C,
    st: &mut StreamState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    st.check_write_error()?;
    if st.state.writeable() {
        session.send_close_notify();
        st.state.shutdown_write();
    }
    let mut stream = Stream::new(io, session);
    let poll = stream.as_mut_pin().poll_shutdown(cx);
    let wrote = stream.wrote;
    st.settle(cx, wrote, poll)
}

/// Writes `alert` to `io` and flushes it. `Ready` once it is out, or once
/// the transport failed or took nothing: the caller then reports the error
/// that caused the alert, not the transport's.
pub(crate) fn poll_send_alert<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    alert: &mut browntls_core::server::AcceptedAlert,
    cx: &mut Context<'_>,
) -> Poll<()> {
    loop {
        match alert.write(&mut SyncWriteAdapter { io, cx }) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(_) => return Poll::Ready(()),
        }
    }
    Pin::new(io).poll_flush(cx).map(|_| ())
}
