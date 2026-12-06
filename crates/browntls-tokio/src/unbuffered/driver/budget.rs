//! Taking part in Tokio's cooperative scheduling (the `coop` feature), as
//! the streams at the crate root do (`crate::common::coop`): each operation
//! of the stream's API does nothing and returns `Pending` when the task's
//! budget is spent, and takes one unit when it completes; within one poll,
//! every read from the transport after the first takes one unit
//! (`TlsStream::poll_read_in`).
//!
//! The steps the operations share (the handshake, the early phases, the
//! flush a kernel handoff begins with) take nothing themselves, so that an
//! operation pays once for all of them.

use std::io;
use std::ops::DerefMut;
use std::task::{Context, Poll};

use browntls_core::SideData;
use browntls_core::unbuffered::UnbufferedConnectionCommon;
use tokio::io::{AsyncRead, AsyncWrite};

use super::TlsStream;
use crate::common::coop;

impl<IO, C> TlsStream<IO, C> {
    /// Starts a poll of the stream: no transport read was made in it yet.
    pub(in crate::unbuffered) fn begin_poll(&mut self) {
        self.read_before = false;
    }

    /// Runs one operation of the stream's API (`operation`) as a new poll,
    /// under the task's budget: not at all when the budget is spent, and
    /// for one unit when it completes.
    pub(in crate::unbuffered) fn budgeted<T>(
        &mut self,
        cx: &mut Context<'_>,
        operation: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        self.begin_poll();
        coop::budgeted(cx, |cx| operation(self, cx))
    }
}

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// A flush of the stream's API (`AsyncWrite::poll_flush`, and the flush
    /// that ends a KeyUpdate or a heartbeat request): `poll_flush_all`
    /// under the task's budget.
    pub(in crate::unbuffered) fn poll_flush_op(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.budgeted(cx, Self::poll_flush_all)
    }
}
