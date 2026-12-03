//! The datagram transport a [`super::DtlsDriver`] reads and writes.

use std::io;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

/// A bidirectional link to one DTLS peer that carries whole datagrams.
///
/// The driver calls [`Self::poll_recv`] for each datagram it reads and
/// [`Self::poll_send`] for each datagram it writes, from the task that
/// polls one of its operations. Both follow the usual contract of Tokio's
/// `poll_*` methods: `Pending` arranges for the task to be woken once the
/// call can make progress.
///
/// A transport carries the datagrams of one association, in both
/// directions, and nothing else: it decides who the peer is. The driver
/// never asks for an address. A connected [`UdpSocket`] (also behind a
/// shared reference or an [`Arc`]) is such a transport; so is a pair of
/// channels fed by a demultiplexer that routes the datagrams of one peer,
/// by its address or by its connection ID, from a socket that serves many.
/// Neither may change where it sends because a datagram arrived from
/// somewhere else: only DTLS path validation (RFC 9853), which this
/// driver does not run, can authorize that.
///
/// A full link should drop a datagram, as UDP does, rather than wait for
/// the peer to read: the driver sends what it has before it reads, so two
/// drivers whose transports wait for each other can deadlock. DTLS
/// retransmits what is lost.
///
/// The trait is implemented for [`UdpSocket`], `&UdpSocket` and
/// `Arc<UdpSocket>` (through `UdpSocket::poll_recv` and
/// `UdpSocket::poll_send`, so the socket must be connected), and for
/// `&mut T` and `Box<T>` of any transport `T`.
pub trait DatagramTransport {
    /// Receives one whole datagram into `buf`, which is empty and has room
    /// for 65,535 bytes, the largest ordinary UDP payload.
    ///
    /// Put the datagram in the filled part of this buffer, as
    /// `UdpSocket::poll_recv` does; replacing the `ReadBuf` with another
    /// fails the operation with `InvalidData`. A longer datagram may be
    /// truncated, and its records then fail to authenticate and are
    /// dropped. An empty
    /// datagram is legitimate and is ignored. Return an error, never an
    /// endless stream of empty datagrams, when the link has ended
    /// (`UnexpectedEof` or `BrokenPipe`, for example). The kinds
    /// `Interrupted`, `ConnectionRefused` and `ConnectionReset` (ICMP
    /// reports, which are not authenticated) are skipped and the driver
    /// reads again; any other error ends the operation, not the
    /// association.
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;

    /// Sends `datagram` as one whole datagram and returns its length.
    ///
    /// The driver offers the same bytes again after `Pending` or an error,
    /// until a call accepts all of them: a datagram is never resealed. A
    /// length other than `datagram.len()` is reported as a `WriteZero`
    /// error and the datagram stays pending; the transport must not have
    /// delivered part of it. `Interrupted` is retried at once; any other
    /// error, transient or not, ends the operation (but not the
    /// association) and is returned to the caller, as with
    /// [`UdpClient`](crate::dtls::UdpClient): the next operation offers
    /// the datagram again.
    ///
    /// The exception is a datagram too big for the link. Report it as the
    /// platform's `EMSGSIZE` (`io::Error::from_raw_os_error`, as a
    /// [`UdpSocket`] does), which
    /// [`is_datagram_too_big`](browntls_core::dtls::is_datagram_too_big)
    /// recognises, so that the driver can back off: it drops the datagram
    /// and, when it was the connection's own output, has the connection
    /// write that output again in smaller datagrams (RFC 9147 §4.4). A
    /// refused datagram of application data, which cannot shrink, fails
    /// the operation that sent it with this error instead; the
    /// association stays. So does output that has nothing smaller left
    /// (256 bytes, or what a peer connection ID needs): the operation
    /// fails with this error, the datagram is lost with any ACK or alert
    /// it carried, and later operations meet the same refusal, until the
    /// retransmission limit fails the connection for a flight or KeyUpdate
    /// that never gets through. Any other error for an oversized datagram
    /// makes every operation fail on it.
    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>>;
}

impl DatagramTransport for UdpSocket {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        UdpSocket::poll_recv(self, cx, buf)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        UdpSocket::poll_send(self, cx, datagram)
    }
}

impl DatagramTransport for &UdpSocket {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        UdpSocket::poll_recv(self, cx, buf)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        UdpSocket::poll_send(self, cx, datagram)
    }
}

impl DatagramTransport for Arc<UdpSocket> {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        UdpSocket::poll_recv(self, cx, buf)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        UdpSocket::poll_send(self, cx, datagram)
    }
}

impl<T: DatagramTransport + ?Sized> DatagramTransport for &mut T {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        (**self).poll_recv(cx, buf)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        (**self).poll_send(cx, datagram)
    }
}

impl<T: DatagramTransport + ?Sized> DatagramTransport for Box<T> {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        (**self).poll_recv(cx, buf)
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        (**self).poll_send(cx, datagram)
    }
}
