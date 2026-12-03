//! An in-memory datagram network for the low-level driver: a pair of
//! links over unbounded channels, optionally losing, duplicating and
//! reordering datagrams, with a gate that holds sends back.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use browntls_tokio::dtls::low_level::DatagramTransport;
use tokio::io::ReadBuf;
use tokio::sync::mpsc;

/// Holds sends back while closed: `poll_send` is `Pending` until opened.
#[derive(Default)]
pub(crate) struct Gate {
    closed: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Gate {
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn open(&self) {
        self.closed.store(false, Ordering::SeqCst);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }
}

/// A deterministic fault pattern applied to sent datagrams.
#[derive(Clone, Copy, Default)]
pub(crate) struct Faults {
    /// Drop every `drop`th datagram (0: none).
    pub(crate) drop: u32,
    /// Send every `duplicate`th datagram twice (0: none).
    pub(crate) duplicate: u32,
    /// Hold every `reorder`th datagram back until after the next (0: none).
    pub(crate) reorder: u32,
}

/// One end of a link: what it sends arrives at the other end.
pub(crate) struct Link {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    faults: Faults,
    count: u32,
    held: Option<Vec<u8>>,
    /// Sends stay `Pending` while it is closed.
    pub(crate) gate: Arc<Gate>,
    /// Every datagram `poll_send` was offered, in order, also when it was
    /// `Pending`.
    pub(crate) offered: Arc<Mutex<Vec<Vec<u8>>>>,
}

/// Two connected ends, the first one's sends subject to `faults` (and the
/// second one's too when `both`).
pub(crate) fn pair_with(faults: Faults, both: bool) -> (Link, Link) {
    let (a_tx, b_rx) = mpsc::unbounded_channel();
    let (b_tx, a_rx) = mpsc::unbounded_channel();
    let link = |rx, tx, faults| Link {
        rx,
        tx,
        faults,
        count: 0,
        held: None,
        gate: Arc::default(),
        offered: Arc::default(),
    };
    let other = if both { faults } else { Faults::default() };
    (link(a_rx, a_tx, faults), link(b_rx, b_tx, other))
}

/// Two connected, reliable ends.
pub(crate) fn pair() -> (Link, Link) {
    pair_with(Faults::default(), false)
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link").finish_non_exhaustive()
    }
}

impl Link {
    /// The next datagram, bypassing any driver.
    pub(crate) async fn recv_raw(&mut self) -> Vec<u8> {
        self.rx.recv().await.expect("link open")
    }

    /// Sends `datagram` to the other end, bypassing any driver and faults.
    pub(crate) fn send_raw(&self, datagram: Vec<u8>) {
        let _ = self.tx.send(datagram);
    }

    fn deliver(&self, datagram: &[u8]) -> io::Result<()> {
        self.tx
            .send(datagram.to_vec())
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn every(&self, n: u32) -> bool {
        n != 0 && self.count.is_multiple_of(n)
    }
}

impl DatagramTransport for Link {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(datagram)) => {
                let len = datagram.len().min(buf.remaining());
                buf.put_slice(&datagram[..len]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        self.offered.lock().unwrap().push(datagram.to_vec());
        if self.gate.closed.load(Ordering::SeqCst) {
            *self.gate.waker.lock().unwrap() = Some(cx.waker().clone());
            // Opened between the check and the registration: retry.
            if !self.gate.closed.load(Ordering::SeqCst) {
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        self.count += 1;
        if self.every(self.faults.drop) {
            return Poll::Ready(Ok(datagram.len()));
        }
        if self.every(self.faults.reorder) && self.held.is_none() {
            self.held = Some(datagram.to_vec());
            return Poll::Ready(Ok(datagram.len()));
        }
        self.deliver(datagram)?;
        if self.every(self.faults.duplicate) {
            self.deliver(datagram)?;
        }
        if let Some(held) = self.held.take() {
            self.deliver(&held)?;
        }
        Poll::Ready(Ok(datagram.len()))
    }
}
