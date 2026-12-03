//! The in-memory datagram link of the low-level driver programs: two ends
//! over unbounded channels, the sending end applying a fuzz-chosen fault
//! pattern, with a gate that holds sends back, a size limit over which it
//! refuses datagrams as too big (`EMSGSIZE`), and a side door for junk.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use browntls_core::dtls::is_datagram_too_big;
use browntls_tokio::dtls::low_level::DatagramTransport;
use tokio::io::ReadBuf;
use tokio::sync::mpsc;

/// Holds sends back while closed: `poll_send` is `Pending` until opened.
#[derive(Default)]
pub(super) struct Gate {
    closed: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Gate {
    pub(super) fn set(&self, closed: bool) {
        self.closed.store(closed, Ordering::SeqCst);
        if !closed && let Some(waker) = self.waker.lock().expect("gate").take() {
            waker.wake();
        }
    }
}

/// The platform's `EMSGSIZE` number, as `is_datagram_too_big` recognises
/// it; `None` where it recognises none (the limit then has no effect).
fn emsgsize() -> Option<i32> {
    static CODE: OnceLock<Option<i32>> = OnceLock::new();
    *CODE.get_or_init(|| {
        (1..=10_040).find(|&code| is_datagram_too_big(&io::Error::from_raw_os_error(code)))
    })
}

/// Periods of the faults applied to sent datagrams (0: never).
#[derive(Clone, Copy, Default)]
pub(super) struct Faults {
    pub(super) drop: u32,
    pub(super) duplicate: u32,
    pub(super) reorder: u32,
    pub(super) corrupt: u32,
}

impl Faults {
    /// Decodes four two-bit periods.
    pub(super) fn from_byte(byte: u8) -> Self {
        let period = |shift: u8, table: [u32; 4]| table[usize::from(byte >> shift & 3)];
        Self {
            drop: period(0, [0, 3, 5, 8]),
            duplicate: period(2, [0, 2, 4, 7]),
            reorder: period(4, [0, 3, 6, 9]),
            corrupt: period(6, [0, 4, 7, 11]),
        }
    }

    pub(super) fn any(self) -> bool {
        self.drop | self.duplicate | self.reorder | self.corrupt != 0
    }
}

/// One end of a link.
pub(super) struct Link {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    faults: Faults,
    count: u32,
    held: Option<Vec<u8>>,
    pub(super) gate: Arc<Gate>,
    /// Longer datagrams are refused as too big (`EMSGSIZE`).
    pub(super) limit: usize,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link").finish_non_exhaustive()
    }
}

/// Two connected ends whose sends are both subject to `faults`.
pub(super) fn pair(faults: Faults) -> (Link, Link) {
    let (a_tx, b_rx) = mpsc::unbounded_channel();
    let (b_tx, a_rx) = mpsc::unbounded_channel();
    let link = |rx, tx| Link {
        rx,
        tx,
        faults,
        count: 0,
        held: None,
        gate: Arc::default(),
        limit: usize::MAX,
    };
    (link(a_rx, a_tx), link(b_rx, b_tx))
}

impl Link {
    /// The next datagram, bypassing any driver.
    pub(super) async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    /// The next datagram if one is waiting.
    pub(super) fn try_recv_raw(&mut self) -> Option<Vec<u8>> {
        self.rx.try_recv().ok()
    }

    /// Sends `datagram` to the other end, bypassing faults and the gate.
    pub(super) fn send_raw(&self, datagram: Vec<u8>) {
        let _ = self.tx.send(datagram);
    }

    fn every(&self, n: u32) -> bool {
        n != 0 && self.count.is_multiple_of(n)
    }

    fn deliver(&self, datagram: Vec<u8>) -> io::Result<()> {
        self.tx
            .send(datagram)
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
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
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        if self.gate.closed.load(Ordering::SeqCst) {
            *self.gate.waker.lock().expect("gate") = Some(cx.waker().clone());
            if !self.gate.closed.load(Ordering::SeqCst) {
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        if datagram.len() > self.limit
            && let Some(code) = emsgsize()
        {
            return Poll::Ready(Err(io::Error::from_raw_os_error(code)));
        }
        self.count = self.count.wrapping_add(1);
        if self.every(self.faults.drop) {
            return Poll::Ready(Ok(datagram.len()));
        }
        let mut copy = datagram.to_vec();
        if self.every(self.faults.corrupt)
            && let Some(byte) = copy.get_mut(self.count as usize % datagram.len().max(1))
        {
            *byte ^= 0x5a;
        }
        if self.every(self.faults.reorder) && self.held.is_none() {
            self.held = Some(copy);
            return Poll::Ready(Ok(datagram.len()));
        }
        if self.every(self.faults.duplicate) {
            self.deliver(copy.clone())?;
        }
        self.deliver(copy)?;
        if let Some(held) = self.held.take() {
            self.deliver(held)?;
        }
        Poll::Ready(Ok(datagram.len()))
    }
}
