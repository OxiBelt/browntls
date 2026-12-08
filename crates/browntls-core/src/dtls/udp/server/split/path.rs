//! A further path of an ECH split forward: a client address the forward's
//! client moved to (RFC 9853), found by the route of its back-end server's
//! connection ID, with a socket of its own toward the back-end server and a
//! thread that relays what arrives there to that address.
//!
//! Once the forward relays, nothing in its datagrams is read: each path
//! copies them as they are. The back-end server sees each path as an
//! address of its own (the path's socket), so its own return routability
//! checks decide which path it sends on; this server keeps every path
//! until it goes quiet, or the back-end server never answers on it.

use alloc::string::String;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::super::super::{MAX_DATAGRAM, MIN_WAIT, is_transient};
use super::relay::{POLL, STACK};
use super::{Report, Shared, connect, wake};
use crate::ech::split::SplitLimits;
use crate::log::debug;
use crate::sync::Arc;

/// One further path, as the server's thread sees it.
pub(super) struct Path {
    client: SocketAddr,
    backend: Arc<UdpSocket>,
    times: Arc<Times>,
    thread: Option<JoinHandle<()>>,
}

/// What the server's thread and a path's thread share.
pub(super) struct Times {
    stop: AtomicBool,
    created: Instant,
    /// When the back-end server last sent on this path.
    heard: Mutex<Option<Instant>>,
    /// When the client last sent on this path.
    sent: Mutex<Instant>,
}

impl Times {
    fn heard(&self) -> Option<Instant> {
        *self
            .heard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sent(&self) -> Instant {
        *self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// When a datagram last went either way, once the back-end server
    /// answered on this path at all.
    fn active(&self) -> Option<Instant> {
        Some(self.heard()?.max(self.sent()))
    }
}

impl Path {
    /// Opens a path for the forward of `forward` (its first client
    /// address) to `client`: a socket connected to `target`, the back-end
    /// server, and the thread that reads it.
    pub(super) fn open(
        forward: SocketAddr,
        client: SocketAddr,
        target: SocketAddr,
        shared: Arc<Shared>,
        public: Arc<UdpSocket>,
        limits: SplitLimits,
        reports: mpsc::Sender<Report>,
    ) -> io::Result<Self> {
        let backend = Arc::new(connect(target)?);
        let now = Instant::now();
        let times = Arc::new(Times {
            stop: AtomicBool::new(false),
            created: now,
            heard: Mutex::new(None),
            sent: Mutex::new(now),
        });
        let relay = PathRelay {
            forward,
            client,
            shared,
            times: times.clone(),
            backend: backend.clone(),
            public,
            limits,
            reports,
        };
        let thread = std::thread::Builder::new()
            .name(String::from("browntls-ech-path"))
            .stack_size(STACK)
            .spawn(move || relay.run())?;
        Ok(Self {
            client,
            backend,
            times,
            thread: Some(thread),
        })
    }

    /// The client address of this path.
    pub(super) fn client(&self) -> SocketAddr {
        self.client
    }

    /// Whether the back-end server ever sent on this path.
    pub(super) fn is_answered(&self) -> bool {
        self.times.heard().is_some()
    }

    /// Whether `other` is this path (not one opened for the same address
    /// since).
    pub(super) fn is(&self, other: &Arc<Times>) -> bool {
        Arc::ptr_eq(&self.times, other)
    }

    /// Sends a datagram of the client to the back-end server.
    pub(super) fn send_to_backend(&self, datagram: &[u8]) {
        *self
            .times
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        if let Err(err) = self.backend.send(datagram) {
            debug!("ECH split: could not send to a back-end server: {err}");
        }
    }

    /// Tells the thread to end and wakes it.
    pub(super) fn stop(&self) {
        if self.times.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(err) = wake(&self.backend) {
            debug!("ECH split: could not wake a path thread: {err}");
        }
    }

    /// Ends the thread and waits for it: at once once woken, or within
    /// [`POLL`].
    pub(super) fn end(mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The path among `paths` to make room for a new one: the oldest that the
/// back-end server never answered on, or else the one quiet for longest.
/// Anyone who saw a connection ID can open unanswered paths, but only the
/// back-end server answers one, so copies only ever replace copies (or
/// paths the client left) while a path the back-end server answered is
/// there.
pub(super) fn stalest(paths: &[Path]) -> Option<usize> {
    paths
        .iter()
        .enumerate()
        .min_by_key(|(_, path)| match path.times.active() {
            None => (false, path.times.created),
            Some(active) => (true, active),
        })
        .map(|(at, _)| at)
}

/// The token bucket of [`SplitLimits::max_new_paths_per_second`], as a
/// generic cell rate algorithm: the time the bucket would be empty again.
#[derive(Default)]
pub(super) struct PathRate {
    full_at: Option<Instant>,
}

impl PathRate {
    /// Whether a new path may open at `now`, at most `per_second` a
    /// second in a burst of as many; takes a token if so.
    pub(super) fn admit(&mut self, now: Instant, per_second: usize) -> bool {
        let per_second = u32::try_from(per_second.max(1)).unwrap_or(u32::MAX);
        let each = Duration::from_secs(1) / per_second;
        let burst = Duration::from_secs(1) - each;
        let at = self.full_at.map_or(now, |at| at.max(now));
        if at > now + burst {
            return false;
        }
        self.full_at = Some(at + each);
        true
    }
}

/// One path's thread. Dropping it, also when its thread panics, reports
/// the end of the path.
struct PathRelay {
    forward: SocketAddr,
    client: SocketAddr,
    shared: Arc<Shared>,
    times: Arc<Times>,
    backend: Arc<UdpSocket>,
    public: Arc<UdpSocket>,
    limits: SplitLimits,
    reports: mpsc::Sender<Report>,
}

impl Drop for PathRelay {
    fn drop(&mut self) {
        // A server that is gone no longer listens.
        let _ = self.reports.send(Report::PathEnded(
            self.forward,
            self.client,
            self.times.clone(),
        ));
    }
}

impl PathRelay {
    fn run(self) {
        self.relay();
    }

    /// Relays until the path ends: stopped, unconfirmed by the back-end
    /// server in time, quiet for too long, or a socket error.
    fn relay(&self) {
        let mut buf = alloc::vec![0; MAX_DATAGRAM];
        loop {
            let stopped = |relay: &Self| {
                relay.times.stop.load(Ordering::Acquire)
                    || relay.shared.stop.load(Ordering::Acquire)
            };
            if stopped(self) {
                return;
            }
            let due = match self.times.active() {
                // A path whose first datagram the back-end server did not
                // authenticate, such as a copy from another address, hears
                // nothing.
                None => self.times.created + self.limits.unvalidated_timeout,
                Some(active) => active + self.limits.idle_timeout,
            };
            let Some(left) = due
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return;
            };
            if self
                .backend
                .set_read_timeout(Some(left.clamp(MIN_WAIT, POLL)))
                .is_err()
            {
                return;
            }
            let len = match self.backend.recv(&mut buf) {
                // Perhaps the server's wake-up (see `Path::stop`).
                _ if stopped(self) => return,
                Ok(len) => len,
                Err(err) if is_transient(&err) => continue,
                Err(err) => {
                    debug!("ECH split: a path's back-end socket failed: {err}");
                    return;
                }
            };
            let now = Instant::now();
            *self
                .times
                .heard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(now);
            self.shared.lock().last = now;
            if let Err(err) = self.public.send_to(&buf[..len], self.client) {
                debug!("ECH split: could not send to a client: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_paths_come_in_bursts_then_at_the_rate() {
        let start = Instant::now();
        let mut rate = PathRate::default();
        // A burst of four, then one every quarter of a second.
        assert!((0..4).all(|_| rate.admit(start, 4)));
        assert!(!rate.admit(start, 4));
        assert!(!rate.admit(start + Duration::from_millis(200), 4));
        assert!(rate.admit(start + Duration::from_millis(250), 4));
        assert!(!rate.admit(start + Duration::from_millis(250), 4));
        // A quiet second refills the bucket, and no more.
        let later = start + Duration::from_secs(5);
        assert!((0..4).all(|_| rate.admit(later, 4)));
        assert!(!rate.admit(later, 4));
        let mut one = PathRate::default();
        assert!(one.admit(start, 1));
        assert!(!one.admit(start + Duration::from_millis(999), 1));
        assert!(one.admit(start + Duration::from_secs(1), 1));
    }
}
