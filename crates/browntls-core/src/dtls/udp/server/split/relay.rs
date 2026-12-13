//! The thread of one ECH split forward: it reads the forward's socket
//! toward the back-end server, relays what arrives to the client, and ends
//! the forward on an error, an alert, a timeout or the server's request.

use alloc::string::String;
use core::time::Duration;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Instant;

use super::super::super::{MAX_DATAGRAM, MIN_WAIT, is_transient, recv_wait};
use super::{Report, Shared, State, budget_error, drain};
use crate::ech::split::SplitLimits;
use crate::error::Error;
use crate::sync::Arc;

/// How often a relay thread looks at its stop flag, should the server's
/// wake-up not reach it.
pub(super) const POLL: Duration = Duration::from_millis(100);

/// The stack of a relay thread, which reassembles the back-end server's
/// hellos: room for debug and sanitizer builds, whose frames are much
/// larger. Only the pages a thread touches are committed.
pub(super) const STACK: usize = 1024 * 1024;

/// One forward's thread.
pub(super) struct Relay {
    pub(super) peer: SocketAddr,
    pub(super) shared: Arc<Shared>,
    pub(super) backend: Arc<UdpSocket>,
    pub(super) public: Arc<UdpSocket>,
    pub(super) limits: SplitLimits,
    pub(super) created: Instant,
    pub(super) reports: mpsc::Sender<Report>,
}

/// Reports the forward's end, also when its thread unwinds.
struct Ending<'a> {
    relay: &'a Relay,
    outcome: Option<Option<Error>>,
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        let outcome = self.outcome.take().unwrap_or_else(|| {
            Some(Error::General(String::from(
                "ECH split: the relay thread failed",
            )))
        });
        // A server that is gone no longer listens.
        let _ = self
            .relay
            .reports
            .send(Report::Ended(self.relay.peer, outcome));
    }
}

impl Relay {
    pub(super) fn run(self) {
        let mut ending = Ending {
            relay: &self,
            outcome: None,
        };
        ending.outcome = Some(self.relay());
    }

    /// Relays until the forward ends; returns why.
    fn relay(&self) -> Option<Error> {
        let mut buf = alloc::vec![0; MAX_DATAGRAM];
        let mut routed = false;
        loop {
            if self.shared.stop.load(Ordering::Acquire) {
                return self.shared.lock().reason.take();
            }
            let wall_now = Instant::now();
            let (due, why) = self.deadline(&self.shared.lock());
            let elapsed = wall_now.duration_since(self.created);
            let left = due.checked_duration_since(wall_now);
            if left.is_none_or(|left| left.is_zero()) {
                return why;
            }
            let mut wait_for = left.unwrap_or(POLL);
            {
                let mut state = self.shared.lock();
                if state
                    .engine
                    .next_backend_timeout()
                    .is_some_and(|timeout| timeout <= elapsed)
                {
                    let result = state.engine.handle_backend_timeout(elapsed);
                    let actual = state.engine.backend_reassembly_bytes();
                    if !state.lease.settle(actual) {
                        return Some(budget_error());
                    }
                    if let Err(err) = result {
                        return Some(err);
                    }
                    if let Err(err) =
                        drain(&mut state, &self.backend, &self.public, self.peer, elapsed)
                    {
                        return Some(err);
                    }
                    continue;
                }
                if let Some(timeout) = state.engine.next_backend_timeout() {
                    wait_for = wait_for.min(timeout.saturating_sub(elapsed));
                }
            }
            let wait = Some(wait_for.clamp(MIN_WAIT, POLL));
            let len = match recv_wait::recv(&self.backend, &mut buf, wait) {
                // Perhaps the server's wake-up (see `split::stop`).
                _ if self.shared.stop.load(Ordering::Acquire) => continue,
                Ok(len) => len,
                // A read timeout, or an ICMP report, which anyone can forge.
                Err(err) if is_transient(&err) => continue,
                Err(err) => return Some(socket_error(&err)),
            };
            let elapsed = Instant::now().duration_since(self.created);
            let mut state = self.shared.lock();
            state.last = Instant::now();
            let current = state.engine.backend_reassembly_bytes();
            if !state.lease.reserve_growth(current) {
                return Some(budget_error());
            }
            let result = state.engine.read_backend_tunnel(&buf[..len], elapsed);
            let actual = state.engine.backend_reassembly_bytes();
            if !state.lease.settle(actual) {
                return Some(budget_error());
            }
            let drained = drain(&mut state, &self.backend, &self.public, self.peer, elapsed);
            let validated = state.engine.is_address_validated();
            let route = state.engine.connection_id_route().filter(|_| !routed);
            drop(state);
            if let Some(route) = route {
                routed = true;
                let _ = self.reports.send(Report::Route(self.peer, route));
            }
            if validated && !self.shared.validated.swap(true, Ordering::AcqRel) {
                let _ = self.reports.send(Report::Validated(self.peer));
            }
            if let Err(err) = result.and(drained) {
                return Some(err);
            }
        }
    }

    /// When the forward times out, and with what.
    fn deadline(&self, state: &State) -> (Instant, Option<Error>) {
        let limits = &self.limits;
        let timeout = |what: &str| Some(Error::General(alloc::format!("ECH split: {what}")));
        if !state.engine.is_address_validated() {
            let unvalidated = limits.unvalidated_timeout.min(limits.handshake_timeout);
            (
                self.created + unvalidated,
                timeout("the client's address was not validated in time"),
            )
        } else if !state.engine.is_inner_relaying() {
            (
                self.created + limits.handshake_timeout,
                timeout("the handshake timed out"),
            )
        } else {
            // `last` counts the datagrams of every path of the forward.
            (state.last + limits.idle_timeout, None)
        }
    }
}

fn socket_error(err: &std::io::Error) -> Error {
    Error::General(alloc::format!("ECH split: back-end socket: {err}"))
}
