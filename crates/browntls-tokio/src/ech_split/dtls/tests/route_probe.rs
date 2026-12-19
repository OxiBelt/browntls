//! One-shot scheduling gate for the isolated CID-routing E2E test build.
//! This module is absent unless `browntls_route_probe` is explicitly set.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

#[derive(Default)]
struct State {
    armed: Option<SocketAddr>,
    paused: Option<SocketAddr>,
}

static GATE: OnceLock<(Mutex<State>, Condvar)> = OnceLock::new();
static PATHS_OPENED: AtomicUsize = AtomicUsize::new(0);
static PATHS_REJECTED: AtomicUsize = AtomicUsize::new(0);

fn gate() -> &'static (Mutex<State>, Condvar) {
    GATE.get_or_init(|| (Mutex::new(State::default()), Condvar::new()))
}

/// Arm the next datagram from `peer` after receipt and before dispatch.
pub fn arm(peer: SocketAddr) {
    let (state, _) = gate();
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.armed = Some(peer);
    state.paused = None;
}

/// Return the peer paused at the dispatch boundary, if any.
#[must_use]
pub fn status() -> Option<SocketAddr> {
    let (state, _) = gate();
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .paused
}

/// Release the paused datagram and disarm the one-shot gate.
pub fn release() {
    let (state, wake) = gate();
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.armed = None;
    state.paused = None;
    wake.notify_all();
}

/// Counts of relay path sockets opened and paths refused at capacity.
#[must_use]
pub fn path_counts() -> (usize, usize) {
    (
        PATHS_OPENED.load(Ordering::Acquire),
        PATHS_REJECTED.load(Ordering::Acquire),
    )
}

pub(crate) fn path_opened() {
    PATHS_OPENED.fetch_add(1, Ordering::Release);
}

pub(crate) fn path_rejected() {
    PATHS_REJECTED.fetch_add(1, Ordering::Release);
}

pub(crate) fn after_recv(peer: SocketAddr) {
    let (state, wake) = gate();
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.armed != Some(peer) {
        return;
    }
    state.armed = None;
    state.paused = Some(peer);
    wake.notify_all();
    while state.paused.is_some() {
        state = wake
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}
