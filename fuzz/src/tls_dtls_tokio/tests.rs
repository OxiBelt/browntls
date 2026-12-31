//! Deterministic replay asserts meaningful paths, in addition to LLVM's
//! public-function body coverage. Ordinary seed mutations run in seeds.rs.

use std::cell::RefCell;
use std::collections::BTreeSet;

thread_local! {
    static REACHED: RefCell<BTreeSet<&'static str>> = const { RefCell::new(BTreeSet::new()) };
}

pub(super) fn reached(what: &'static str) {
    REACHED.with(|reached| reached.borrow_mut().insert(what));
}

#[test]
fn seeds_reach_public_api_sequences() {
    REACHED.with(|reached| reached.borrow_mut().clear());
    for seed in super::seeds()
        .into_iter()
        .filter(|seed| seed[1] & 0xa0 == 0)
    {
        super::run(&seed);
    }
    let reached = REACHED.with(|reached| reached.take());
    for expected in [
        "new",
        "from_connection",
        "connect",
        "constructor rejection",
        "connected",
        "handshake cancellation",
        "handshake timeout",
        "repeat handshake",
        "client send",
        "server send",
        "empty to client",
        "empty to server",
        "datagram boundaries",
        "short buffer retained",
        "zero deadline",
        "elapsed deadline",
        "receive cancellation",
        "event cancellation",
        "key update",
        "server key update sent",
        "client key update",
        "limits",
        "oversized rejected",
        "unknown peer",
        "accessors",
        "client close",
        "server close",
        "close polled once",
        "remove",
        "session migration",
        "session calls",
        "session connection ids",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}

#[test]
fn session_seeds_reach_public_api_contracts() {
    REACHED.with(|reached| reached.borrow_mut().clear());
    for seed in super::seeds::session_seeds() {
        super::run(&seed);
    }
    let reached = REACHED.with(|reached| reached.take());
    for expected in [
        "listener new",
        "listener versions",
        "session limits rejected",
        "listener settings",
        "accept cancellation",
        "session accepted",
        "session accessors",
        "session receive",
        "session send",
        "session empty receive",
        "session empty send",
        "session key update",
        "session datagram boundaries",
        "session receive cancellation",
        "session command cancellation",
        "session close cancellation",
        "session oversized rejected",
        "second session",
        "session peer isolation",
        "session close isolation",
        "session remote close",
        "session local close",
        "listener drop preserves sessions",
        "session handle drop",
        "driver cancellation",
        "driver shutdown",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}

#[test]
fn pha_seeds_reach_client_authentication() {
    REACHED.with(|reached| reached.borrow_mut().clear());
    for seed in super::seeds::pha_seeds() {
        super::run(&seed);
    }
    let reached = REACHED.with(|reached| reached.take());
    for expected in [
        "event server auth",
        "event server auth refused",
        "session auth",
        "session auth refused",
        "client auth lookup",
        "client lookup",
        "client lookup refused",
        "event server authenticators",
        "session authenticators",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}

#[test]
fn ech_seeds_reach_ech_retries() {
    REACHED.with(|reached| reached.borrow_mut().clear());
    for seed in super::seeds::ech_seeds() {
        super::run(&seed);
    }
    let reached = REACHED.with(|reached| reached.take());
    for expected in [
        "ech flood",
        "ech retransmitted",
        "ech rejected",
        "ech handshake",
        "ech pending handshake kept",
        "ech retry evicted",
        "ech limit lowered",
        "ech retry expired",
        "ech session",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}

#[test]
fn ech_split_seeds_reach_the_split_mode() {
    REACHED.with(|reached| reached.borrow_mut().clear());
    for seed in super::seeds::ech_split_seeds() {
        super::run(&seed);
    }
    let reached = REACHED.with(|reached| reached.take());
    for expected in [
        "split forward decided",
        "split local answered",
        "split relay ended",
        "split junk",
        "split forward relayed",
        "split relay cancelled",
        "split local pipe",
        "split driver ended",
        "split copies unanswered",
        "split moved",
        "split moved after a key change",
        "split relay session",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}

/// Ten forwards, then ten local clients, at the smallest limits: one
/// queued transmission burst keeps every flight whole, so no handshake
/// waits for its timeout and the input stays far from its deadline.
#[test]
fn ech_split_smallest_limits_complete_promptly() {
    let seeds = super::seeds::ech_split_seeds();
    let last = &seeds[seeds.len() - 2..];
    for (seed, expected) in last
        .iter()
        .zip(["split forward relayed", "split local pipe"])
    {
        REACHED.with(|reached| reached.borrow_mut().clear());
        let started = std::time::Instant::now();
        super::run(seed);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
        let reached = REACHED.with(|reached| reached.take());
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}

#[test]
fn early_seeds_reach_early_data() {
    REACHED.with(|reached| reached.borrow_mut().clear());
    for seed in super::seeds::early_seeds() {
        super::run(&seed);
    }
    let reached = REACHED.with(|reached| reached.take());
    for expected in [
        "early accepted",
        "early without the setting",
        "early from another address",
        "early stateless",
        "early session",
        "early amplification limit",
        "early abandoned",
        "early in the hello datagram",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}
