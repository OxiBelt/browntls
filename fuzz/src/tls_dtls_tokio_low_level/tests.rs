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
fn seeds_reach_the_driver_api() {
    REACHED.with(|reached| reached.borrow_mut().clear());
    for seed in super::seeds() {
        super::run(&seed);
    }
    let reached = REACHED.with(|reached| reached.take());
    for expected in [
        "new",
        "with_clock_origin",
        "connect",
        "handshake cancelled",
        "lookup",
        "acceptor",
        "stateless retry",
        "handshake",
        "client send",
        "server send",
        "client recv in place",
        "server recv_into",
        "short buffer retained",
        "key update",
        "no 1.2 key update",
        "cancelled",
        "timeout",
        "junk",
        "client close",
        "server close",
        "rebuilt",
        "unsent datagram",
        "accessors",
        "oversized",
        "too big",
        "complete",
        "early data sent",
        "coalesced hello",
        "early data taken",
        "early data complete",
        "udp owned socket",
        "udp borrowed socket",
        "udp exchange",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} missing: {reached:?}"
        );
    }
}
