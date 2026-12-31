//! Starting inputs for `tls_dtls_udp`: programs that reach every operation
//! and every public function of `dtls::UdpClient` and `dtls::UdpServer`.

use crate::input::put_field;
use crate::tls_dtls::shape;

/// Header bits.
const RUSTCRYPTO: u8 = 3;
const NO_SEALER: u8 = 16;

/// Slot byte for an address the server does not know.
const NOBODY: u8 = 0xff;

/// A program of operations (see `run`).
struct Program(Vec<u8>);

impl Program {
    fn new(header: u8, timeout: u8) -> Self {
        Self(vec![header, timeout])
    }

    fn push(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn connect(&mut self, defer: bool) -> &mut Self {
        self.push(&[0, u8::from(defer)])
    }

    fn start(&mut self, flags: u8, mtu: u16, timeout: u8, rounds: u8) -> &mut Self {
        self.push(&[1, flags]);
        self.push(&mtu.to_be_bytes());
        self.push(&[timeout, rounds])
    }

    fn rounds(&mut self, slot: u8, rounds: u8) -> &mut Self {
        self.push(&[2, slot, rounds])
    }

    fn send(&mut self, slot: u8, data: &[u8]) -> &mut Self {
        self.push(&[3, slot]);
        put_field(&mut self.0, data);
        self
    }

    fn server_send(&mut self, slot: u8, data: &[u8], follow: bool) -> &mut Self {
        self.push(&[4, slot]);
        put_field(&mut self.0, data);
        self.push(&[u8::from(follow)])
    }

    fn recv(&mut self, slot: u8, len: u16) -> &mut Self {
        self.push(&[5, slot]);
        self.push(&len.to_be_bytes())
    }

    fn close(&mut self, server: bool, slot: u8, follow: bool) -> &mut Self {
        self.push(&[6, u8::from(server), slot, u8::from(follow)])
    }

    fn key_update(&mut self, server: bool, slot: u8, follow: bool) -> &mut Self {
        self.push(&[7, u8::from(server), slot, u8::from(follow)])
    }

    /// A key update through the adapter's own `refresh_traffic_keys`.
    fn adapter_key_update(&mut self, server: bool, slot: u8, follow: bool) -> &mut Self {
        self.push(&[7, 2 | u8::from(server), slot, u8::from(follow)])
    }

    fn remove(&mut self, slot: u8) -> &mut Self {
        self.push(&[8, slot])
    }

    fn limits(&mut self, max: u8, timeout: u8) -> &mut Self {
        self.push(&[9, max, timeout])
    }

    fn read_timeout(&mut self, server: bool, slot: u8, ms: u8, none: bool) -> &mut Self {
        self.push(&[10, u8::from(server), slot, ms, u8::from(none)])
    }

    fn split(&mut self, slot: u8) -> &mut Self {
        self.push(&[11, slot])
    }

    /// Junk to the server from `source`, `repeat + 1` times, in datagrams
    /// shaped by [`shape::seed`] with each of `flags`.
    fn junk(&mut self, source: u8, repeat: u8, flags: &[u8]) -> &mut Self {
        self.push(&[12, source, repeat, flags.len() as u8 - 1]);
        for f in flags {
            self.0.extend_from_slice(&shape::seed(*f));
        }
        self
    }

    fn junk_to_client(&mut self, slot: u8, flags: &[u8]) -> &mut Self {
        self.push(&[13, slot, flags.len() as u8 - 1]);
        for f in flags {
            self.0.extend_from_slice(&shape::seed(*f));
        }
        self
    }

    fn accessors(&mut self) -> &mut Self {
        self.push(&[14])
    }

    fn wait(&mut self, ms: u8) -> &mut Self {
        self.push(&[15, ms])
    }

    /// Data both ways, also into a short buffer and too large.
    fn traffic(&mut self, slot: u8) -> &mut Self {
        self.send(slot, b"hello")
            .server_send(slot, b"world", true)
            .server_send(slot, b"0123456789", false)
            .recv(slot, 4)
            .recv(slot, 2048)
            .recv(slot, 2048)
            .send(slot, &[0x55; 1600])
            .server_send(slot, &[0xaa; 1600], true)
            .send(slot, b"")
            .server_send(slot, b"", false)
            .recv(slot, 16)
    }
}

/// Starting inputs for `tls_dtls_udp`.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for mode in 0..4 {
        seeds.push(vec![0x80 | mode]);
    }
    // A restart on the client's address, spare CIDs for the replacement
    // socket, and both, on both path selections.
    for mode in [0x05, 0x0a, 0x0f] {
        seeds.push(vec![0x80 | mode]);
    }
    // Post-handshake client authentication: one request on the native
    // provider, two on RustCrypto, three with the first through
    // `connection_mut`, and a client that does not offer.
    for pha in [0, 1 | 8, 16 | 12, 2, 32 | 8, 32 | 1, 32 | 2] {
        seeds.push(vec![0xc0 | pha]);
    }
    // Encrypted Client Hello (see `ech.rs`): ECH retry limit, handshake
    // limit, flooding clients, offer (none, accepted, stale, GREASE) and
    // flags (a pending ordinary handshake, a retransmitted first
    // ClientHello, an expiring retry). Accepted offers flood past the
    // retry limit next to an ordinary handshake, with a retransmission and
    // an expiry, also on RustCrypto; one replaces the ordinary handshake at
    // the handshake limit; stale keys, GREASE and no offer keep nothing.
    for (header, ech) in [
        (0, [2, 1, 4, 1, 7]),
        (1, [3, 0, 2, 1, 3]),
        (0, [1, 2, 0, 2, 3]),
        (1, [4, 1, 1, 3, 1]),
        (0, [0, 0, 0, 0, 0]),
    ] {
        let mut seed = vec![0xa0 | header];
        seed.extend_from_slice(&ech);
        seeds.push(seed);
    }
    // ECH split mode (see `ech_split.rs`): limits (forwards, unvalidated,
    // per source, timeouts), then operations. A handshake through the
    // back-end server, first ClientHellos of every offer from several
    // sources past the limits, junk, waits for expiries, new limits (one
    // refused) and a replaced acceptor, on both providers.
    //
    // With connection ID routing (header bit 2): limits with `max_paths`,
    // then handshakes whose client's ID is copied from another address and
    // that move to a new socket (three paths; one path, so no move), on
    // both providers; a move after the back-end server changed keys
    // (header bit 3); and moves under the new-path rate limits. Header bit
    // 4: a protected relay session driven directly.
    let split: [(u8, &[u8]); 9] = [
        // Every offer, a handshake, an expiry and junk.
        (
            0xa2,
            &[
                3, 3, 3, 1, 7, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 2, 0, 2, 3, 3, 7, 2, 0, 0x16,
            ],
        ),
        // One forward at most, new limits, one refused, a dropping route.
        (
            0xa3,
            &[
                0, 0, 0, 0, 7, 0, 0, 1, 0, 1, 1, 3, 7, 0, 1, 1, 4, 0, 3, 3, 0, 0, 0, 0, 0, 4, 4, 2,
                1, 0, 0, 0, 0, 0, 5, 1, 0, 2, 1,
            ],
        ),
        // One unvalidated forward per source, two in all: eviction.
        (
            0xa2,
            &[
                3, 1, 0, 7, 7, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0, 2, 1, 3, 7, 5, 0,
            ],
        ),
        // Routed: copies, then a move, then copies of a second client.
        (0xa6, &[3, 3, 3, 7, 7, 2, 1, 0, 3, 0, 1, 1, 1, 1, 2, 3, 7]),
        // Routed, one path: the move finds no room; a replaced acceptor.
        (0xa7, &[3, 3, 3, 7, 7, 0, 1, 2, 2, 3, 5, 1, 1]),
        // Routed after a key change (bit 3): a move.
        (0xae, &[3, 3, 3, 7, 7, 2, 1, 0, 2, 1, 3, 7]),
        // Routed, copies then a move under rate limits: one path a day
        // per forward, then one new path a second in all.
        (0xa6, &[3, 3, 3, 7, 7, 14, 1, 0, 3, 0, 1]),
        (0xa7, &[3, 3, 3, 7, 7, 18, 1, 1, 3, 1, 2]),
        // A protected relay session driven directly (header bit 4).
        (0xb2, &[]),
    ];
    for (header, ops) in split {
        let mut seed = vec![header];
        seed.extend_from_slice(ops);
        seeds.push(seed);
    }

    // 0-RTT (see `early.rs`): mode (the setting and the ticket's address,
    // no setting, another address, stateless tickets), early datagrams and
    // flags (low-level datagrams replayed afterwards, an abandoned
    // handshake, early data in the ClientHello's datagram). Each mode
    // through `UdpClient::send_early_data` and as replayed datagrams, on
    // both providers, abandoned handshakes with and without early data,
    // and early data sharing the ClientHello's datagram.
    for (header, early) in [
        (0x90, [0, 2, 0]),
        (0x91, [0, 3, 1]),
        (0x90, [1, 1, 0]),
        (0x91, [1, 2, 1]),
        (0x90, [2, 1, 1]),
        (0x91, [2, 2, 0]),
        (0x90, [3, 1, 0]),
        (0x91, [3, 1, 1]),
        (0x90, [0, 1, 2]),
        (0x91, [0, 0, 2]),
        (0x90, [1, 1, 2]),
        (0x91, [0, 2, 5]),
        (0x90, [0, 1, 6]),
        (0x90, [1, 2, 5]),
    ] {
        let mut seed = vec![header];
        seed.extend_from_slice(&early);
        seeds.push(seed);
    }

    // A blocking connect on each provider and key type: traffic, key
    // updates on both sides, read timeouts, a split client, accessors,
    // and the client's close_notify.
    for header in [0, RUSTCRYPTO, 4, 8 | 1] {
        let mut p = Program::new(header, 1);
        p.connect(false)
            .traffic(0)
            .key_update(false, 0, true)
            .key_update(true, 0, false)
            .send(0, b"after the key updates")
            .server_send(0, b"after the key updates", true)
            .read_timeout(false, 0, 0, true)
            .read_timeout(true, NOBODY, 0, false)
            .server_send(0, b"before the split", false)
            .split(0)
            .send(0, b"after the split")
            .server_send(0, b"after the split", true)
            .accessors()
            .close(false, 0, false)
            .accessors()
            .close(false, 0, false);
        seeds.push(p.0);
    }

    // Key updates through the adapters' own calls: sent at once by both
    // sides, refused for an address without a connection and after the
    // client's close_notify.
    for header in [0, RUSTCRYPTO] {
        let mut p = Program::new(header, 1);
        p.connect(false)
            .traffic(0)
            .adapter_key_update(false, 0, true)
            .adapter_key_update(true, 0, false)
            .adapter_key_update(true, NOBODY, false)
            .send(0, b"after the key updates")
            .server_send(0, b"after the key updates", true)
            .close(false, 0, false)
            .adapter_key_update(false, 0, false);
        seeds.push(p.0);
    }

    // Handshakes in rounds, with every read timeout; the server closes,
    // removes and refuses.
    for timeout in 0..4u8 {
        let mut p = Program::new(0, timeout);
        p.start(0, 0, timeout, 8)
            .start(0, 0, 3 - timeout, 8)
            .traffic(1)
            .close(true, 0, true)
            .send(0, b"to a closed server")
            .remove(1)
            .send(1, b"to a server that forgot")
            .server_send(1, b"to a forgotten client", true)
            .key_update(true, 1, false)
            .server_send(NOBODY, b"to nobody", false)
            .close(true, NOBODY, false)
            .remove(NOBODY)
            .accessors();
        seeds.push(p.0);
    }

    // The handshake limit: the second handshake evicts the first, which
    // then completes on its side only; the limit lowered below the
    // handshakes in progress; handshakes that time out; a handshake
    // removed.
    let mut p = Program::new(0, 0);
    p.limits(1, 255)
        .start(0, 0, 0, 2)
        .start(0, 0, 0, 2)
        .accessors()
        .rounds(0, 8)
        .rounds(1, 8)
        .send(0, b"evicted")
        .send(1, b"admitted")
        .limits(4, 255)
        .start(0, 0, 0, 2)
        .start(0, 0, 0, 2)
        .limits(0, 5)
        .accessors()
        .wait(15)
        .accessors()
        .remove(2)
        .remove(3);
    seeds.push(p.0);
    let mut p = Program::new(0, 0);
    p.limits(2, 0)
        .start(0, 0, 0, 2)
        .wait(3)
        .rounds(0, 8)
        .limits(2, 255)
        .start(0, 0, 0, 2)
        .remove(1)
        .rounds(1, 8)
        .accessors();
    seeds.push(p.0);

    // Junk: floods from other sockets (with a zero read timeout), from a
    // connected client's socket and from a handshaking one, and from the
    // server's socket to clients; the connections carry on.
    let mut p = Program::new(0, 0);
    p.connect(false)
        .junk(0, 99, &[0x0c, 0x1f, 0x03])
        .junk(1, 30, &[0x00])
        .junk(4, 20, &[0x1c, 0x04])
        .junk_to_client(0, &[0x0f, 0x10])
        .traffic(0)
        .start(0, 0, 1, 1)
        .junk(5, 0, &[0x08])
        .junk_to_client(1, &[0x02])
        .rounds(1, 8)
        .read_timeout(true, NOBODY, 3, false)
        .junk(0, 64, &[0x14, 0x18])
        .key_update(false, 0, true)
        .traffic(0)
        .accessors()
        .close(false, 0, false);
    seeds.push(p.0);

    // Live OCSP, refused by a client without a handler and answered (good,
    // twice, refused) by one with it; a server configuration
    // without a cookie sealer; small and large datagrams.
    let mut p = Program::new(NO_SEALER, 0);
    p.connect(true)
        .start(5, 0, 1, 8)
        .start(5 | 1 << 3, 0, 1, 8)
        .start(5 | 2 << 3, 744, 1, 8)
        .accessors()
        .traffic(3)
        .wait(1);
    seeds.push(p.0);

    // close_notify during the handshake, from either side.
    let mut p = Program::new(0, 0);
    p.start(0, 0, 1, 1)
        .close(false, 0, false)
        .rounds(0, 8)
        .start(0, 0, 1, 2)
        .close(true, 1, true)
        .rounds(1, 8)
        .accessors();
    seeds.push(p.0);

    seeds
}
