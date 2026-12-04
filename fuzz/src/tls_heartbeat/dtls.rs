//! Heartbeats on DTLS connections in memory, with fuzz-chosen loss and a
//! virtual clock: requests, retransmission (RFC 6520 §3), path MTU probes
//! (§5.1) and their refusal as too big.

use std::sync::Arc;
use std::time::Duration;

use browntls_core::Error;
use browntls_core::dtls::{ClientConnection, ServerConnection, Versions};
use browntls_core::heartbeat::HeartbeatError;

use super::{Choice, MAX_OPS, request};
use crate::input::{Input, put_short_field};
use crate::tls_conn::setup::server_name;

/// Two connections and the datagrams each direction loses: bit `i` of a
/// mask loses the `i`-th datagram of the next eight.
struct Net {
    now: Duration,
    client: ClientConnection,
    server: ServerConnection,
    loss: [u8; 2],
}

impl Net {
    fn new(choice: &Choice) -> Option<Self> {
        let versions = match choice.tls12 {
            true => Versions::V1_2,
            false => Versions::V1_3,
        };
        let client = ClientConnection::new_with_versions(
            Arc::new(choice.client_config()),
            server_name(),
            versions,
        )
        .ok()?;
        let server = ServerConnection::new_with_versions(
            Arc::new(choice.server_config()),
            b"192.0.2.1:4433",
            versions,
        )
        .ok()?;
        Some(Self {
            now: Duration::from_secs(100),
            client,
            server,
            loss: [0; 2],
        })
    }

    /// Whether the next datagram of `direction` is lost.
    fn lost(&mut self, direction: usize) -> bool {
        let mask = &mut self.loss[direction];
        let lost = *mask & 1 != 0;
        *mask >>= 1;
        lost
    }

    /// Delivers datagrams until neither side writes; `max_len` drops
    /// longer datagrams of the client (a path MTU).
    fn pump(&mut self, max_len: usize) -> Result<(), Error> {
        for _ in 0..64 {
            let mut moved = false;
            let mut out = Vec::new();
            while self.client.write_datagram(&mut out, self.now)? {
                if !self.lost(0) && out.len() <= max_len {
                    self.server.read_datagram(&mut out, self.now)?;
                }
                out.clear();
                moved = true;
            }
            while self.server.write_datagram(&mut out, self.now)? {
                if !self.lost(1) {
                    self.client.read_datagram(&mut out, self.now)?;
                }
                out.clear();
                moved = true;
            }
            if !moved {
                break;
            }
        }
        Ok(())
    }

    /// Fires the next timer of either side.
    fn advance(&mut self) -> Result<(), Error> {
        let next = match (self.client.next_timeout(), self.server.next_timeout()) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => match a.or(b) {
                Some(t) => t,
                None => return Ok(()),
            },
        };
        self.now = self.now.max(next);
        self.client.handle_timeout(self.now)?;
        self.server.handle_timeout(self.now)
    }
}

/// Operations (modulo 6): a client request, a server request, an exchange
/// (with a path MTU byte: `byte * 8 + 256`, none when zero), a timer,
/// loss masks for both directions, the client's refusal of its next
/// datagram as too big.
pub(super) fn run(choice: Choice, input: &mut Input) {
    let Some(mut net) = Net::new(&choice) else {
        return;
    };
    for _ in 0..32 {
        if net.pump(usize::MAX).is_err() || net.advance().is_err() {
            return;
        }
        if !net.client.is_handshaking() && !net.server.is_handshaking() {
            break;
        }
    }
    if net.client.is_handshaking() || net.server.is_handshaking() {
        return;
    }
    choice.check_modes(&net.client, &net.server);
    let mut asked: [Option<Vec<u8>>; 2] = [None, None];
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        let result = match input.choose(6) {
            0 => {
                let (payload, padding) = request(input);
                let result = net.client.send_heartbeat_request(&payload, padding);
                check(&choice, choice.client_may_ask(), &asked[0], &result);
                if result.is_ok() {
                    asked[0] = Some(payload);
                }
                Ok(())
            }
            1 => {
                let (payload, padding) = request(input);
                let result = net.server.send_heartbeat_request(&payload, padding);
                check(&choice, choice.server_may_ask(), &asked[1], &result);
                if result.is_ok() {
                    asked[1] = Some(payload);
                }
                Ok(())
            }
            2 => {
                let max_len = match input.byte() {
                    0 => usize::MAX,
                    byte => usize::from(byte) * 8 + 256,
                };
                net.pump(max_len)
            }
            3 => net.advance(),
            4 => {
                net.loss = [input.byte(), input.byte()];
                Ok(())
            }
            _ => {
                let mut out = Vec::new();
                match net.client.write_datagram(&mut out, net.now) {
                    Ok(true) => {
                        net.client.datagram_too_big(out.len());
                        Ok(())
                    }
                    Ok(false) => Ok(()),
                    Err(err) => Err(err),
                }
            }
        };
        if let Err(err) = result {
            // Only a request that went unanswered ends a connection.
            assert_eq!(err, Error::Heartbeat(HeartbeatError::Unanswered));
            return;
        }
        for (side, response) in [
            net.client.take_heartbeat_response(),
            net.server.take_heartbeat_response(),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(response) = response {
                assert_eq!(Some(response), asked[side].take());
            }
        }
        // A request abandoned (a probe) is no longer in flight.
        if !net.client.heartbeat_request_in_flight() {
            asked[0] = None;
        }
        if !net.server.heartbeat_request_in_flight() {
            asked[1] = None;
        }
    }
}

/// A request's result agrees with the model, but for its size: the
/// record limit depends on the epoch's expansion.
fn check(choice: &Choice, may_ask: bool, asked: &Option<Vec<u8>>, result: &Result<(), Error>) {
    match result {
        Ok(()) => assert!(may_ask && asked.is_none()),
        Err(Error::Heartbeat(HeartbeatError::NotNegotiated)) => assert!(!choice.negotiated()),
        Err(Error::Heartbeat(HeartbeatError::PeerRefusesRequests)) => {
            assert!(choice.negotiated() && !may_ask)
        }
        Err(Error::Heartbeat(HeartbeatError::RequestInFlight)) => assert!(asked.is_some()),
        Err(Error::Heartbeat(
            HeartbeatError::PaddingTooShort | HeartbeatError::MessageTooLarge,
        )) => assert!(may_ask && asked.is_none()),
        Err(err) => panic!("{err:?}"),
    }
}

/// DTLS 1.3 and 1.2 inputs: requests both ways, an exchange, loss with
/// retransmission, a probe dropped by the path and one refused as too big,
/// and an unanswered request.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let ask = |side: u8, payload: &[u8], padding: u8| {
        let mut op = vec![side];
        put_short_field(&mut op, payload);
        op.push(padding);
        op
    };
    let mut seeds = Vec::new();
    for config in [0x0a, 0x0b, 0x12, 0x02] {
        let mut seed = vec![3, config];
        seed.extend(ask(0, b"client", 4));
        seed.extend(ask(1, b"server", 4));
        seed.extend([2, 0]);
        seed.extend([4, 1, 1]);
        seed.extend(ask(0, b"lost", 4));
        seed.extend([2, 0, 3, 2, 0, 3, 2, 0]);
        // A probe of 1400 bytes over a path of 1200.
        seed.extend(ask(0, b"probe", 120));
        seed.extend([2, 118, 3, 2, 118, 3, 2, 118, 3, 2, 118]);
        seed.extend(ask(0, b"too big", 200));
        seed.push(5);
        seed.extend(ask(0, b"short", 1));
        seed.extend([4, 0xff, 0xff]);
        seed.extend(ask(0, b"unanswered", 4));
        seed.extend([2, 0, 3, 3, 3]);
        seeds.push(seed);
    }
    seeds
}
