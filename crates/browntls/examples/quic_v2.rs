//! Drive QUIC-TLS over ordered in-memory CRYPTO delivery. The first
//! client flight models v1 packets. The server selects v2 after checking
//! the client's version information. The first server flight models v2
//! packets, which tell the client to make the same switch.
//!
//! After the handshake, protect two 1-RTT payloads on distinct paths.
//! Use a QUIC transport for packet framing and network traffic.

mod quic_v2_common;

use std::collections::VecDeque;

use browntls::pki_types::ServerName;
use browntls::quic::{ClientConnection, Driver, Event, Install, ServerConnection, Side, Version};

use quic_v2_common::{
    CLIENT_PARAMS, CarrierState, Flight, Result, SERVER_PARAMS, configs, invalid, report,
    ticket_received,
};

struct Peer {
    driver: Driver,
    carrier: CarrierState,
    inbound: VecDeque<Flight>,
    complete: bool,
}

impl Peer {
    fn new(driver: Driver, side: Side) -> Self {
        Self {
            driver,
            carrier: CarrierState::new(side),
            inbound: VecDeque::new(),
            complete: false,
        }
    }

    fn step(&mut self, remote: &mut Self) -> Result<()> {
        match self.driver.next_event()? {
            Event::Read(level) => {
                let Some(flight) = self.inbound.front_mut() else {
                    return Ok(());
                };
                if flight.level != level {
                    return Err(invalid("unexpected CRYPTO encryption level").into());
                }
                self.carrier.observe(level, flight.version)?;
                if self.driver.connection().version() != self.carrier.version {
                    self.driver.set_version(self.carrier.version)?;
                }
                flight.offset += self.driver.read(level, &flight.bytes[flight.offset..])?;
                if flight.offset == flight.bytes.len() {
                    self.inbound.pop_front();
                }
            }
            Event::Write { level, bytes } => {
                remote
                    .inbound
                    .push_back(Flight::new(level, self.carrier.version, bytes));
            }
            Event::Keys(keys @ Install::OneRtt { .. }) => self.carrier.application = Some(keys),
            Event::Keys(_) => {}
            Event::ValidateParameters(params) => {
                let accepted = self.carrier.validate(&params);
                if accepted && self.driver.connection().version() != self.carrier.version {
                    self.driver.set_version(self.carrier.version)?;
                }
                self.driver.validate_parameters(accepted)?;
            }
            Event::HandshakeComplete => self.complete = true,
            Event::Revocation(_) => {
                return Err(invalid("unexpected revocation check with demo configuration").into());
            }
        }
        Ok(())
    }
}

fn main() -> Result<()> {
    let (client_config, server_config) = configs()?;
    if !client_config.supports_quic_multipath() || !server_config.supports_quic_multipath() {
        return Err(invalid("multipath support required for this example").into());
    }
    let origin = ServerName::try_from("localhost")?;
    let client = ClientConnection::new(client_config, Version::V1, origin, CLIENT_PARAMS.to_vec())?;
    let server = ServerConnection::new(server_config, Version::V1, SERVER_PARAMS.to_vec())?;
    let mut client = Peer::new(Driver::client(client)?, Side::Client);
    let mut server = Peer::new(Driver::server(server)?, Side::Server);

    // A finite pump bounds both pending flights and time spent waiting
    // for progress. Keep driving after TLS completes to receive a ticket.
    for _ in 0..64 {
        client.step(&mut server)?;
        server.step(&mut client)?;
        if client.complete && server.complete && ticket_received(client.driver.connection()) {
            return report(
                client.driver.connection(),
                server.driver.connection(),
                &client.carrier,
                &server.carrier,
            );
        }
    }
    Err(invalid("handshake or ticket delivery did not finish").into())
}
