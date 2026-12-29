//! Drive two Tokio QUIC-TLS sessions over bounded in-memory CRYPTO
//! queues. Initial client bytes model v1 packets and the server's reply
//! models v2 packets, after the server validates the client parameters.
//! The carrier protects two 1-RTT payloads on distinct paths after
//! validating the fixed parameters. Network framing is omitted.

mod quic_v2_common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use browntls::pki_types::ServerName;
use browntls::quic::{Install, Level, Side, Version};
use browntls::tokio::quic::{Acceptor, Connector, CryptoIo, Session};

use quic_v2_common::{
    CLIENT_PARAMS, CarrierState, Flight, Result, SERVER_PARAMS, configs, invalid, report,
    ticket_received,
};

const QUEUE_DEPTH: usize = 4;
const CHUNK: usize = 512;

#[derive(Default)]
struct Direction {
    flights: VecDeque<Flight>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

struct Carrier {
    inbound: Rc<RefCell<Direction>>,
    outbound: Rc<RefCell<Direction>>,
    state: CarrierState,
}

impl Carrier {
    fn pair() -> (Self, Self) {
        let to_client = Rc::new(RefCell::new(Direction::default()));
        let to_server = Rc::new(RefCell::new(Direction::default()));
        let client = Self {
            inbound: to_client.clone(),
            outbound: to_server.clone(),
            state: CarrierState::new(Side::Client),
        };
        let server = Self {
            inbound: to_server,
            outbound: to_client,
            state: CarrierState::new(Side::Server),
        };
        (client, server)
    }
}

impl CryptoIo for Carrier {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut inbound = self.inbound.borrow_mut();
        let Some(flight) = inbound.flights.front_mut() else {
            inbound.reader = Some(cx.waker().clone());
            return Poll::Pending;
        };
        if flight.level != level {
            return Poll::Ready(Err(invalid("unexpected CRYPTO encryption level")));
        }
        self.state.observe(level, flight.version)?;
        let bytes = &flight.bytes[flight.offset..];
        let n = out.len().min(bytes.len());
        out[..n].copy_from_slice(&bytes[..n]);
        flight.offset += n;
        if flight.offset == flight.bytes.len() {
            inbound.flights.pop_front();
            if let Some(writer) = inbound.writer.take() {
                writer.wake();
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut outbound = self.outbound.borrow_mut();
        if outbound.flights.len() == QUEUE_DEPTH {
            outbound.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = bytes.len().min(CHUNK);
        outbound
            .flights
            .push_back(Flight::new(level, self.state.version, bytes[..n].to_vec()));
        if let Some(reader) = outbound.reader.take() {
            reader.wake();
        }
        Poll::Ready(Ok(n))
    }

    fn selected_version(&self) -> Version {
        self.state.version
    }

    fn poll_validate_parameters(
        &mut self,
        _: &mut Context<'_>,
        params: &[u8],
    ) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(self.state.validate(params)))
    }

    fn poll_ready_keys(&mut self, _: &mut Context<'_>, _: &Install) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn install_keys(&mut self, keys: Install) {
        if matches!(keys, Install::OneRtt { .. }) {
            self.state.application = Some(keys);
        }
    }
}

async fn drive_server(server: &mut Session<Carrier>) -> Result<()> {
    loop {
        server.step().await?;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (client_config, server_config) = configs()?;
    let (client_io, server_io) = Carrier::pair();
    let connector = Connector::new(client_config);
    let acceptor = Acceptor::new(server_config);
    if !connector.supports_quic_multipath() || !acceptor.supports_quic_multipath() {
        return Err(invalid("multipath support required for this example").into());
    }
    let mut client = connector.connect(
        ServerName::try_from("localhost")?,
        Version::V1,
        CLIENT_PARAMS.to_vec(),
        client_io,
    )?;
    let mut server = acceptor.accept(Version::V1, SERVER_PARAMS.to_vec(), server_io)?;

    // Use one deadline across the handshake and ticket delivery.
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(client.handshake(), server.handshake())?;
        tokio::select! {
            result = drive_server(&mut server) => result,
            result = async {
                while !ticket_received(client.connection()) {
                    client.step().await?;
                }
                Ok(())
            } => result,
        }
    })
    .await??;

    report(
        client.connection(),
        server.connection(),
        &client.io().state,
        &server.io().state,
    )
}
