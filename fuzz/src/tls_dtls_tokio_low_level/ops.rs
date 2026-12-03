//! The action loop over two established drivers, and the model of each
//! direction.
//!
//! Actions (a selector byte modulo 16, then its arguments): 0 and 1 a
//! client or server send of a short field; 2 a client receive, lent and
//! changed in place; 3 a server `recv_into` with a buffer of a chosen
//! length; 4 and 5 a client or server KeyUpdate; 6 an operation polled once
//! and dropped; 7 an operation deadline; 8 a link's gate; 9 junk to one
//! side; 10 and 11 a client or server close; 12 `into_parts` and a rebuilt
//! driver; 13 an MTU through `get_mut` and a size limit of both links,
//! over which they refuse datagrams as too big; 14 the accessors; 15 an
//! oversized send.
//!
//! A datagram refused as too big is dropped: application data with an
//! error for the operation that flushed it, which is expected and leaves
//! the model's checks as they were (its send was never confirmed), and
//! the connection's own output after backing off to a smaller size.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::time::Duration;

use browntls_core::dtls::is_datagram_too_big;
use browntls_tokio::dtls::Recv;
use browntls_tokio::dtls::low_level::{ClientDriver, DtlsDriver, ServerDriver};

use super::net::Link;
use super::{STEP, poll_once, reached};
use crate::input::Input;

const MAX_ACTIONS: usize = 32;
const DRIVER: &str = "driver in place";
/// How long a final receive waits for more (paused time).
const DRAIN: Duration = Duration::from_millis(200);
/// The links' size limits: none, then below and around the largest
/// application datagram (a short field and its number, sealed), and above
/// the smallest size handshake output backs off to (256 bytes).
const LIMITS: [usize; 4] = [usize::MAX, 260, 280, 300];

/// One direction's datagrams: what was sent, confirmed and received.
#[derive(Default)]
pub(super) struct Flow {
    next: u16,
    sent: BTreeMap<u16, Vec<u8>>,
    confirmed: BTreeSet<u16>,
    received: BTreeSet<u16>,
    last: Option<u16>,
}

impl Flow {
    /// Numbers `body`; the datagram to send.
    pub(super) fn register(&mut self, body: &[u8]) -> (u16, Vec<u8>) {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        let mut datagram = id.to_be_bytes().to_vec();
        datagram.extend_from_slice(body);
        self.sent.insert(id, datagram.clone());
        (id, datagram)
    }

    /// The send of `id` returned successfully.
    pub(super) fn confirm(&mut self, id: u16) {
        self.confirmed.insert(id);
    }

    /// Checks a received datagram: sent, once, and in order when `strict`.
    pub(super) fn arrived(&mut self, datagram: &[u8], strict: bool) {
        let (id, _) = datagram
            .split_first_chunk::<2>()
            .expect("numbered datagram");
        let id = u16::from_be_bytes(*id);
        assert_eq!(
            self.sent.get(&id).map(Vec::as_slice),
            Some(datagram),
            "forged datagram"
        );
        assert!(self.received.insert(id), "datagram {id} received twice");
        if strict {
            assert!(self.last < Some(id), "datagram {id} out of order");
        }
        self.last = Some(id);
    }

    /// Every confirmed datagram arrived.
    pub(super) fn complete(&self) -> bool {
        self.confirmed.is_subset(&self.received)
    }
}

pub(super) struct Session {
    // Taken out only while `rebuild` takes one apart.
    client: Option<ClientDriver<Link>>,
    server: Option<ServerDriver<Link>>,
    to_server: Flow,
    to_client: Flow,
    /// 0-RTT data, checked by the early program.
    pub(super) early: Flow,
    /// No faults and no junk: nothing is lost or reordered.
    strict: bool,
    /// An error outside the expected kinds: completeness is not checked.
    failed: bool,
    v12: bool,
}

/// Whether `result` failed with an expected kind; a refusal of the
/// connection (`InvalidData`) is recorded as a failure. A datagram the
/// link refused as too big was dropped, the connection kept.
fn expected(result: &io::Result<()>, failed: &mut bool) {
    if let Err(error) = result {
        if is_datagram_too_big(error) {
            reached("too big");
            return;
        }
        match error.kind() {
            ErrorKind::TimedOut
            | ErrorKind::InvalidInput
            | ErrorKind::BrokenPipe
            | ErrorKind::Unsupported => {}
            _ => *failed = true,
        }
    }
}

impl Session {
    pub(super) fn new(
        client: ClientDriver<Link>,
        server: ServerDriver<Link>,
        strict: bool,
        v12: bool,
    ) -> Self {
        Self {
            client: Some(client),
            server: Some(server),
            to_server: Flow::default(),
            to_client: Flow::default(),
            early: Flow::default(),
            strict,
            failed: false,
            v12,
        }
    }

    pub(super) async fn run(&mut self, mut input: Input<'_>) {
        for _ in 0..MAX_ACTIONS {
            if input.is_empty() {
                break;
            }
            self.action(&mut input).await;
        }
        self.drain().await;
    }

    async fn action(&mut self, input: &mut Input<'_>) {
        match input.byte() % 16 {
            0 => {
                let (id, datagram) = self.to_server.register(input.short_field());
                let result = self.client.as_mut().expect(DRIVER).send(&datagram).await;
                if result.is_ok() {
                    self.to_server.confirm(id);
                    reached("client send");
                }
                expected(&result, &mut self.failed);
            }
            1 => {
                let (id, datagram) = self.to_client.register(input.short_field());
                let result = self.server.as_mut().expect(DRIVER).send(&datagram).await;
                if result.is_ok() {
                    self.to_client.confirm(id);
                    reached("server send");
                }
                expected(&result, &mut self.failed);
            }
            2 => match self.client.as_mut().expect(DRIVER).recv().await {
                Ok(Some(record)) => {
                    self.to_client.arrived(record, self.strict);
                    // The record is the driver's buffer, lent mutably.
                    record.reverse();
                    reached("client recv in place");
                }
                Ok(None) => reached("server closed"),
                Err(error) => expected(&Err(error), &mut self.failed),
            },
            3 => self.recv_into(input).await,
            4 => {
                let result = self
                    .client
                    .as_mut()
                    .expect(DRIVER)
                    .refresh_traffic_keys()
                    .await;
                self.key_update(result);
            }
            5 => {
                let result = self
                    .server
                    .as_mut()
                    .expect(DRIVER)
                    .refresh_traffic_keys()
                    .await;
                self.key_update(result);
            }
            6 => self.cancel(input).await,
            7 => {
                let timeout =
                    [Duration::ZERO, Duration::from_millis(1), DRAIN, STEP][input.choose(4)];
                if input.bool() {
                    self.client
                        .as_mut()
                        .expect(DRIVER)
                        .set_timeout(Some(timeout));
                    assert_eq!(self.client.as_mut().expect(DRIVER).timeout(), Some(timeout));
                } else {
                    self.server
                        .as_mut()
                        .expect(DRIVER)
                        .set_timeout(Some(timeout));
                }
                reached("timeout");
            }
            8 => {
                let closed = input.bool();
                if input.bool() {
                    self.client
                        .as_mut()
                        .expect(DRIVER)
                        .get_ref()
                        .0
                        .gate
                        .set(closed);
                } else {
                    self.server
                        .as_mut()
                        .expect(DRIVER)
                        .get_ref()
                        .0
                        .gate
                        .set(closed);
                }
            }
            9 => {
                let junk = input.short_field().to_vec();
                // To the client through the server's link, or back.
                if input.bool() {
                    self.server
                        .as_mut()
                        .expect(DRIVER)
                        .get_ref()
                        .0
                        .send_raw(junk);
                } else {
                    self.client
                        .as_mut()
                        .expect(DRIVER)
                        .get_ref()
                        .0
                        .send_raw(junk);
                }
                self.strict = false;
                reached("junk");
            }
            10 => {
                let result = self.client.as_mut().expect(DRIVER).close().await;
                expected(&result, &mut self.failed);
                reached("client close");
            }
            11 => {
                let result = self.server.as_mut().expect(DRIVER).close().await;
                expected(&result, &mut self.failed);
                reached("server close");
            }
            12 => self.rebuild(input.bool()),
            13 => {
                // One byte: the MTU modulo 3, the limit above that.
                let choice = input.choose(12);
                let mtu = [256, 512, 1200][choice % 3];
                let limit = LIMITS[choice / 3];
                let (link, conn) = self.client.as_mut().expect(DRIVER).get_mut();
                let _ = conn.set_mtu(mtu);
                link.limit = limit;
                let (link, conn) = self.server.as_mut().expect(DRIVER).get_mut();
                let _ = conn.set_mtu(mtu);
                link.limit = limit;
            }
            14 => self.accessors().await,
            _ => self.oversized(input.bool()).await,
        }
    }

    async fn recv_into(&mut self, input: &mut Input<'_>) {
        let len = [0, 2, 16, 64, 2048][input.choose(5)];
        let mut buf = vec![0; len];
        match self
            .server
            .as_mut()
            .expect(DRIVER)
            .recv_into(&mut buf)
            .await
        {
            Ok(Recv::Data(n)) => {
                self.to_server.arrived(&buf[..n], self.strict);
                reached("server recv_into");
            }
            Ok(Recv::Closed) => reached("client closed"),
            Err(error) if error.kind() == ErrorKind::InvalidInput => {
                // The record stays for the next receive, which lends it.
                if let Ok(Some(record)) = self.server.as_mut().expect(DRIVER).recv().await {
                    assert!(record.len() > len);
                    self.to_server.arrived(record, self.strict);
                    reached("short buffer retained");
                }
            }
            Err(error) => expected(&Err(error), &mut self.failed),
        }
    }

    fn key_update(&mut self, result: io::Result<()>) {
        if self.v12 {
            assert!(result.is_err(), "a DTLS 1.2 KeyUpdate");
        }
        match &result {
            Ok(()) => reached("key update"),
            Err(error) if error.kind() == ErrorKind::Unsupported => reached("no 1.2 key update"),
            Err(_) => {}
        }
        expected(&result, &mut self.failed);
    }

    async fn cancel(&mut self, input: &mut Input<'_>) {
        match input.choose(4) {
            0 => {
                let (id, datagram) = self.to_server.register(b"cancelled");
                if let Some(Ok(())) =
                    poll_once(self.client.as_mut().expect(DRIVER).send(&datagram)).await
                {
                    self.to_server.confirm(id);
                }
            }
            1 => {
                if let Some(Ok(Some(record))) =
                    poll_once(self.client.as_mut().expect(DRIVER).recv()).await
                {
                    self.to_client.arrived(record, self.strict);
                }
            }
            2 => {
                if let Some(Ok(Some(record))) =
                    poll_once(self.server.as_mut().expect(DRIVER).recv()).await
                {
                    self.to_server.arrived(record, self.strict);
                }
            }
            _ => {
                let _ = poll_once(self.client.as_mut().expect(DRIVER).refresh_traffic_keys()).await;
            }
        }
        reached("cancelled");
    }

    /// Takes one driver apart and makes it again on the same clock.
    fn rebuild(&mut self, client: bool) {
        if client {
            let timeout = self.client.as_mut().expect(DRIVER).timeout();
            let parts = self.client.take().expect(DRIVER).into_parts();
            for record in &parts.received {
                self.to_client.arrived(record, self.strict);
            }
            if !parts.unsent.is_empty() {
                parts.transport.send_raw(parts.unsent);
                reached("unsent datagram");
            }
            let mut client = DtlsDriver::with_clock_origin(
                parts.connection,
                parts.transport,
                parts.clock_origin,
            );
            client.set_timeout(timeout);
            self.client = Some(client);
        } else {
            let timeout = self.server.as_mut().expect(DRIVER).timeout();
            let parts = self.server.take().expect(DRIVER).into_parts();
            for record in &parts.received {
                self.to_server.arrived(record, self.strict);
            }
            for data in &parts.early_data {
                self.early.arrived(data, false);
            }
            if !parts.unsent.is_empty() {
                parts.transport.send_raw(parts.unsent);
                reached("unsent datagram");
            }
            let mut server = DtlsDriver::with_clock_origin(
                parts.connection,
                parts.transport,
                parts.clock_origin,
            );
            server.set_timeout(timeout);
            self.server = Some(server);
        }
        reached("rebuilt");
    }

    async fn accessors(&mut self) {
        let origin = self.client.as_mut().expect(DRIVER).clock_origin();
        assert!(origin.elapsed() >= Duration::ZERO);
        let _ = self.server.as_mut().expect(DRIVER).clock_origin();
        let _ = self.client.as_mut().expect(DRIVER).early_data_sent();
        let _ = self.client.as_mut().expect(DRIVER).is_early_data_accepted();
        let _ = format!("{:?} {:?}", self.client, self.server);
        // After the handshake, early data left from the handshake, if any.
        if let Ok(Some(data)) = self.server.as_mut().expect(DRIVER).recv_early_data().await {
            self.early.arrived(&data, false);
        }
        reached("accessors");
    }

    async fn oversized(&mut self, client: bool) {
        let result = if client {
            let max = self
                .client
                .as_mut()
                .expect(DRIVER)
                .get_ref()
                .1
                .max_application_data()
                .unwrap_or(0);
            self.client
                .as_mut()
                .expect(DRIVER)
                .send(&vec![0; max + 1])
                .await
        } else {
            let max = self
                .server
                .as_mut()
                .expect(DRIVER)
                .get_ref()
                .1
                .max_application_data()
                .unwrap_or(0);
            self.server
                .as_mut()
                .expect(DRIVER)
                .send(&vec![0; max + 1])
                .await
        };
        // Never sent: its first bytes are no registered number.
        assert!(result.is_err(), "an oversized send succeeded");
        expected(&result, &mut self.failed);
        reached("oversized");
    }

    /// Opens the gates, receives on both sides until nothing more comes,
    /// and checks completeness on an undisturbed link.
    async fn drain(&mut self) {
        self.client
            .as_mut()
            .expect(DRIVER)
            .get_ref()
            .0
            .gate
            .set(false);
        self.server
            .as_mut()
            .expect(DRIVER)
            .get_ref()
            .0
            .gate
            .set(false);
        self.client.as_mut().expect(DRIVER).set_timeout(Some(DRAIN));
        self.server.as_mut().expect(DRIVER).set_timeout(Some(DRAIN));
        for _ in 0..3 {
            while let Ok(Some(record)) = self.client.as_mut().expect(DRIVER).recv().await {
                self.to_client.arrived(record, self.strict);
            }
            while let Ok(Some(record)) = self.server.as_mut().expect(DRIVER).recv().await {
                self.to_server.arrived(record, self.strict);
            }
        }
        if self.strict && !self.failed {
            assert!(self.to_server.complete(), "client datagrams lost");
            assert!(self.to_client.complete(), "server datagrams lost");
            reached("complete");
        }
    }
}
