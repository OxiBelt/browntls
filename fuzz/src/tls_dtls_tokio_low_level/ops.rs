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
//! error for the operation that flushed it, which leaves the model's
//! checks as they were (its send was never confirmed), and the
//! connection's own output after backing off to a smaller size. The
//! limits are above 256 bytes, the bottom of that back-off, and no CIDs
//! are negotiated, so that output never fails an operation: `EMSGSIZE` is
//! accepted only from a send, or from an operation of a driver that may
//! still hold the datagram of a cancelled or timed-out send.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::ops::DerefMut;
use std::time::Duration;

use browntls_core::SideData;
use browntls_core::dtls::{ConnectionCommon, is_datagram_too_big};
use browntls_tokio::dtls::Recv;
use browntls_tokio::dtls::low_level::{ClientDriver, DriverParts, DtlsDriver, ServerDriver};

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
    /// Whether the client, or the server, may hold the sealed datagram of
    /// a send that did not complete (cancelled or timed out), which the
    /// next operation that flushes sends first.
    client_unsent: bool,
    server_unsent: bool,
}

/// Whether `error` is of an expected kind; a refusal of the connection
/// (`InvalidData`) is recorded as a failure.
fn expected(error: &io::Error, failed: &mut bool) {
    match error.kind() {
        ErrorKind::TimedOut
        | ErrorKind::InvalidInput
        | ErrorKind::BrokenPipe
        | ErrorKind::Unsupported => {}
        _ => *failed = true,
    }
}

/// Checks the result of an operation that flushes a driver's pending
/// datagram, and updates `unsent` (see `Session::client_unsent`). Only
/// application data can be refused as too big: the datagram of the
/// operation itself when it is a send (`sends`), or one left by an
/// earlier send while `unsent`. Either way it was dropped.
fn flushed<T>(result: &io::Result<T>, sends: bool, unsent: &mut bool, failed: &mut bool) {
    match result {
        Ok(_) => *unsent = false,
        Err(error) if is_datagram_too_big(error) => {
            assert!(
                sends || *unsent,
                "the connection's own output failed an operation as too big"
            );
            reached("too big");
            *unsent = false;
        }
        Err(error) => {
            // A send that timed out may have sealed its datagram.
            if sends && error.kind() == ErrorKind::TimedOut {
                *unsent = true;
            }
            expected(error, failed);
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
            client_unsent: false,
            server_unsent: false,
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
                flushed(&result, true, &mut self.client_unsent, &mut self.failed);
            }
            1 => {
                let (id, datagram) = self.to_client.register(input.short_field());
                let result = self.server.as_mut().expect(DRIVER).send(&datagram).await;
                if result.is_ok() {
                    self.to_client.confirm(id);
                    reached("server send");
                }
                flushed(&result, true, &mut self.server_unsent, &mut self.failed);
            }
            2 => {
                let result = self.client.as_mut().expect(DRIVER).recv().await;
                flushed(&result, false, &mut self.client_unsent, &mut self.failed);
                match result {
                    Ok(Some(record)) => {
                        self.to_client.arrived(record, self.strict);
                        // The record is the driver's buffer, lent mutably.
                        record.reverse();
                        reached("client recv in place");
                    }
                    Ok(None) => reached("server closed"),
                    Err(_) => {}
                }
            }
            3 => self.recv_into(input).await,
            4 => {
                let result = self
                    .client
                    .as_mut()
                    .expect(DRIVER)
                    .refresh_traffic_keys()
                    .await;
                self.key_update(result, true);
            }
            5 => {
                let result = self
                    .server
                    .as_mut()
                    .expect(DRIVER)
                    .refresh_traffic_keys()
                    .await;
                self.key_update(result, false);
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
                flushed(&result, false, &mut self.client_unsent, &mut self.failed);
                reached("client close");
            }
            11 => {
                let result = self.server.as_mut().expect(DRIVER).close().await;
                flushed(&result, false, &mut self.server_unsent, &mut self.failed);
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
        let server = self.server.as_mut().expect(DRIVER);
        let result = server.recv_into(&mut buf).await;
        flushed(&result, false, &mut self.server_unsent, &mut self.failed);
        match result {
            Ok(Recv::Data(n)) => {
                self.to_server.arrived(&buf[..n], self.strict);
                reached("server recv_into");
            }
            Ok(Recv::Closed) => reached("client closed"),
            Err(error) if error.kind() == ErrorKind::InvalidInput => {
                // The record stays for the next receive, which lends it.
                let result = server.recv().await;
                flushed(&result, false, &mut self.server_unsent, &mut self.failed);
                if let Ok(Some(record)) = result {
                    assert!(record.len() > len);
                    self.to_server.arrived(record, self.strict);
                    reached("short buffer retained");
                }
            }
            Err(_) => {}
        }
    }

    fn key_update(&mut self, result: io::Result<()>, client: bool) {
        if self.v12 {
            assert!(result.is_err(), "a DTLS 1.2 KeyUpdate");
        }
        match &result {
            Ok(()) => reached("key update"),
            Err(error) if error.kind() == ErrorKind::Unsupported => reached("no 1.2 key update"),
            Err(_) => {}
        }
        let unsent = if client {
            &mut self.client_unsent
        } else {
            &mut self.server_unsent
        };
        flushed(&result, false, unsent, &mut self.failed);
    }

    /// Operations polled once, their results checked like any other's: one
    /// may be where the connection fails for good. A client send does when
    /// the retransmission limit is reached and data waits unread ahead of
    /// the ACK (see the driver's module documentation).
    async fn cancel(&mut self, input: &mut Input<'_>) {
        match input.choose(4) {
            0 => {
                let (id, datagram) = self.to_server.register(b"cancelled");
                match poll_once(self.client.as_mut().expect(DRIVER).send(&datagram)).await {
                    // Dropped mid-send: its datagram may be pending.
                    None => self.client_unsent = true,
                    Some(result) => {
                        if result.is_ok() {
                            self.to_server.confirm(id);
                        }
                        flushed(&result, true, &mut self.client_unsent, &mut self.failed);
                    }
                }
            }
            1 => {
                if let Some(result) = poll_once(self.client.as_mut().expect(DRIVER).recv()).await {
                    flushed(&result, false, &mut self.client_unsent, &mut self.failed);
                    if let Ok(Some(record)) = result {
                        self.to_client.arrived(record, self.strict);
                    }
                }
            }
            2 => {
                if let Some(result) = poll_once(self.server.as_mut().expect(DRIVER).recv()).await {
                    flushed(&result, false, &mut self.server_unsent, &mut self.failed);
                    if let Ok(Some(record)) = result {
                        self.to_server.arrived(record, self.strict);
                    }
                }
            }
            _ => {
                let client = self.client.as_mut().expect(DRIVER);
                if let Some(result) = poll_once(client.refresh_traffic_keys()).await {
                    flushed(&result, false, &mut self.client_unsent, &mut self.failed);
                }
            }
        }
        reached("cancelled");
    }

    /// Takes one driver apart and makes it again on the same clock.
    fn rebuild(&mut self, client: bool) {
        if client {
            let timeout = self.client.as_mut().expect(DRIVER).timeout();
            let mut parts = self.client.take().expect(DRIVER).into_parts();
            for record in &parts.received {
                self.to_client.arrived(record, self.strict);
            }
            send_unsent(&mut parts);
            self.client_unsent = false;
            let mut client = DtlsDriver::with_clock_origin(
                parts.connection,
                parts.transport,
                parts.clock_origin,
            );
            client.set_timeout(timeout);
            self.client = Some(client);
        } else {
            let timeout = self.server.as_mut().expect(DRIVER).timeout();
            let mut parts = self.server.take().expect(DRIVER).into_parts();
            for record in &parts.received {
                self.to_server.arrived(record, self.strict);
            }
            for data in &parts.early_data {
                self.early.arrived(data, false);
            }
            send_unsent(&mut parts);
            self.server_unsent = false;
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
        // Never sent: its first bytes are no registered number. Its own
        // data is never sealed, so only a pending datagram can be too big.
        assert!(result.is_err(), "an oversized send succeeded");
        let unsent = if client {
            &mut self.client_unsent
        } else {
            &mut self.server_unsent
        };
        flushed(&result, false, unsent, &mut self.failed);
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

/// Sends the unsent datagram of a driver taken apart as the driver would:
/// within the link's size limit, or else refused as too big, which backs
/// the connection's own output off and drops application data (its send
/// was never confirmed).
fn send_unsent<C, D>(parts: &mut DriverParts<Link, C>)
where
    C: DerefMut<Target = ConnectionCommon<D>>,
    D: SideData,
{
    let unsent = std::mem::take(&mut parts.unsent);
    if unsent.is_empty() {
        return;
    }
    reached("unsent datagram");
    if unsent.len() <= parts.transport.limit {
        parts.transport.send_raw(unsent);
    } else if parts.unsent_is_protocol {
        parts.connection.datagram_too_big(unsent.len());
    }
}
