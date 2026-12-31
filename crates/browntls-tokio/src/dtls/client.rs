//! A DTLS client driven by its caller, without a background task.

use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use browntls_core::dtls::{
    ClientConnection, Settings, UdpPathValidation, Versions, rrc::Selection,
};
use browntls_core::pki_types::ServerName;
use browntls_core::svcb::PreparedAttempt;
use browntls_core::{ClientConfig, ClientServerIdentity, Error};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::revocation::Lookup;
use super::wait::{Wait, transient};
use super::{
    IO_BURST, MAX_DATAGRAM, READS_AHEAD, Recv, budget_spent, check_key_update, io_error,
    poll_send_datagram, poll_send_output,
};
use crate::common::RevocationSource;

mod cid;
mod exported;
mod heartbeat;
mod old_path;
mod revocation;

/// A DTLS 1.3 client over a UDP socket the caller bound and connected.
///
/// Calls borrow the client exclusively. No task runs while it is idle:
/// drive a handshake or receive to process peer messages and timers. DTLS
/// preserves application datagrams; it does not reliably deliver them.
///
/// A timer that expired while no operation ran waits until up to 16
/// datagrams that already arrived are read, so that a server's ACK that
/// came in time is not counted as missing: a receive returns the data among
/// them one record per call and reads on in the next call, while other
/// operations act on the timer as soon as data waits unread.
///
/// Cancelling an operation preserves protocol state, received plaintext and
/// any pending ciphertext in this object. A cancelled `send` may already
/// have accepted its application datagram: subsequent operations finish
/// sending that same ciphertext before doing other I/O. Do not blindly
/// retry the plaintext, since that would enqueue another application
/// datagram. If the socket then refuses that datagram as too big
/// (`EMSGSIZE`), it is dropped and the error surfaces from the operation
/// that tried to send it; the connection stays usable. Dropping the client
/// discards all of this state.
///
/// A client whose configuration offers post-handshake authentication
/// (`ClientConfig::enable_post_handshake_auth` and client credentials)
/// answers the server's CertificateRequests (RFC 9147 §5.8.4) by itself:
/// a receive sends the answer before it returns, and operations retransmit
/// it until the server acknowledges it. Keep a receive running while the
/// server may ask; `ClientConnection::post_handshake_auth_responses`
/// counts the answers.
///
/// A client resuming a session whose ticket allows it can send 0-RTT
/// ("early") data before the handshake completes: create it with
/// [`Self::new`] (or another constructor that does no I/O), call
/// [`Self::send_early_data`], then [`Self::complete_handshake`], and check
/// [`Self::is_early_data_accepted`]. Early data the server did not accept
/// is not sent again by itself (as with the default
/// `RejectedEarlyDataPolicy` of the TLS connector): send it with
/// [`Self::send`] if it still matters.
pub struct UdpClient {
    conn: ClientConnection,
    socket: UdpSocket,
    start: Instant,
    timeout: Option<Duration>,
    // Ranges refer to `input`, which is never overwritten while any remain.
    received: VecDeque<Range<usize>>,
    input: Vec<u8>,
    // Exactly one sealed datagram, never a stream or a queue of plaintext.
    out: Vec<u8>,
    // `out` came from write_datagram, not from a send of data: protocol
    // output, which backs off when the socket refuses it as too big.
    out_protocol: bool,
    #[cfg(test)]
    pub(super) send_hook: super::SendHook,
    paths: Option<UdpPathValidation>,
    probes: VecDeque<Vec<u8>>,
    // A duplicate of the socket that `replace_socket` replaced, read until
    // the deadline to answer challenges there with `path_drop`.
    old: Option<old_path::OldPath>,
    closing: bool,
    // Protocol errors are terminal, even if sending their alert blocks.
    failure: Option<Error>,
    // Bytes sealed as 0-RTT data.
    early_sealed: usize,
    // Datagrams read while a timer had expired, before acting on it.
    reads_ahead: usize,
    revocation: RevocationSource,
    lookup: Lookup,
}

impl UdpClient {
    /// Creates a DTLS client from a prepared and validated service binding
    /// attempt without doing I/O. The TLS configuration is the attempt's
    /// own: the `ClientConfig` given to the `Resolution`, with the ECH mode,
    /// resumption, 0-RTT and ALPN adjusted for the attempt. The supplied
    /// settings remain authoritative for this DTLS endpoint. Use
    /// [`Self::complete_handshake`] to drive the handshake; cancellation
    /// preserves the client state.
    pub fn new_prepared(
        attempt: &PreparedAttempt,
        socket: UdpSocket,
        settings: Settings,
    ) -> io::Result<Self> {
        Self::from_connection(attempt.dtls_connection(settings).map_err(io_error)?, socket)
    }

    /// Creates a client without doing I/O. `socket` must already be
    /// connected to its server. Use [`Self::complete_handshake`] to drive
    /// a handshake that can be cancelled and resumed on this object.
    pub fn new(
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        socket: UdpSocket,
    ) -> io::Result<Self> {
        Self::new_with_versions(config, name, socket, Versions::default())
    }

    /// Creates a client with an explicit DTLS version policy.
    /// The supplied TLS configuration must also permit each usable version.
    pub fn new_with_versions(
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        socket: UdpSocket,
        versions: Versions,
    ) -> io::Result<Self> {
        Self::new_with_settings(
            config,
            name,
            socket,
            Settings::default().with_versions(versions),
        )
    }

    /// Creates a client with explicit CID and return-routability settings.
    pub fn new_with_settings(
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        socket: UdpSocket,
        settings: Settings,
    ) -> io::Result<Self> {
        Self::from_connection(
            ClientConnection::new_with_settings(config, name, settings).map_err(io_error)?,
            socket,
        )
    }

    /// Creates a client using RFC 9525 service identity matching. The UDP
    /// socket must already be connected to its server.
    pub fn new_with_identity(
        config: Arc<ClientConfig>,
        identity: ClientServerIdentity,
        socket: UdpSocket,
    ) -> io::Result<Self> {
        Self::new_with_identity_and_settings(config, identity, socket, Settings::default())
    }

    /// Creates a client using RFC 9525 service identity matching and
    /// explicit CID and return-routability settings. The socket must already
    /// be connected to its server.
    pub fn new_with_identity_and_settings(
        config: Arc<ClientConfig>,
        identity: ClientServerIdentity,
        socket: UdpSocket,
        settings: Settings,
    ) -> io::Result<Self> {
        Self::from_connection(
            ClientConnection::new_with_identity_and_settings(config, identity, settings)
                .map_err(io_error)?,
            socket,
        )
    }

    /// Replaces the local socket of a live CID/RRC association. The new
    /// socket must be connected to the same server. The connection clock is
    /// retained, and pending ciphertext too, unless the CID changes. Drive
    /// receive to answer probes; application data sent before path
    /// validation can be discarded.
    ///
    /// When the server gave spare CIDs, the next one is used from now on
    /// (see [`Self::rotate_outbound_connection_id`]), so that the new path
    /// does not carry the old path's CID (RFC 9147 §9 and §11); ask for
    /// spares ahead of time with [`Self::request_connection_ids`]. A
    /// datagram that an interrupted operation sealed before then, under the
    /// old CID, goes out on the old socket at once, or is lost. For the
    /// server's records, give it spare IDs of this side ahead of time
    /// ([`Self::issue_connection_ids`] with `ConnectionIdUsage::Spare`): a
    /// browntls server then probes and adopts the new path under one of
    /// them; without one, its records still link the two paths.
    ///
    /// For three seconds (the old-path stage of the server's enhanced
    /// validation, and more) operations also read a duplicate of the old
    /// socket and answer a challenge there with `path_drop` (RFC 9853
    /// §5.2), under the CID that the old path used (nothing is sent once it
    /// is no longer valid): the server then validates the new path at once
    /// instead of waiting for its old-path timeout. Application data
    /// that arrives there meanwhile is still delivered. The duplicate joins
    /// the runtime when an operation first polls it, and closes when its
    /// time is up, at the latest when an operation runs after that. Do not
    /// read the returned old socket meanwhile.
    pub fn replace_socket(&mut self, socket: UdpSocket) -> io::Result<UdpSocket> {
        if !self.conn.return_routability_checks_negotiated()
            || self.conn.peer_has_closed()
            || self.conn.local_close_notify_queued()
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "a live CID/RRC association is required",
            ));
        }
        if self.conn.outbound_connection_id().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a peer receiving CID is required",
            ));
        }
        if socket.peer_addr()? != self.socket.peer_addr()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "replacement socket has a different remote address",
            ));
        }
        // The ID the old path used, for what is still answered there.
        let path_id = self
            .conn
            .outbound_connection_id()
            .unwrap_or_default()
            .to_vec();
        let rotated = self.rotate_for_new_path();
        let old = std::mem::replace(&mut self.socket, socket);
        self.old = old_path::OldPath::new(&old, self.now() + old_path::TIME, path_id);
        if rotated {
            // Ciphertext sealed before the rotation carries the retired
            // ID: it leaves on the old path now or is lost, but never
            // shows that ID on the new one (RFC 9853 §9).
            let out = std::mem::take(&mut self.out);
            for data in std::iter::once(out).chain(self.probes.drain(..)) {
                if let Some(old) = self.old.as_ref().filter(|_| !data.is_empty()) {
                    old.try_send(&data);
                }
            }
        }
        Ok(old)
    }

    /// Takes a freshly created connection, configured as needed (for
    /// example its MTU), without doing I/O. It must not already have been
    /// driven using another clock origin. Rejects an unconnected socket.
    pub fn from_connection(conn: ClientConnection, socket: UdpSocket) -> io::Result<Self> {
        socket.peer_addr()?;
        Ok(Self {
            conn,
            socket,
            start: Instant::now(),
            timeout: None,
            received: VecDeque::new(),
            input: vec![0; MAX_DATAGRAM],
            out: Vec::new(),
            out_protocol: false,
            #[cfg(test)]
            send_hook: super::SendHook::Off,
            paths: None,
            probes: VecDeque::new(),
            old: None,
            closing: false,
            failure: None,
            early_sealed: 0,
            reads_ahead: 0,
            revocation: RevocationSource::default(),
            lookup: None,
        })
    }

    /// Creates a client and completes its handshake. Cancelling this
    /// convenience constructor drops the client and socket; use
    /// [`Self::new`] to retain state across cancellation instead.
    pub async fn connect(
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        socket: UdpSocket,
    ) -> io::Result<Self> {
        let mut client = Self::new(config, name, socket)?;
        client.complete_handshake().await?;
        Ok(client)
    }

    /// Completes the handshake and sends its queued output, all of its
    /// final flight included (see
    /// `browntls_core::dtls::ConnectionCommon::final_flight_unsent`).
    /// Calling again after cancellation or an operation timeout continues
    /// the handshake.
    /// Closing before the handshake finishes causes `ConnectionAborted`.
    /// A live OCSP query fails it with `Unsupported`, unless the client has
    /// a fetcher (`set_revocation_fetcher`, feature `ocsp`).
    pub async fn complete_handshake(&mut self) -> io::Result<()> {
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await
    }

    /// Sends `data` as one application datagram, completing the handshake
    /// first. Its size must not exceed `connection().max_application_data()`.
    /// Oversized data returns `InvalidInput` without accepting it.
    ///
    /// Cancellation or an I/O error after sealing leaves the ciphertext
    /// pending for the next operation; see the type's cancellation contract.
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        if self.closing {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await?;
        wait.check(self.now())?;
        if self
            .conn
            .max_application_data()
            .is_some_and(|max| data.len() > max)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "application data does not fit one DTLS datagram",
            ));
        }
        // handshake_until drained `out`; sealing happens exactly once,
        // before the cancellable flush, into state owned by the client.
        self.conn.send(data, &mut self.out).map_err(io_error)?;
        self.out_protocol = false;
        self.flush_until(&mut wait).await
    }

    /// Sends `data` as one datagram of 0-RTT ("early") data, before the
    /// handshake completes, after the ClientHello (which this sends first
    /// if it is still pending).
    ///
    /// Early data is possible when the configuration sets
    /// `enable_early_data` and the client resumes with a ticket that
    /// allows it (`max_early_data_size`), until the server's answer to the
    /// ClientHello arrives: in practice, after a constructor that does no
    /// I/O and before [`Self::complete_handshake`]. Returns `Unsupported`
    /// when early data is not possible (now), and `InvalidInput` when
    /// `data` does not fit one datagram
    /// (`ClientConnection::max_early_data`) or what the server allows
    /// (`ClientConnection::early_data_bytes_left`), and `BrokenPipe` after
    /// [`Self::close`]; nothing is sealed then.
    ///
    /// Early data can be replayed by an attacker: send only requests that
    /// are safe to repeat. Like other datagrams it is never retransmitted
    /// and may be lost. Nothing is sent again by itself when the server
    /// rejects it: check [`Self::is_early_data_accepted`] once the
    /// handshake completes, and send again with [`Self::send`] what still
    /// matters. Cancellation after sealing leaves the ciphertext pending
    /// for the next operation, as for [`Self::send`].
    pub async fn send_early_data(&mut self, data: &[u8]) -> io::Result<()> {
        if self.closing {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        let mut wait = self.wait();
        // The ClientHello goes first: early data ahead of it is dropped.
        self.flush_until(&mut wait).await?;
        let Some(max) = self.conn.max_early_data() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DTLS early data is not possible now",
            ));
        };
        if data.len() > max.min(self.conn.early_data_bytes_left()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DTLS early data does not fit one datagram or the server's allowance",
            ));
        }
        // flush_until drained `out`; seal once, before the cancellable
        // flush, into state owned by the client.
        self.conn
            .send_early_data(data, &mut self.out)
            .map_err(io_error)?;
        self.out_protocol = false;
        self.early_sealed += data.len();
        self.flush_until(&mut wait).await
    }

    /// How many bytes [`Self::send_early_data`] sealed as early data
    /// (charged against the server's allowance), whether or not their
    /// datagrams then left the socket.
    pub fn early_data_sent(&self) -> usize {
        self.early_sealed
    }

    /// Whether the server accepted our early data, once the handshake
    /// completed (`ClientConnection::is_early_data_accepted`). `false`
    /// after [`Self::send_early_data`] means that the server ignored that
    /// data: send it again with [`Self::send`] if it still matters.
    /// Accepted early data may still have been lost, like any datagram.
    pub fn is_early_data_accepted(&self) -> bool {
        self.conn.is_early_data_accepted()
    }

    /// Receives one whole application datagram or the peer's close notice.
    /// `Recv::Data(0)` is an empty record, not a close. A short destination
    /// returns `InvalidInput` and keeps that record for the next call.
    /// Received data precedes a close notice from the same UDP datagram.
    /// The deadline includes any implicit handshake and protocol writes.
    pub async fn recv(&mut self, buf: &mut [u8]) -> io::Result<Recv> {
        let mut wait = self.wait();
        // After the handshake, the receive itself flushes and acts on
        // timers: data it reads ahead of an expired timer is returned.
        if self.conn.is_handshaking() {
            self.handshake_until(&mut wait).await?;
        }
        poll_fn(|cx| self.poll_run(cx, &mut wait, Goal::Receive)).await?;
        if let Some(range) = self.received.front() {
            let Some(dest) = buf.get_mut(..range.len()) else {
                // The record stays and nothing is read past it: counted
                // like a read ahead, so repeated short buffers cannot hold
                // an expired timer back for ever.
                self.reads_ahead = self.reads_ahead.saturating_add(1);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "buffer shorter than the received DTLS datagram",
                ));
            };
            dest.copy_from_slice(&self.input[range.clone()]);
            let len = range.len();
            self.received.pop_front();
            return Ok(Recv::Data(len));
        }
        Ok(Recv::Closed)
    }

    /// Sends a DTLS 1.3 KeyUpdate (RFC 9147 §8), completing the handshake
    /// first: rotates the key this side sends with and asks the server to
    /// rotate its own. It returns once the KeyUpdate left the socket;
    /// operations retransmit it until the server acknowledges it, so keep a
    /// [`Self::recv`] running. A request made before then is sent after the
    /// acknowledgement.
    ///
    /// Returns `Unsupported` on DTLS 1.2, which has no KeyUpdate,
    /// `BrokenPipe` after [`Self::close`], and `InvalidData` when the
    /// connection refuses (it sent as many KeyUpdates as it allows, or
    /// failed); nothing is queued then. An exhausted retained-output budget
    /// fails the client: its fatal alert is sent first, and later
    /// operations report the failure. Cancellation after the KeyUpdate is
    /// queued leaves it pending for the next operation, as for
    /// [`Self::send`].
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        if self.closing {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await?;
        wait.check(self.now())?;
        check_key_update(&self.conn)?;
        // handshake_until drained `out`; the KeyUpdate is queued exactly
        // once, before the cancellable flush.
        if let Err(error) = self.conn.refresh_traffic_keys() {
            if error == Error::DtlsHandshakeOutputLimitExceeded {
                // The connection failed and queued its fatal alert: send
                // it, and report the failure from every later operation.
                self.failure = Some(error.clone());
                let _ = self.flush_until(&mut wait).await;
            }
            return Err(io_error(error));
        }
        self.flush_until(&mut wait).await
    }

    /// Sends `close_notify` after pending ciphertext. Repeated calls are
    /// harmless and resume a cancelled close. Does not await a peer reply
    /// or confirm delivery. Future sends fail with `BrokenPipe`; receiving
    /// remains possible after the handshake. Closing before completion
    /// aborts subsequent handshake and receive operations.
    pub async fn close(&mut self) -> io::Result<()> {
        let mut wait = self.wait();
        self.closing = true;
        self.conn.send_close_notify();
        self.flush_until(&mut wait).await
    }

    /// Sets the maximum elapsed time for each I/O operation, including all
    /// its handshake, reads and writes. `None` (default) adds no deadline;
    /// core's retransmission limit still applies. Zero expires immediately.
    /// A timeout returns `TimedOut` and retains state just like cancellation.
    /// A new call starts a new operation deadline, using the same core clock.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    /// The operation timeout, if configured.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Direct inspection of handshake progress and negotiated parameters.
    pub fn connection(&self) -> &ClientConnection {
        &self.conn
    }

    /// The transport, for addresses and socket options. Do not receive,
    /// send or reconnect through it while this adapter owns protocol state.
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn wait(&self) -> Wait {
        Wait {
            deadline: self
                .timeout
                .map(|timeout| self.now().saturating_add(timeout)),
            sleep: None,
        }
    }

    async fn handshake_until(&mut self, wait: &mut Wait) -> io::Result<()> {
        if self.closing && self.conn.is_handshaking() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "DTLS client closed during the handshake",
            ));
        }
        poll_fn(|cx| self.poll_run(cx, wait, Goal::Handshake)).await
    }

    async fn flush_until(&mut self, wait: &mut Wait) -> io::Result<()> {
        poll_fn(|cx| {
            let mut budget = IO_BURST;
            self.poll_flush(cx, wait, &mut budget)
        })
        .await?;
        // A failure while writing is reported once its alert is sent, to
        // this and every later operation that flushes.
        match &self.failure {
            Some(error) => Err(io_error(error.clone())),
            None => Ok(()),
        }
    }

    fn poll_flush(
        &mut self,
        cx: &mut Context<'_>,
        wait: &mut Wait,
        budget: &mut usize,
    ) -> Poll<io::Result<()>> {
        loop {
            wait.check(self.now())?;
            if *budget == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            *budget -= 1;
            if let Some(probe) = self.probes.front_mut() {
                match poll_send_datagram(probe, |data| self.socket.poll_send(cx, data)) {
                    Poll::Pending => {
                        wait.poll_wake(cx, self.start, None);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Poll::Ready(result) => result?,
                }
                self.probes.pop_front();
                continue;
            }
            if self.out.is_empty() {
                let now = self.now();
                match self.conn.write_datagram(&mut self.out, now) {
                    Ok(true) => self.out_protocol = true,
                    Ok(false) => return Poll::Ready(Ok(())),
                    Err(error) => {
                        self.out.clear();
                        if self.failure.is_some() {
                            return Poll::Ready(Err(io_error(error)));
                        }
                        // The connection failed while writing (its output
                        // limit, say) and queued its fatal alert: this
                        // loop sends it, and operations report the error.
                        self.failure = Some(error);
                        continue;
                    }
                }
            }
            let too_big = |len| self.conn.datagram_too_big(len);
            let send = |data: &[u8]| {
                #[cfg(test)]
                if let Some(answer) = self.send_hook.answer() {
                    return answer;
                }
                self.socket.poll_send(cx, data)
            };
            match poll_send_output(&mut self.out, self.out_protocol, too_big, send) {
                Poll::Pending => {
                    // Do not advance core timers while this exact datagram
                    // still waits for the socket. The operation timer must
                    // still wake an unwritable socket at its deadline.
                    wait.poll_wake(cx, self.start, None);
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(result) => result?,
            }
        }
    }

    fn poll_run(
        &mut self,
        cx: &mut Context<'_>,
        wait: &mut Wait,
        goal: Goal,
    ) -> Poll<io::Result<()>> {
        let mut budget = IO_BURST;
        loop {
            if let Some(error) = self.failure.clone() {
                // Best effort to send the alert without hiding the
                // original failure behind blocked I/O or another error.
                let _ = self.poll_flush(cx, wait, &mut budget);
                return Poll::Ready(Err(io_error(error)));
            }
            ready!(self.poll_flush(cx, wait, &mut budget))?;
            if self.failure.is_some() {
                continue;
            }
            let now = self.now();
            wait.check(now)?;
            if let Some(paths) = &mut self.paths {
                paths
                    .poll(&mut self.conn, now, &mut |data, _| {
                        self.probes.push_back(data.to_vec())
                    })
                    .map_err(io_error)?;
                if !self.probes.is_empty() {
                    continue;
                }
            }
            // Even a send-only caller must service elapsed retransmission
            // and ACK timers before considering the operation complete.
            // Datagrams that already arrived go first, though: one may be
            // the ACK that ends a retransmission, which a client nobody
            // polled for a while would otherwise count towards giving up
            // on a server that answered in time. At most `READS_AHEAD`
            // datagrams read, across operations, so that a flood cannot
            // hold an expired timer back.
            let expired = self.conn.next_timeout().is_some_and(|timer| timer <= now);
            if !expired {
                self.reads_ahead = 0;
            }
            let ahead = expired && self.reads_ahead < READS_AHEAD;
            // No plaintext range refers to `input` while `received` is
            // empty: this read may overwrite it.
            if ahead && self.received.is_empty() {
                if budget == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                budget -= 1;
                match self.poll_read(cx) {
                    Poll::Ready(Ok(())) => {
                        self.reads_ahead += 1;
                        continue;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    // A spent Tokio budget hides what waits: yield, and
                    // read on first in the next poll. Counted like a read,
                    // so that a caller that always polls with a spent
                    // budget cannot hold the timer back for ever.
                    Poll::Pending if budget_spent() => {
                        self.reads_ahead += 1;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    Poll::Pending => {}
                }
            }
            // A receive returns data read so first; the next one reads on.
            // Other operations cannot read past unread data: they act on
            // the timer.
            let deliver_first = ahead && !self.received.is_empty() && matches!(goal, Goal::Receive);
            if expired && !deliver_first {
                if budget == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                budget -= 1;
                self.reads_ahead = 0;
                if let Err(error) = self.conn.handle_timeout(now) {
                    self.failure = Some(error);
                }
                continue;
            }
            // The handshake is reported complete once its final flight is
            // all sent: a flight of more than ten records leaves in parts
            // as the server acknowledges them, and a caller that only
            // sends afterwards would stall the server's handshake.
            if !self.conn.is_handshaking()
                && ((matches!(goal, Goal::Handshake) && !self.conn.final_flight_unsent())
                    || !self.received.is_empty()
                    || self.conn.peer_has_closed())
            {
                return Poll::Ready(Ok(()));
            }
            if self.conn.is_handshaking() && self.conn.peer_has_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "peer closed during the DTLS handshake",
                )));
            }
            // While a lookup is under way, reads and timers go on.
            if self.conn.pending_revocation().is_some()
                && let Poll::Ready(answered) = self.poll_revocation(cx)
            {
                answered?;
                continue;
            }
            if budget == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            budget -= 1;
            let now = self.now();
            wait.check(now)?;
            // Application data cannot precede handshake completion (0-RTT
            // flows only to the server); the goal check above stops reading
            // while any plaintext ranges remain in this input buffer.
            match self.poll_read(cx) {
                Poll::Pending => {
                    wait.poll_wake(
                        cx,
                        self.start,
                        self.conn
                            .next_timeout()
                            .into_iter()
                            .chain(
                                self.paths
                                    .as_ref()
                                    .and_then(UdpPathValidation::next_timeout),
                            )
                            // Closes the old socket's duplicate on time.
                            .chain(self.old.as_ref().map(|old| old.until))
                            .min(),
                    );
                    return Poll::Pending;
                }
                Poll::Ready(result) => result?,
            }
        }
    }

    /// Reads one datagram, from the replaced socket first, and processes
    /// it. `Ready(Ok)` also stands for a transient socket error: the caller
    /// loops on. The caller checks that no plaintext range refers to
    /// `input`.
    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(len) = self.poll_old_socket(cx) {
            return Poll::Ready(self.process(len, false));
        }
        let mut input = ReadBuf::new(&mut self.input);
        match self.socket.poll_recv(cx, &mut input) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) if transient(&error) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let len = input.filled().len();
                Poll::Ready(self.process(len, true))
            }
        }
    }

    /// Starts path validation once the connection negotiated it.
    fn start_paths(
        paths: &mut Option<UdpPathValidation>,
        conn: &ClientConnection,
        source: SocketAddr,
    ) -> Result<(), Error> {
        if paths.is_none()
            && conn.return_routability_checks_negotiated()
            && !conn.peer_has_closed()
            && !conn.local_close_notify_queued()
        {
            *paths = Some(UdpPathValidation::new(conn, source, Selection::Basic)?);
        }
        Ok(())
    }

    /// Processes the datagram in `self.input[..len]`, which arrived on the
    /// current socket when `preferred`, otherwise on the replaced one.
    fn process(&mut self, len: usize, preferred: bool) -> io::Result<()> {
        let now = self.now();
        let source = self.socket.peer_addr()?;
        let datagram = &mut self.input[..len];
        let result = self.conn.read_datagram(datagram, now).and_then(|received| {
            Self::start_paths(&mut self.paths, &self.conn, source)?;
            let Some(paths) = &mut self.paths else {
                return Ok(received.app_data().to_vec());
            };
            let probes = &mut self.probes;
            match self.old.as_ref().filter(|_| !preferred) {
                // Replies go out on the socket the challenge came in on,
                // under the ID its path used; one the old socket cannot
                // take now is lost.
                Some(old) => paths.input_on_old_path(
                    &mut self.conn,
                    &received,
                    datagram,
                    source,
                    &old.id,
                    now,
                    &mut |data, _| old.try_send(data),
                ),
                None => paths.input(
                    &mut self.conn,
                    &received,
                    datagram,
                    source,
                    now,
                    &mut |data, _| probes.push_back(data.to_vec()),
                ),
            }
        });
        match result {
            Ok(ranges) => self.received.extend(ranges),
            Err(error) => self.failure = Some(error),
        }
        Ok(())
    }
}

impl fmt::Debug for UdpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::UdpClient")
            .field("conn", &self.conn)
            .field("socket", &self.socket)
            .field("closing", &self.closing)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Goal {
    Handshake,
    Receive,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::future::Future;

    use super::*;

    #[test]
    fn pending_ciphertext_survives_backpressure_errors_and_short_sends() {
        let ciphertext = vec![23, 0, 255, 7, 8, 9];
        let mut out = ciphertext.clone();
        // Each closure stands for a new poll after cancelling the previous
        // operation. None may change the ciphertext until a whole send.
        assert!(
            poll_send_datagram(&mut out, |data| {
                assert_eq!(data, ciphertext);
                Poll::Pending
            })
            .is_pending()
        );
        assert_eq!(out, ciphertext);
        assert!(matches!(
            poll_send_datagram(&mut out, |_| {
                Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into()))
            }),
            Poll::Ready(Err(_))
        ));
        assert_eq!(out, ciphertext);
        assert!(matches!(
            poll_send_datagram(&mut out, |_| Poll::Ready(Ok(2))),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WriteZero
        ));
        assert_eq!(out, ciphertext);
        assert!(matches!(
            poll_send_datagram(&mut out, |data| {
                assert_eq!(data, ciphertext);
                Poll::Ready(Ok(data.len()))
            }),
            Poll::Ready(Ok(()))
        ));
        assert!(out.is_empty());
    }

    #[cfg(any(feature = "native", feature = "rustcrypto"))]
    #[tokio::test]
    async fn cancelling_a_budget_yield_and_timing_out_preserves_sealed_output() {
        #[cfg(feature = "native")]
        let provider = browntls_core::crypto::native::default_provider();
        #[cfg(not(feature = "native"))]
        let provider = browntls_core::crypto::rustcrypto::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&browntls_core::version::TLS13])
            .unwrap()
            .with_root_certificates(browntls_core::RootCertStore::empty())
            .with_no_client_auth();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let mut client = UdpClient::new(
            Arc::new(config),
            ServerName::try_from("localhost").unwrap(),
            socket,
        )
        .unwrap();
        let now = client.now();
        assert!(client.conn.write_datagram(&mut client.out, now).unwrap());
        let ciphertext = client.out.clone();
        let mut wait = client.wait();
        let mut flushing = Box::pin(poll_fn(|cx| {
            // No I/O may occur after the budget is exhausted, even if the
            // socket would be writable. Cancelling this yield must not
            // discard the datagram already removed from core.
            client.poll_flush(cx, &mut wait, &mut 0)
        }));
        poll_fn(|cx| {
            assert!(flushing.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(flushing);
        assert_eq!(client.out, ciphertext);

        client.set_timeout(Some(Duration::ZERO));
        assert_eq!(
            client.complete_handshake().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(client.out, ciphertext);
        client.set_timeout(None);
        let mut wait = client.wait();
        tokio::time::timeout(Duration::from_secs(5), client.flush_until(&mut wait))
            .await
            .unwrap()
            .unwrap();
        let mut input = vec![0; MAX_DATAGRAM];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut input))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&input[..len], ciphertext);
    }
}
