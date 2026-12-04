//! The Heartbeat extension, RFC 6520 (`fuzz_targets/tls_heartbeat.rs`).
//!
//! Reaches every public function of the heartbeat API: the `CommonState`
//! accessors, `send_heartbeat_request` on buffered connections (through
//! `ConnectionCommon` and the `Connection` enum), on the unbuffered
//! client (`WriteTraffic`) with its `take_heartbeat_response`, on DTLS
//! connections, on the blocking `UdpClient` and `UdpServer` (`udp.rs`),
//! on every `browntls-tokio` stream, write half and DTLS adapter
//! (`streams.rs`), and `take_heartbeat_response` of a kernel-offloaded
//! connection.
//!
//! Checked properties: the extension is negotiated exactly when both sides
//! are configured, and each side reports the mode the other configured; a
//! request succeeds exactly when a model of RFC 6520 §§2-4 says so
//! (negotiated, allowed by the peer, none in flight, padding of at least
//! 16 bytes, within a record, not closing), and otherwise fails with the
//! model's error; in memory every accepted request is answered with its
//! own payload; a kernel-offloaded connection given fuzzed heartbeat
//! records answers exactly the well-formed requests an independent parser
//! accepts (RFC 6520 §4: `payload_length` within the record, 16 bytes of
//! padding at least) when it allows requests, with a copy of the payload
//! and exactly 16 bytes of padding, and never fails or answers otherwise,
//! and gives up the response to the request in flight at its handover
//! exactly when that response arrives;
//! over DTLS with fuzz-chosen loss and timers, a response taken is the
//! payload requested, and a connection fails only with
//! `HeartbeatError::Unanswered`.
//!
//! Input: a program byte (modulo 6: buffered, unbuffered, kernel, DTLS,
//! blocking UDP, Tokio), a configuration byte (see [`Choice`]), then the
//! program's operations.

use std::sync::{Arc, OnceLock};

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::heartbeat::{HeartbeatError, HeartbeatMode, MIN_PADDING};
use browntls_core::kernel::KernelOutput;
use browntls_core::server::ProducesTickets;
use browntls_core::unbuffered::ConnectionState;
use browntls_core::{
    ClientConfig, ClientConnection, CommonState, Connection, ContentType, Error, ServerConfig,
    ServerConnection, SupportedProtocolVersion, version,
};

use crate::input::{Input, put_short_field};
use crate::tls_conn::setup::{Pki, server_name};

mod dtls;
mod streams;
mod udp;

/// Operations per input.
const MAX_OPS: usize = 16;

/// The `tls_heartbeat` fuzz target.
pub fn run(data: &[u8]) {
    crate::init();
    let mut input = Input::new(data);
    let program = input.choose(6);
    let choice = Choice::read(&mut input);
    match program {
        0 => buffered(choice, &mut input),
        1 => unbuffered(choice, &mut input),
        2 => kernel(choice, &mut input),
        3 => dtls::run(choice, &mut input),
        4 => udp::run(choice, &mut input),
        _ => streams::run(choice, &mut input),
    }
}

/// The configuration byte: bit 0 TLS 1.2 (else 1.3), bits 1-2 the
/// client's mode, bits 3-4 the server's (0: none, 1 and 3: peer allowed
/// to send, 2: peer not allowed), bit 5 the RustCrypto provider.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Choice {
    tls12: bool,
    client: Option<HeartbeatMode>,
    server: Option<HeartbeatMode>,
    rustcrypto: bool,
}

fn mode(bits: u8) -> Option<HeartbeatMode> {
    match bits & 3 {
        0 => None,
        2 => Some(HeartbeatMode::PeerNotAllowedToSend),
        _ => Some(HeartbeatMode::PeerAllowedToSend),
    }
}

impl Choice {
    fn read(input: &mut Input) -> Self {
        let byte = input.byte();
        Self {
            tls12: byte & 1 != 0,
            client: mode(byte >> 1),
            server: mode(byte >> 3),
            rustcrypto: byte & 0x20 != 0,
        }
    }

    fn negotiated(&self) -> bool {
        self.client.is_some() && self.server.is_some()
    }

    /// Whether the client may send requests: the server allows it.
    fn client_may_ask(&self) -> bool {
        self.negotiated() && self.server == Some(HeartbeatMode::PeerAllowedToSend)
    }

    fn server_may_ask(&self) -> bool {
        self.negotiated() && self.client == Some(HeartbeatMode::PeerAllowedToSend)
    }

    fn version(&self) -> &'static SupportedProtocolVersion {
        match self.tls12 {
            true => &version::TLS12,
            false => &version::TLS13,
        }
    }

    fn provider(&self) -> Arc<browntls_core::crypto::CryptoProvider> {
        Arc::new(crate::tls_dtls::setup::provider(self.rustcrypto).clone())
    }

    pub(crate) fn client_config(&self) -> ClientConfig {
        let pki = Pki::get();
        let mut config = ClientConfig::builder_with_provider(self.provider())
            .with_protocol_versions(&[self.version()])
            .expect("versions")
            .with_root_certificates(pki.roots.clone())
            .with_no_client_auth();
        config.heartbeat = self.client;
        config
    }

    pub(crate) fn server_config(&self) -> ServerConfig {
        let pki = Pki::get();
        let mut config = ServerConfig::builder_with_provider(self.provider())
            .with_protocol_versions(&[self.version()])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(pki.server_chain.clone(), pki.server_key())
            .expect("server certificate");
        config.heartbeat = self.server;
        config.hello_retry_cookies = Some(cookies());
        config.send_tls13_tickets = 0;
        config
    }

    /// Checks the negotiated modes on both sides of a completed handshake.
    fn check_modes(&self, client: &CommonState, server: &CommonState) {
        let both = self.negotiated();
        assert_eq!(client.peer_heartbeat_mode(), self.server.filter(|_| both));
        assert_eq!(server.peer_heartbeat_mode(), self.client.filter(|_| both));
    }
}

/// The cookie sealer of the DTLS servers, made once per process.
pub(crate) fn cookies() -> Arc<dyn ProducesTickets> {
    static COOKIES: OnceLock<Arc<dyn ProducesTickets>> = OnceLock::new();
    COOKIES
        .get_or_init(|| browntls_core::crypto::rustcrypto::Ticketer::new().expect("cookies"))
        .clone()
}

/// A request's payload and padding: a field of up to 255 bytes, then a
/// padding byte times four (so below 16 at times), or past a record when
/// the byte is 255.
pub(crate) fn request(input: &mut Input<'_>) -> (Vec<u8>, usize) {
    let payload = input.short_field().to_vec();
    let padding = match input.byte() {
        255 => 20_000,
        byte => usize::from(byte) * 4,
    };
    (payload, padding)
}

/// What the model expects of a request on a side: `may_ask` (negotiated
/// and allowed), with a request in flight or not, after a close or not.
pub(crate) fn expected(
    negotiated: bool,
    may_ask: bool,
    in_flight: bool,
    closed: bool,
    payload: usize,
    padding: usize,
    max_len: usize,
) -> Result<(), Error> {
    let err = |e: HeartbeatError| Err(Error::Heartbeat(e));
    if closed {
        err(HeartbeatError::Closed)
    } else if !negotiated {
        err(HeartbeatError::NotNegotiated)
    } else if !may_ask {
        err(HeartbeatError::PeerRefusesRequests)
    } else if in_flight {
        err(HeartbeatError::RequestInFlight)
    } else if padding < MIN_PADDING {
        err(HeartbeatError::PaddingTooShort)
    } else if 3 + payload + padding > max_len {
        err(HeartbeatError::MessageTooLarge)
    } else {
        Ok(())
    }
}

/// Moves records both ways until neither side writes.
fn pump(client: &mut Connection, server: &mut ServerConnection) {
    for _ in 0..16 {
        let mut moved = false;
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).expect("client write");
        }
        if !buf.is_empty() {
            moved = true;
            let mut rd = &buf[..];
            while !rd.is_empty() {
                server.read_tls(&mut rd).expect("server read");
                server.process_new_packets().expect("server process");
            }
        }
        buf.clear();
        while server.wants_write() {
            server.write_tls(&mut buf).expect("server write");
        }
        if !buf.is_empty() {
            moved = true;
            let mut rd = &buf[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).expect("client read");
                client.process_new_packets().expect("client process");
            }
        }
        if !moved {
            return;
        }
    }
}

/// Buffered connections: the client through the `Connection` enum, the
/// server through `ConnectionCommon`. Operations (modulo 4): a client
/// request, a server request, an exchange that must answer what is in
/// flight, the client's close.
fn buffered(choice: Choice, input: &mut Input) {
    let mut client = Connection::Client(
        ClientConnection::new(Arc::new(choice.client_config()), server_name()).expect("client"),
    );
    let mut server = ServerConnection::new(Arc::new(choice.server_config())).expect("server");
    pump(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    choice.check_modes(&client, &server);
    let negotiated = choice.negotiated();
    // The client sent close_notify; the server received it.
    let (mut closed, mut server_closed) = (false, false);
    // Payloads in flight, per side.
    let mut asked: [Option<Vec<u8>>; 2] = [None, None];
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(4) {
            0 => {
                let (payload, padding) = request(input);
                let want = expected(
                    negotiated,
                    choice.client_may_ask(),
                    asked[0].is_some(),
                    closed,
                    payload.len(),
                    padding,
                    16_384,
                );
                assert_eq!(client.send_heartbeat_request(&payload, padding), want);
                assert_eq!(
                    client.heartbeat_request_in_flight(),
                    want.is_ok() || asked[0].is_some()
                );
                if want.is_ok() {
                    asked[0] = Some(payload);
                }
            }
            1 => {
                let (payload, padding) = request(input);
                let want = expected(
                    negotiated,
                    choice.server_may_ask(),
                    asked[1].is_some(),
                    server_closed,
                    payload.len(),
                    padding,
                    16_384,
                );
                assert_eq!(server.send_heartbeat_request(&payload, padding), want);
                if want.is_ok() {
                    asked[1] = Some(payload);
                }
            }
            2 => {
                pump(&mut client, &mut server);
                server_closed = closed;
                if !closed {
                    assert_eq!(client.take_heartbeat_response(), asked[0].take());
                    assert_eq!(server.take_heartbeat_response(), asked[1].take());
                    assert!(!client.heartbeat_request_in_flight());
                }
            }
            _ => {
                client.send_close_notify();
                closed = true;
            }
        }
    }
}

/// The unbuffered client against a buffered server. Operations (modulo
/// 3): a client request, a server request, an exchange.
fn unbuffered(choice: Choice, input: &mut Input) {
    let mut client =
        UnbufferedClientConnection::new(Arc::new(choice.client_config()), server_name())
            .expect("client");
    let mut server = ServerConnection::new(Arc::new(choice.server_config())).expect("server");
    let (mut incoming, mut outgoing) = (Vec::new(), Vec::new());
    for _ in 0..8 {
        drive(&mut client, &mut incoming, &mut outgoing, None).expect("handshake");
        to_server(&mut server, &mut outgoing, &mut incoming);
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    choice.check_modes(&client, &server);
    let mut asked: [Option<Vec<u8>>; 2] = [None, None];
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(3) {
            0 => {
                let (payload, padding) = request(input);
                let want = expected(
                    choice.negotiated(),
                    choice.client_may_ask(),
                    asked[0].is_some(),
                    false,
                    payload.len(),
                    padding,
                    16_384,
                );
                let got = drive(
                    &mut client,
                    &mut incoming,
                    &mut outgoing,
                    Some((&payload, padding)),
                );
                assert_eq!(got, want);
                if want.is_ok() {
                    asked[0] = Some(payload);
                }
            }
            1 => {
                let (payload, padding) = request(input);
                let want = expected(
                    choice.negotiated(),
                    choice.server_may_ask(),
                    asked[1].is_some(),
                    false,
                    payload.len(),
                    padding,
                    16_384,
                );
                assert_eq!(server.send_heartbeat_request(&payload, padding), want);
                if want.is_ok() {
                    asked[1] = Some(payload);
                }
            }
            _ => {
                for _ in 0..2 {
                    while server.wants_write() {
                        server.write_tls(&mut incoming).expect("server write");
                    }
                    drive(&mut client, &mut incoming, &mut outgoing, None).expect("drive");
                    to_server(&mut server, &mut outgoing, &mut incoming);
                }
                drive(&mut client, &mut incoming, &mut outgoing, None).expect("drive");
                assert_eq!(client.take_heartbeat_response(), asked[0].take());
                assert_eq!(server.take_heartbeat_response(), asked[1].take());
            }
        }
    }
}

/// Runs the unbuffered `conn` over `incoming` until it needs more input,
/// appending what it sends to `outgoing`. Where it may write, `request`
/// is sent first, and its result returned.
fn drive(
    conn: &mut UnbufferedClientConnection,
    incoming: &mut Vec<u8>,
    outgoing: &mut Vec<u8>,
    mut request: Option<(&[u8], usize)>,
) -> Result<(), Error> {
    let mut result = Ok(());
    for _ in 0..64 {
        let status = conn.process_tls_records(&mut incoming[..]);
        let discard = status.discard;
        let mut done = false;
        match status.state.expect("unbuffered state") {
            ConnectionState::EncodeTlsData(mut encode) => {
                let mut buf = vec![0; 40_000];
                let n = encode.encode(&mut buf).expect("encode");
                outgoing.extend_from_slice(&buf[..n]);
            }
            ConnectionState::TransmitTlsData(transmit) => transmit.done(),
            ConnectionState::WriteTraffic(mut write) => match request.take() {
                Some((payload, padding)) => result = write.send_heartbeat_request(payload, padding),
                None => done = true,
            },
            ConnectionState::ReadTraffic(_) => {}
            _ => done = true,
        }
        incoming.drain(..discard);
        if done {
            break;
        }
    }
    result
}

fn to_server(server: &mut ServerConnection, outgoing: &mut Vec<u8>, incoming: &mut Vec<u8>) {
    let mut rd = &outgoing[..];
    while !rd.is_empty() {
        server.read_tls(&mut rd).expect("server read");
        server.process_new_packets().expect("server process");
    }
    outgoing.clear();
    while server.wants_write() {
        server.write_tls(incoming).expect("server write");
    }
}

/// An independent parser of a HeartbeatMessage (RFC 6520 §4): the type,
/// and the payload when `payload_length` leaves at least 16 bytes of
/// padding in the record.
fn parse(record: &[u8]) -> Option<(u8, &[u8])> {
    if record.len() < 3 {
        return None;
    }
    let len = usize::from(record[1]) << 8 | usize::from(record[2]);
    let rest = &record[3..];
    if rest.len() < len || rest.len() - len < 16 {
        return None;
    }
    Some((record[0], &rest[..len]))
}

/// The payload of the request in flight when a client is handed to the
/// kernel.
const KERNEL_PAYLOAD: &[u8] = b"kernel";

/// A client handed to the kernel, with a request in flight when the peer
/// allows it, given fuzzed heartbeat records: each operation is a
/// 16-bit-prefixed record body.
fn kernel(choice: Choice, input: &mut Input) {
    let mut config = choice.client_config();
    config.enable_secret_extraction = true;
    let mut client =
        Connection::Client(ClientConnection::new(Arc::new(config), server_name()).expect("client"));
    let mut server = ServerConnection::new(Arc::new(choice.server_config())).expect("server");
    pump(&mut client, &mut server);
    let Connection::Client(mut client) = client else {
        unreachable!()
    };
    let mut in_flight = client.send_heartbeat_request(KERNEL_PAYLOAD, 16).is_ok();
    assert_eq!(in_flight, choice.client_may_ask());
    while client.wants_write() {
        if client.write_tls(&mut Vec::new()).is_err() {
            return;
        }
    }
    let Ok((_, mut conn)) = client.dangerous_into_kernel_connection() else {
        return;
    };
    let answers = choice.negotiated() && choice.client == Some(HeartbeatMode::PeerAllowedToSend);
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        // The kernel never delivers more than a record holds.
        let record = input.field();
        let record = &record[..record.len().min(16_384)];
        let result = conn.handle_record(ContentType::Heartbeat, record);
        let mut out = Vec::new();
        while let Some(output) = conn.pop_output() {
            out.push(output);
        }
        if !choice.negotiated() {
            // Without the extension the record is unexpected, as before.
            assert!(result.is_err());
            return;
        }
        assert!(result.is_ok(), "{result:?}");
        // The response to the request in flight at the handover.
        let response = conn.take_heartbeat_response();
        match parse(record) {
            Some((2, payload)) if in_flight && payload == KERNEL_PAYLOAD => {
                assert_eq!(response.as_deref(), Some(payload));
                in_flight = false;
            }
            _ => assert_eq!(response, None),
        }
        assert_eq!(conn.common_state().heartbeat_request_in_flight(), in_flight);
        match parse(record) {
            Some((1, payload)) if answers => {
                assert_eq!(out.len(), 1);
                let KernelOutput::Record {
                    typ,
                    payload: answer,
                } = &out[0]
                else {
                    panic!("{:?}", out[0]);
                };
                assert_eq!(*typ, ContentType::Heartbeat);
                assert_eq!(answer.len(), 3 + payload.len() + 16);
                assert_eq!(parse(answer), Some((2, payload)));
            }
            _ => assert!(out.is_empty(), "{out:?}"),
        }
    }
}

/// Starting inputs for every program, configuration and operation.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let ask = |side: u8, payload: &[u8], padding: u8| {
        let mut op = vec![side];
        put_short_field(&mut op, payload);
        op.push(padding);
        op
    };
    // Both allowed, TLS 1.3 and 1.2; only the server allowed; only the
    // client configured.
    let configs = [0x0a, 0x0b, 0x2a, 0x12, 0x02];
    for config in configs {
        // Buffered: requests both ways, refusals, an exchange, a close.
        let mut seed = vec![0, config];
        seed.extend(ask(0, b"client", 4));
        seed.extend(ask(0, b"again", 4));
        seed.extend(ask(1, b"server", 10));
        seed.push(2);
        seed.extend(ask(0, b"short", 3));
        seed.extend(ask(0, &[7; 255], 255));
        seed.push(3);
        seed.extend(ask(0, b"closed", 4));
        seeds.push(seed);
        // Unbuffered.
        let mut seed = vec![1, config];
        seed.extend(ask(0, b"client", 4));
        seed.extend(ask(1, b"server", 4));
        seed.push(2);
        seed.extend(ask(0, b"short", 1));
        seeds.push(seed);
    }
    // Kernel: a request, a Heartbleed request, short padding, a response
    // to no request, an unknown type, the response to the request in
    // flight.
    for config in [0x0a, 0x0b, 0x0c, 0x02] {
        let mut seed = vec![2, config];
        for record in [
            &[
                1, 0, 2, b'h', b'i', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ][..],
            &[
                1, 0xff, 0xff, b'h', b'i', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            &[1, 0, 2, b'h', b'i', 0, 0, 0],
            &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[
                2, 0, 6, b'k', b'e', b'r', b'n', b'e', b'l', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0,
            ],
        ] {
            crate::input::put_field(&mut seed, record);
        }
        seeds.push(seed);
    }
    seeds.extend(dtls::seeds());
    seeds.extend(udp::seeds());
    seeds.extend(streams::seeds());
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_model_parser_follows_rfc_6520() {
        assert_eq!(parse(&[1, 0, 0]), None);
        assert_eq!(
            parse(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Some((1, &[][..]))
        );
        assert_eq!(
            parse(&[1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
    }

    #[test]
    fn seeds_run() {
        for seed in seeds() {
            run(&seed);
        }
    }
}
