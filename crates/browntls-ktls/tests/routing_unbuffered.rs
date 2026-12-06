//! Unbuffered connections placed by the load-aware routing
//! (`browntls_ktls::routing::RoutedUnbuffered`): left to the application's
//! driver untouched while kernel TLS is not in the order, with the kernel
//! while it is, back with the driver when the kernel cannot take them or
//! the routing keeps them there, and timed in both places (the driver's
//! writes through the `WriteMeter`).
//!
//! The routing's state is process-wide, so everything runs in one test
//! function (each integration test file is its own process). The parts
//! that need kernel TLS are skipped without the `tls` module unless
//! `BROWNTLS_KTLS_REQUIRED=1`.

#![cfg(all(target_os = "linux", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::ops::DerefMut;
use std::sync::Arc;
use std::thread;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::crypto::native::accel::load::{self, Config, Phase, kernel};
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::unbuffered::{
    ConnectionState, EncodeError, EncryptError, InsufficientSizeError, UnbufferedConnectionCommon,
    UnbufferedStatus,
};
use browntls_core::{ClientConnection, ServerConnection, StreamOwned, SupportedCipherSuite};
use browntls_ktls::routing::{self, Place, Records, RoutedUnbuffered, WriteMeter};
use browntls_ktls::{Handover, UnbufferedParts};
use common::*;

/// One full record per write, so that every write is long enough to time.
const WRITE: usize = 16384;

/// What became of the routed end of a connection.
#[derive(Debug, PartialEq)]
struct End {
    place: Place,
    /// The kind of the kernel's refusal, for an end that was placed with
    /// the kernel and stayed in userspace.
    refusal: Option<io::ErrorKind>,
}

/// Which end of a connection is unbuffered and routed; the other is a
/// buffered `StreamOwned`.
#[derive(Clone, Copy, Debug)]
enum Routed {
    Client,
    Server,
}

/// Where the routed end's handshake is when it is placed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Handshake {
    /// Not started: the routing completes it.
    NotStarted,
    /// Completed by the application's driver, which may have read past it.
    Done,
}

/// What the driver does after one `process_tls_records` call.
#[derive(Debug, PartialEq)]
enum Next {
    Again,
    /// The handshake needs the peer's next records.
    Read,
    /// The connection may write; what was received is processed, a
    /// partial record aside.
    Writable,
}

/// The application's driver: what it holds besides the connection.
struct Driver<C> {
    conn: C,
    tcp: TcpStream,
    parts: UnbufferedParts,
}

impl<C> Driver<C>
where
    C: Handover + DerefMut<Target = UnbufferedConnectionCommon<<C as Handover>::Data>>,
{
    /// Writes the encoded records the driver holds.
    fn write_out(&mut self) {
        self.tcp.write_all(&self.parts.outgoing_tls).unwrap();
        self.parts.outgoing_tls.clear();
    }

    /// Reads whatever the socket gives, past record boundaries too.
    fn read_in(&mut self) {
        let mut chunk = [0; 8192];
        let n = self.tcp.read(&mut chunk).unwrap();
        assert_ne!(n, 0, "the peer closed");
        self.parts.incoming_tls.extend_from_slice(&chunk[..n]);
    }

    /// One `process_tls_records` call over what was received. Returns
    /// whether the connection waits for more input: the handshake is
    /// blocked, or the connection may write and has processed everything
    /// received (`WriteTraffic`).
    fn step(&mut self) -> Next {
        self.write_out();
        let UnbufferedStatus { discard, state } =
            self.conn.process_tls_records(&mut self.parts.incoming_tls);
        let mut next = Next::Again;
        match state.unwrap() {
            ConnectionState::ReadTraffic(record) => {
                self.parts.plaintext.extend_from_slice(record.payload());
            }
            ConnectionState::EncodeTlsData(mut encoder) => {
                encode_into(&mut self.parts.outgoing_tls, |room| encoder.encode(room));
            }
            ConnectionState::TransmitTlsData(transmit) => {
                self.tcp.write_all(&self.parts.outgoing_tls).unwrap();
                self.parts.outgoing_tls.clear();
                transmit.done();
            }
            ConnectionState::BlockedHandshake => next = Next::Read,
            ConnectionState::WriteTraffic(_) => next = Next::Writable,
            other => panic!("{other:?}"),
        }
        self.parts.incoming_tls.drain(..discard);
        next
    }

    /// Completes the handshake, reading as much as the socket gives.
    fn handshake(&mut self) {
        loop {
            match self.step() {
                Next::Again => {}
                Next::Writable if !self.conn.is_handshaking() => {
                    self.write_out();
                    return;
                }
                Next::Writable | Next::Read => self.read_in(),
            }
        }
    }

    /// Encrypts and writes `data`, a record at a time, timed by `meter`.
    fn send(&mut self, data: &[u8], meter: WriteMeter) {
        for chunk in data.chunks(WRITE) {
            loop {
                self.write_out();
                let UnbufferedStatus { state, .. } = self.conn.process_tls_records(&mut []);
                match state.unwrap() {
                    ConnectionState::WriteTraffic(mut writer) => {
                        let timing = meter.start(chunk.len());
                        let mut out = vec![0; chunk.len() + 1024];
                        let n = match writer.encrypt(chunk, &mut out) {
                            Ok(n) => n,
                            Err(EncryptError::InsufficientSize(InsufficientSizeError {
                                required_size,
                            })) => {
                                out.resize(required_size, 0);
                                writer.encrypt(chunk, &mut out).unwrap()
                            }
                            Err(err) => panic!("{err:?}"),
                        };
                        self.tcp.write_all(&out[..n]).unwrap();
                        if let Some(timing) = timing {
                            timing.done(chunk.len());
                        }
                        break;
                    }
                    ConnectionState::EncodeTlsData(mut encoder) => {
                        encode_into(&mut self.parts.outgoing_tls, |room| encoder.encode(room));
                    }
                    ConnectionState::TransmitTlsData(transmit) => {
                        self.tcp.write_all(&self.parts.outgoing_tls).unwrap();
                        self.parts.outgoing_tls.clear();
                        transmit.done();
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// Reads `n` bytes of application data, after what the parts hold.
    fn receive(&mut self, n: usize) -> Vec<u8> {
        let mut data = std::mem::take(&mut self.parts.early_data);
        loop {
            data.append(&mut self.parts.plaintext);
            if data.len() >= n {
                assert_eq!(data.len(), n);
                return data;
            }
            if self.step() != Next::Again {
                self.read_in();
            }
        }
    }
}

/// Copies the connection's queued records behind `out`.
fn encode_into(out: &mut Vec<u8>, mut encode: impl FnMut(&mut [u8]) -> Result<usize, EncodeError>) {
    let start = out.len();
    out.resize(start + 5, 0);
    let n = match encode(&mut out[start..]) {
        Ok(n) => n,
        Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
            out.resize(start + required_size, 0);
            encode(&mut out[start..]).unwrap()
        }
        Err(err) => panic!("{err:?}"),
    };
    out.truncate(start + n);
}

/// Places `conn` after its handshake got as far as `handshake`, then
/// writes `up` and reads `down_len` bytes through what the place gave.
fn routed_end<C>(
    conn: C,
    tcp: TcpStream,
    handshake: Handshake,
    up: &[u8],
    down_len: usize,
) -> (End, Vec<u8>)
where
    C: Handover + DerefMut<Target = UnbufferedConnectionCommon<<C as Handover>::Data>>,
{
    let mut driver = Driver {
        conn,
        tcp,
        parts: UnbufferedParts::default(),
    };
    if handshake == Handshake::Done {
        driver.handshake();
    }
    let Driver { conn, tcp, parts } = driver;
    let had = (parts.incoming_tls.len(), parts.outgoing_tls.len());
    match RoutedUnbuffered::new(conn, tcp, parts).unwrap() {
        RoutedUnbuffered::Kernel(mut tls) => {
            assert_eq!(tls.early_data_len(), 0);
            // A record at a time, as the driver writes: each write may be
            // timed.
            for chunk in up.chunks(WRITE) {
                tls.write_all(chunk).unwrap();
            }
            let down = read_n(&mut tls, down_len).unwrap();
            tls.get_ref().shutdown(Shutdown::Write).unwrap();
            let end = End {
                place: Place::Kernel,
                refusal: None,
            };
            (end, down)
        }
        RoutedUnbuffered::Userspace(stream) => {
            let end = End {
                place: Place::Userspace,
                refusal: stream.kernel_refusal().map(io::Error::kind),
            };
            // The routing completed the handshake, if the driver had not.
            assert!(!stream.connection().is_handshaking());
            if end.refusal.is_none() && handshake == Handshake::Done {
                // Kept in userspace: nothing was read or written.
                let parts = stream.parts();
                assert_eq!((parts.incoming_tls.len(), parts.outgoing_tls.len()), had);
            }
            assert!(format!("{stream:?}").contains("UnbufferedUserspace"));
            let write_meter = stream.write_meter();
            let (conn, tcp, parts) = stream.into_parts();
            let mut driver = Driver { conn, tcp, parts };
            driver.send(up, write_meter);
            let down = driver.receive(down_len);
            driver.tcp.shutdown(Shutdown::Write).unwrap();
            (end, down)
        }
    }
}

/// Runs one connection with `suite` between a routed unbuffered end
/// (`routed`) and a buffered peer over loopback, `writes` records of data
/// in each direction, and returns what became of the routed end.
fn connection(
    pki: &Pki,
    suite: SupportedCipherSuite,
    routed: Routed,
    handshake: Handshake,
    writes: usize,
    extraction: bool,
) -> End {
    let (routed_tcp, peer_tcp) = tcp_pair();
    let up = pattern(writes * WRITE, 1);
    let down = pattern(writes * WRITE, 2);
    let mut client_config = pki.client_config(suite);
    let mut server_config = pki.server_config(suite);
    match routed {
        Routed::Client => client_config.enable_secret_extraction = extraction,
        Routed::Server => server_config.enable_secret_extraction = extraction,
    }
    let (client_config, server_config) = (Arc::new(client_config), Arc::new(server_config));
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let peer = |mut tls: Box<dyn ReadWrite + '_>| {
                assert_eq!(read_n(&mut tls, up.len()).unwrap(), up, "{suite:?}");
                tls.write_all(&down).unwrap();
                tls.flush().unwrap();
                // Until the routed end shuts its write side, without
                // close_notify.
                let mut rest = Vec::new();
                let _ = tls.read_to_end(&mut rest);
                assert!(rest.is_empty(), "{suite:?}");
            };
            match routed {
                Routed::Client => {
                    let conn = ServerConnection::new(server_config.clone()).unwrap();
                    peer(Box::new(StreamOwned::new(conn, peer_tcp)));
                }
                Routed::Server => {
                    let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
                    peer(Box::new(StreamOwned::new(conn, peer_tcp)));
                }
            }
        });
        let (end, got) = match routed {
            Routed::Client => {
                let conn =
                    UnbufferedClientConnection::new(client_config.clone(), localhost()).unwrap();
                routed_end(conn, routed_tcp, handshake, &up, down.len())
            }
            Routed::Server => {
                let conn = UnbufferedServerConnection::new(server_config.clone()).unwrap();
                routed_end(conn, routed_tcp, handshake, &up, down.len())
            }
        };
        assert_eq!(got, down, "{suite:?}");
        peer.join().unwrap();
        end
    })
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// The stream that places connections with `suite`, by the suite's name.
fn records_of(suite: SupportedCipherSuite) -> Option<Records> {
    let name = format!("{:?}", suite.suite());
    if name.contains("AES_128_GCM") {
        Some(Records::Aes128Gcm)
    } else if name.contains("AES_256_GCM") {
        Some(Records::Aes256Gcm)
    } else if name.contains("CHACHA20_POLY1305") {
        Some(Records::ChaCha20Poly1305)
    } else {
        None
    }
}

const SIDES: [Routed; 2] = [Routed::Client, Routed::Server];

/// A meter made while the handshake is not complete times nothing, even
/// once the connection has its cipher suite (a server that has read the
/// ClientHello), while one made after it times some writes. Expects
/// load-aware routing with the suite's stream at a fixed share.
fn meter_waits_for_the_handshake(pki: &Pki, suite: SupportedCipherSuite) {
    let mut client =
        ClientConnection::new(Arc::new(pki.client_config(suite)), localhost()).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let mut server = UnbufferedServerConnection::new(Arc::new(pki.server_config(suite))).unwrap();
    while server.negotiated_cipher_suite().is_none() {
        let UnbufferedStatus { discard, state } = server.process_tls_records(&mut hello);
        match state.unwrap() {
            ConnectionState::EncodeTlsData(mut encoder) => {
                encode_into(&mut Vec::new(), |room| encoder.encode(room));
            }
            other => panic!("{other:?}"),
        }
        hello.drain(..discard);
    }
    assert!(server.is_handshaking());
    let meter = WriteMeter::new(&server);
    assert!((0..1024).all(|_| meter.start(WRITE).is_none()), "{suite:?}");

    with_handshaken_client(pki, suite, |driver| {
        let meter = WriteMeter::new(&driver.conn);
        // One write in sixteen is timed, chosen at random.
        assert!((0..1024).any(|_| meter.start(WRITE).is_some()), "{suite:?}");
    });
}

/// Runs `f` with the driver of an unbuffered client whose handshake with
/// a buffered server is complete; the server leaves once it is.
fn with_handshaken_client(
    pki: &Pki,
    suite: SupportedCipherSuite,
    f: impl FnOnce(Driver<UnbufferedClientConnection>),
) {
    let (client_tcp, server_tcp) = tcp_pair();
    thread::scope(|scope| {
        scope.spawn(|| {
            let conn = ServerConnection::new(Arc::new(pki.server_config(suite))).unwrap();
            let mut tls = StreamOwned::new(conn, server_tcp);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            // Its last handshake records may still be queued.
            while tls.conn.wants_write() {
                tls.conn.write_tls(&mut tls.sock).unwrap();
            }
        });
        let config = Arc::new(pki.client_config(suite));
        let conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
        let mut driver = Driver {
            conn,
            tcp: client_tcp,
            parts: UnbufferedParts::default(),
        };
        driver.handshake();
        f(driver);
    });
}

#[test]
fn unbuffered_connections_go_where_the_routing_places_them() {
    let pki = Pki::new();
    let suites = offloadable_suites();
    let has_kernel_tls = kernel_tls();
    let routed: Vec<(SupportedCipherSuite, Records)> = suites
        .iter()
        .filter_map(|suite| Some((*suite, records_of(*suite)?)))
        .collect();
    assert!(routed.len() >= 3, "{suites:?}");
    let userspace = End {
        place: Place::Userspace,
        refusal: None,
    };
    let kernel = End {
        place: Place::Kernel,
        refusal: None,
    };

    // Kernel TLS is not in the order: every connection goes back to its
    // driver untouched, and the kernel is not asked.
    assert!(!routing::is_active());
    for suite in &suites {
        for side in SIDES {
            for handshake in [Handshake::NotStarted, Handshake::Done] {
                let end = connection(&pki, *suite, side, handshake, 2, true);
                assert_eq!(end, userspace, "{suite:?} {side:?} {handshake:?}");
            }
        }
    }

    let has_kernel_tls = match routing::activate() {
        Ok(()) => true,
        Err(err) => {
            assert!(!has_kernel_tls && !routing::is_active(), "{err}");
            // Put it in the order all the same: a kernel that refuses.
            kernel::activate();
            false
        }
    };
    assert!(routing::is_active());

    // In the order: every connection goes to the kernel, or stays in
    // userspace with the kernel's refusal when it cannot go.
    for suite in &suites {
        for side in SIDES {
            for handshake in [Handshake::NotStarted, Handshake::Done] {
                let end = connection(&pki, *suite, side, handshake, 2, true);
                if has_kernel_tls {
                    assert_eq!(end, kernel, "{suite:?} {side:?} {handshake:?}");
                } else {
                    assert_eq!(end.place, Place::Userspace, "{suite:?} {side:?}");
                    assert!(end.refusal.is_some(), "{suite:?} {side:?}");
                }
            }
            // A connection without a kernel form is refused before the
            // kernel is asked.
            let end = connection(&pki, *suite, side, Handshake::Done, 1, false);
            assert_eq!(
                (end.place, end.refusal),
                (Place::Userspace, Some(io::ErrorKind::Unsupported)),
                "{suite:?} {side:?}"
            );
        }
    }

    // With load-aware routing the writes are timed where they happen: the
    // driver's through its `WriteMeter`.
    load::enable(Config::DEFAULT).unwrap();
    let mut kernel_timed = Vec::new();
    for (suite, records) in &routed {
        // Kept in userspace by the routing: the kernel is not asked, also
        // for a connection placed before its handshake (by the suite it
        // then negotiates).
        kernel::set_fixed(*records, 100).unwrap();
        for side in SIDES {
            let end = connection(&pki, *suite, side, Handshake::Done, 400, true);
            assert_eq!(end, userspace, "{suite:?} {side:?}");
            let end = connection(&pki, *suite, side, Handshake::NotStarted, 2, true);
            assert_eq!(end, userspace, "{suite:?} {side:?}");
        }
        meter_waits_for_the_handshake(&pki, *suite);
        let s = kernel::status(*records).unwrap();
        println!("{s}");
        assert_eq!((s.phase, s.shifted_percent), (Phase::Fixed, 100));
        assert!(s.alternate_cost.is_some_and(|ps| ps > 0), "{s}");
        assert_eq!(
            s.primary_cost.is_some(),
            kernel_timed.contains(records),
            "{s}"
        );

        // All with the kernel.
        kernel::set_fixed(*records, 0).unwrap();
        for side in SIDES {
            let end = connection(&pki, *suite, side, Handshake::Done, 400, true);
            if has_kernel_tls {
                assert_eq!(end, kernel, "{suite:?} {side:?}");
            } else {
                assert_eq!(end.place, Place::Userspace, "{suite:?} {side:?}");
                assert!(end.refusal.is_some(), "{suite:?} {side:?}");
            }
        }
        let s = kernel::status(*records).unwrap();
        println!("{s}");
        if has_kernel_tls {
            kernel_timed.push(*records);
            assert!(s.primary_cost.is_some_and(|ps| ps > 0), "{s}");
        } else {
            assert_eq!(s.primary_cost, None, "{s}");
        }
        kernel::clear_fixed(*records);
    }

    // Out of the order again.
    routing::deactivate();
    assert!(!routing::is_active());
    for (suite, _) in &routed {
        for side in SIDES {
            let end = connection(&pki, *suite, side, Handshake::Done, 2, true);
            assert_eq!(end, userspace, "{suite:?} {side:?}");
        }
    }
    load::disable();
}
