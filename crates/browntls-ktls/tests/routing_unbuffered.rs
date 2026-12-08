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
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::crypto::native::accel::load::{self, Config, Phase, kernel};
use browntls_core::kernel::KernelHandoffBlocker;
use browntls_core::server::{PostHandshakeAuthStatus, UnbufferedServerConnection};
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
    /// How many bytes were read from the socket.
    read: usize,
}

impl<C> Driver<C>
where
    C: Handover + DerefMut<Target = UnbufferedConnectionCommon<<C as Handover>::Data>>,
{
    fn new(conn: C, tcp: TcpStream) -> Self {
        Self::with_parts(conn, tcp, UnbufferedParts::default())
    }

    fn with_parts(conn: C, tcp: TcpStream, parts: UnbufferedParts) -> Self {
        Self {
            conn,
            tcp,
            parts,
            read: 0,
        }
    }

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
        self.read += n;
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
    let mut driver = Driver::new(conn, tcp);
    if handshake == Handshake::Done {
        driver.handshake();
    }
    let Driver {
        conn, tcp, parts, ..
    } = driver;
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
            let mut driver = Driver::with_parts(conn, tcp, parts);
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

/// A socket that counts the bytes written to it.
struct Counting {
    tcp: TcpStream,
    written: usize,
}

impl Read for Counting {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.read(buf)
    }
}

impl Write for Counting {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.tcp.write(buf)?;
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// What the peer of [`peer_limit_connection`] sends first.
const GREETING: &[u8] = b"greeting from a peer that takes small records";

/// What became of the routed client of [`peer_limit_connection`].
struct PeerLimit {
    end: End,
    /// The kernel's refusal.
    refusal: Option<String>,
    /// The parts the driver got back, for an end left in userspace:
    /// whether `incoming_tls` and `outgoing_tls` were empty, and the
    /// plaintext.
    parts: Option<(bool, bool, Vec<u8>)>,
}

/// Runs one connection with `suite` whose server is a buffered userspace
/// peer that asked for records of at most 1000 bytes, and whose client is
/// unbuffered and placed by the routing after its driver completed the
/// handshake and read, without processing all of it, everything the peer
/// sent before it waits for the client: its greeting included. The
/// handover processes that before it asks whether the kernel can make
/// such records. The peer refuses larger records.
fn peer_limit_connection(pki: &Pki, suite: SupportedCipherSuite) -> PeerLimit {
    let (client_tcp, server_tcp) = tcp_pair();
    let up = pattern(3 * WRITE, 1);
    let down = pattern(3 * WRITE, 2);
    let (sent_tx, sent_rx) = mpsc::channel();
    thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut config = pki.server_config(suite);
            config.record_size_limit = Some(1000);
            let conn = ServerConnection::new(Arc::new(config)).unwrap();
            let socket = Counting {
                tcp: server_tcp,
                written: 0,
            };
            let mut tls = StreamOwned::new(conn, socket);
            tls.write_all(GREETING).unwrap();
            tls.flush().unwrap();
            sent_tx.send(tls.sock.written).unwrap();
            assert_eq!(read_n(&mut tls, up.len()).unwrap(), up, "{suite:?}");
            tls.write_all(&down).unwrap();
            tls.flush().unwrap();
            // Until the routed end shuts its write side, without
            // close_notify.
            let mut rest = Vec::new();
            let _ = tls.read_to_end(&mut rest);
            assert!(rest.is_empty(), "{suite:?}");
        });
        let config = Arc::new(pki.client_config(suite));
        let conn = UnbufferedClientConnection::new(config, localhost()).unwrap();
        let mut driver = Driver::new(conn, client_tcp);
        driver.handshake();
        let sent = sent_rx.recv().unwrap();
        while driver.read < sent {
            driver.read_in();
        }
        let Driver {
            conn, tcp, parts, ..
        } = driver;
        let routed = match RoutedUnbuffered::new(conn, tcp, parts).unwrap() {
            RoutedUnbuffered::Kernel(mut tls) => {
                // Wherever the greeting is, it comes first.
                assert_eq!(read_n(&mut tls, GREETING.len()).unwrap(), GREETING);
                for chunk in up.chunks(WRITE) {
                    tls.write_all(chunk).unwrap();
                }
                assert_eq!(read_n(&mut tls, down.len()).unwrap(), down, "{suite:?}");
                tls.get_ref().shutdown(Shutdown::Write).unwrap();
                PeerLimit {
                    end: End {
                        place: Place::Kernel,
                        refusal: None,
                    },
                    refusal: None,
                    parts: None,
                }
            }
            RoutedUnbuffered::Userspace(stream) => {
                let refusal = stream.kernel_refusal();
                let end = End {
                    place: Place::Userspace,
                    refusal: refusal.map(io::Error::kind),
                };
                let refusal = refusal.map(ToString::to_string);
                let parts = stream.parts();
                assert!(parts.early_data.is_empty());
                let left = Some((
                    parts.incoming_tls.is_empty(),
                    parts.outgoing_tls.is_empty(),
                    parts.plaintext.clone(),
                ));
                let write_meter = stream.write_meter();
                let (conn, tcp, parts) = stream.into_parts();
                let mut driver = Driver::with_parts(conn, tcp, parts);
                assert_eq!(driver.receive(GREETING.len()), GREETING);
                driver.send(&up, write_meter);
                assert_eq!(driver.receive(down.len()), down, "{suite:?}");
                driver.tcp.shutdown(Shutdown::Write).unwrap();
                PeerLimit {
                    end,
                    refusal,
                    parts: left,
                }
            }
        };
        peer.join().unwrap();
        routed
    })
}

/// What the server of [`awaiting_answer`] sends once it is placed.
const ASKED: &[u8] = b"asked for a certificate";

/// What the client of [`awaiting_answer`] sends once it answered.
const ANSWERED: &[u8] = b"answered";

/// Places an unbuffered server, with TLS 1.3 `suite`, that asked its
/// client for a certificate after the handshake and checks it for
/// revocation, while the client has not answered yet. The kernel cannot
/// check the answer, so the routing leaves the connection in userspace
/// with the reason, before anything is read or written; the driver then
/// takes the answer. (A routing that waited would read the answer, which
/// the client sends as soon as it reads the request, and hand the
/// connection to the kernel.)
fn awaiting_answer(pki: &Pki, suite: SupportedCipherSuite) {
    let (client_tcp, server_tcp) = tcp_pair();
    thread::scope(|scope| {
        let client = scope.spawn(|| {
            let config = pki.post_handshake_auth_client_config(suite);
            let conn = ClientConnection::new(Arc::new(config), localhost()).unwrap();
            let mut tls = StreamOwned::new(conn, client_tcp);
            // Reading answers the CertificateRequest in front of the data.
            assert_eq!(read_n(&mut tls, ASKED.len()).unwrap(), ASKED);
            tls.write_all(ANSWERED).unwrap();
            tls.flush().unwrap();
            let mut rest = Vec::new();
            let _ = tls.read_to_end(&mut rest);
            assert!(rest.is_empty(), "{suite:?}");
        });
        let config = Arc::new(pki.post_handshake_auth_server_config(suite));
        let conn = UnbufferedServerConnection::new(config).unwrap();
        let mut driver = Driver::new(conn, server_tcp);
        driver.handshake();
        driver.conn.request_client_auth().unwrap();
        // The CertificateRequest goes out.
        while driver.step() != Next::Writable {}
        driver.write_out();
        assert_eq!(
            driver.conn.kernel_handoff_blocker(),
            Some(KernelHandoffBlocker::RevocationPending),
        );
        // A routing that waited for an answer that never comes fails
        // instead of hanging.
        driver
            .tcp
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let Driver {
            conn, tcp, parts, ..
        } = driver;
        let had = format!("{parts:?}");
        let RoutedUnbuffered::Userspace(stream) = RoutedUnbuffered::new(conn, tcp, parts).unwrap()
        else {
            panic!("handed over with the client's answer outstanding");
        };
        let refusal = stream.kernel_refusal().unwrap();
        assert_eq!(refusal.kind(), io::ErrorKind::Unsupported, "{refusal}");
        assert_eq!(
            refusal.to_string(),
            KernelHandoffBlocker::RevocationPending.to_string()
        );
        // Nothing was read or written.
        assert_eq!(format!("{:?}", stream.parts()), had);
        let write_meter = stream.write_meter();
        let (conn, tcp, parts) = stream.into_parts();
        tcp.set_read_timeout(None).unwrap();
        let mut driver = Driver::with_parts(conn, tcp, parts);
        driver.send(ASKED, write_meter);
        assert_eq!(driver.receive(ANSWERED.len()), ANSWERED);
        assert_eq!(
            driver.conn.post_handshake_auth_status(),
            Some(PostHandshakeAuthStatus::Authenticated),
        );
        assert_eq!(driver.conn.kernel_handoff_blocker(), None);
        driver.tcp.shutdown(Shutdown::Write).unwrap();
        client.join().unwrap();
    });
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
        let mut driver = Driver::new(conn, client_tcp);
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

    // A peer that asked for smaller records than the protocol's largest
    // needs a kernel that can be told to make them (Linux 6.19). An older
    // one refuses the connection only after the handover processed what
    // was received, and the driver gets its plaintext back in the parts.
    // (The peer refuses larger records.)
    let newer_kernel = tx_max_payload_len_kernel();
    for suite in &suites {
        let PeerLimit {
            end,
            refusal,
            parts,
        } = peer_limit_connection(&pki, *suite);
        if has_kernel_tls && end.place == Place::Kernel {
            assert_eq!(end, kernel, "{suite:?}");
        } else if has_kernel_tls {
            assert!(!newer_kernel, "a newer kernel refused: {refusal:?}");
            assert_eq!(
                (end.place, end.refusal),
                (Place::Userspace, Some(io::ErrorKind::Unsupported)),
                "{suite:?}"
            );
            let refusal = refusal.unwrap();
            assert!(refusal.contains("TLS_TX_MAX_PAYLOAD_LEN"), "{refusal}");
            assert_eq!(parts, Some((true, true, GREETING.to_vec())), "{suite:?}");
        } else {
            assert_eq!(end.place, Place::Userspace, "{suite:?}");
            assert!(end.refusal.is_some(), "{suite:?}");
        }
    }

    // A server that waits for its client's answer to a post-handshake
    // CertificateRequest is not waited for: it stays in userspace, also
    // with the kernel's `tls` module loaded.
    for suite in suites.iter().filter(|suite| suite.tls13().is_some()) {
        awaiting_answer(&pki, *suite);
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
