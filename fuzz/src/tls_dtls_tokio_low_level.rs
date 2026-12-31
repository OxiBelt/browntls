//! `browntls_tokio::dtls::low_level`: a client and a server `DtlsDriver`
//! on an in-memory link under paused Tokio time, or on loopback UDP.
//!
//! Header: flags (bits 0 and 1: RustCrypto client and server, bits 2-3:
//! key type, bit 4: the server admitted through `dtls::Acceptor`, bit 5:
//! DTLS 1.2, bit 6: the 0-RTT program in `early.rs`, bit 7: the loopback
//! UDP program in `udp.rs`), the faults of both directions of the link
//! (`net::Faults::from_byte`) and the client's constructor modulo four
//! (`new`, `with_clock_origin`, `connect`, a handshake cancelled first),
//! whose bit 7 makes the client look the server's certificate up (live OCSP,
//! see [`lookup`]). Up to 32 actions follow; see `ops.rs`.
//!
//! Each application datagram carries a two-byte sequence number before its
//! fuzzed body, and a model of each direction checks every record received
//! against what was sent: never anything else, never twice; on a link
//! without faults or injected junk, also in order and, once both sides
//! drained, all of it. Time is paused: the drivers' retransmissions and
//! deadlines run on Tokio's auto-advancing clock, so a lossy handshake
//! costs no wall time. Providers, certificates and sealers are made once
//! per process (`tls_dtls::setup`).

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use browntls_core::dtls::{
    Accepted, Acceptor, ClientConnection, ServerConnection, Settings, Versions,
};
use browntls_core::revocation::RevocationQuery;
use browntls_core::{ClientConfig, ServerConfig};
use browntls_tokio::dtls::low_level::{ClientDriver, DtlsDriver, ServerDriver};
use browntls_tokio::revocation::{FetchLimits, RevocationFetcher};
use tokio::time::{Instant, timeout};

use crate::input::Input;
use crate::tls_dtls::setup::{self, Choice, Side};

mod early;
mod net;
mod ops;
mod seeds;
#[cfg(test)]
mod tests;
mod udp;

use net::{Faults, Link};
pub use seeds::seeds;

/// The address the server binds its cookies and tickets to.
const PEER: &[u8] = b"in-memory peer";
/// Each operation's deadline (paused time).
const STEP: Duration = Duration::from_secs(10);
/// Rounds of `STEP` a handshake may take, retransmissions included.
const ROUNDS: usize = 40;
/// The whole input's deadline (paused time).
const INPUT_LIMIT: Duration = Duration::from_secs(4 * 3600);

/// Executes a bounded program against the low-level driver.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let flags = input.byte();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    if flags & 0x80 != 0 {
        builder.enable_all();
    } else {
        builder.enable_time().start_paused(true);
    }
    let runtime = builder.build().expect("current-thread runtime");
    runtime.block_on(async {
        let program = async {
            if flags & 0x80 != 0 {
                udp::exercise(flags, input).await;
            } else {
                exercise(flags, input).await;
            }
        };
        timeout(INPUT_LIMIT, program)
            .await
            .expect("DTLS driver input deadline");
    });
}

/// Polls both futures until both complete.
async fn together<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut ar, mut br) = (None, None);
    poll_fn(|cx| {
        if ar.is_none()
            && let Poll::Ready(value) = a.as_mut().poll(cx)
        {
            ar = Some(value);
        }
        if br.is_none()
            && let Poll::Ready(value) = b.as_mut().poll(cx)
        {
            br = Some(value);
        }
        match (ar.take(), br.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                (ar, br) = (a, b);
                Poll::Pending
            }
        }
    })
    .await
}

/// Polls `future` once and drops it, returning its output if it had one.
async fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// What one input sets up: configurations, settings and the acceptor.
struct Setup {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    settings: Settings,
    /// Whether `settings` are the defaults, which `connect` uses.
    default_settings: bool,
    acceptor: Option<Acceptor>,
    origin: Instant,
    /// The client looks the server's certificate up, with this answer.
    lookup: Option<u8>,
}

async fn exercise(flags: u8, mut input: Input<'_>) {
    let faults = Faults::from_byte(input.byte());
    let selector = input.byte();
    let constructor = usize::from(selector % 4);
    if flags & 0x40 != 0 {
        early::exercise(flags, faults, constructor, input).await;
        return;
    }
    let v12 = flags & 0x20 != 0;
    let lookup = (selector & 0x80 != 0).then_some(selector >> 2 & 3);
    let side = |bit| Side {
        rustcrypto: flags & bit != 0,
        suites: 0xff,
        versions: if v12 { 2 } else { 0 },
    };
    let configs = setup::configs(&Choice {
        client: side(1),
        server: side(2),
        key_type: usize::from((flags >> 2) & 3) % setup::KEY_TYPES,
        server_group: None,
        cookies: true,
        defer: lookup.is_some(),
    });
    // `compatible` speaks of DTLS 1.3; both versions use every suite here.
    assert!(configs.compatible || v12);
    let versions = if v12 { Versions::V1_2 } else { Versions::V1_3 };
    let settings = Settings::default().with_versions(versions);
    let server = configs.server.expect("cookie server config");
    let acceptor = (flags & 0x10 != 0).then(|| {
        reached("acceptor");
        Acceptor::new_with_settings(server.clone(), settings.clone()).expect("acceptor")
    });
    let setup = Setup {
        client: configs.client.expect("client config"),
        server,
        settings,
        default_settings: !v12,
        acceptor,
        origin: Instant::now(),
        lookup,
    };
    let (client_link, server_link) = net::pair(faults);
    let Some((client, server)) =
        handshake(&setup, constructor, client_link, server_link, false).await
    else {
        let refused = !matches!(lookup, None | Some(1 | 2));
        assert!(faults.any() || refused, "an undisturbed handshake failed");
        return;
    };
    assert!(
        matches!(lookup, None | Some(1 | 2)),
        "a refused certificate"
    );
    reached("handshake");
    let mut session = ops::Session::new(client, server, !faults.any(), v12);
    session.run(input).await;
}

/// The server's driver: admitted through the acceptor, or made directly.
/// With `coalesce`, the acceptor gets the first datagram together with
/// the one after it, if one is waiting (early data, say).
async fn server_driver(
    setup: &Setup,
    mut link: Link,
    coalesce: bool,
) -> Option<ServerDriver<Link>> {
    let Some(acceptor) = &setup.acceptor else {
        let conn =
            ServerConnection::new_with_settings(setup.server.clone(), PEER, setup.settings.clone())
                .expect("server connection");
        return Some(DtlsDriver::new(conn, link));
    };
    let admitted = async {
        loop {
            let mut datagram = link.recv_raw().await?;
            if coalesce && let Some(next) = link.try_recv_raw() {
                reached("coalesced hello");
                datagram.extend(next);
            }
            let mut out = Vec::new();
            let now = setup.origin.elapsed();
            match acceptor.accept(&mut datagram, PEER, &mut out, now) {
                Ok(Accepted::Retry) => {
                    reached("stateless retry");
                    link.send_raw(out);
                }
                Ok(Accepted::Connection(conn)) => break Some(*conn),
                Ok(_) | Err(_) => {}
            }
        }
    };
    let conn = timeout(STEP * 4, admitted).await.ok()??;
    Some(DtlsDriver::with_clock_origin(conn, link, setup.origin))
}

/// Makes and connects both drivers; `None` if a handshake failed.
async fn handshake(
    setup: &Setup,
    constructor: usize,
    client_link: Link,
    server_link: Link,
    coalesce: bool,
) -> Option<(ClientDriver<Link>, ServerDriver<Link>)> {
    let server_side = async {
        let mut server = server_driver(setup, server_link, coalesce).await?;
        server.set_timeout(Some(STEP));
        match server.complete_handshake().await {
            Err(error) if error.kind() != std::io::ErrorKind::TimedOut => None,
            _ => Some(server),
        }
    };
    let (client, server) = if constructor == 2 && setup.default_settings && setup.lookup.is_none() {
        let connect = ClientDriver::connect(setup.client.clone(), setup::localhost(), client_link);
        let (client, server) = together(timeout(STEP * 4, connect), server_side).await;
        reached("connect");
        (client.ok()?.ok()?, server?)
    } else {
        let conn = ClientConnection::new_with_settings(
            setup.client.clone(),
            setup::localhost(),
            setup.settings.clone(),
        )
        .expect("client connection");
        let mut client = make_client(constructor, conn, client_link, setup).await;
        let (result, server) = together(client.complete_handshake(), server_side).await;
        match result {
            Err(error) if error.kind() != std::io::ErrorKind::TimedOut => return None,
            _ => (client, server?),
        }
    };
    finish_handshakes(client, server).await
}

/// A client driver from `conn`, by `constructor`, before its handshake.
async fn make_client(
    constructor: usize,
    conn: ClientConnection,
    link: Link,
    setup: &Setup,
) -> ClientDriver<Link> {
    let mut client = if constructor == 1 {
        reached("with_clock_origin");
        DtlsDriver::with_clock_origin(conn, link, setup.origin)
    } else {
        reached("new");
        DtlsDriver::new(conn, link)
    };
    client.set_timeout(Some(STEP));
    if let Some(answer) = setup.lookup {
        client.set_revocation_fetcher(lookup(answer));
    }
    if constructor == 3 {
        // Nothing can have answered yet: the first poll is pending.
        assert!(poll_once(client.complete_handshake()).await.is_none());
        assert!(client.get_ref().1.is_handshaking());
        reached("handshake cancelled");
    }
    client
}

/// Answers every query with `answer` after a second, as `setup::Choice`'s
/// `defer` understands it: 1 is good, 2 asks again, anything else refuses.
fn lookup(answer: u8) -> Arc<RevocationFetcher> {
    let fetch = move |query: RevocationQuery, _: FetchLimits| {
        assert_eq!(query.request_der(), [0x30, 0]);
        async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            reached("lookup");
            Ok(vec![answer])
        }
    };
    Arc::new(RevocationFetcher::new(fetch))
}

/// Drives whichever handshake is still running, with the other side
/// receiving (which answers retransmissions and reads no application
/// data yet).
async fn finish_handshakes(
    mut client: ClientDriver<Link>,
    mut server: ServerDriver<Link>,
) -> Option<(ClientDriver<Link>, ServerDriver<Link>)> {
    client.set_timeout(Some(STEP));
    server.set_timeout(Some(STEP));
    for _ in 0..ROUNDS {
        let client_done = !client.get_ref().1.is_handshaking();
        let server_done = !server.get_ref().1.is_handshaking();
        if client_done && server_done {
            return Some((client, server));
        }
        let client_step = async {
            if client_done {
                // Nothing was sent yet, so nothing can be received.
                assert!(!matches!(client.recv().await, Ok(Some(_))));
                true
            } else {
                still_going(client.complete_handshake().await)
            }
        };
        let server_step = async {
            if server_done {
                assert!(!matches!(server.recv().await, Ok(Some(_))));
                true
            } else {
                still_going(server.complete_handshake().await)
            }
        };
        let (a, b) = together(client_step, server_step).await;
        if !a || !b {
            return None;
        }
    }
    None
}

/// Whether a handshake step left the handshake going (done or timed out).
fn still_going(result: std::io::Result<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(error) => error.kind() == std::io::ErrorKind::TimedOut,
    }
}

fn reached(what: &'static str) {
    #[cfg(test)]
    tests::reached(what);
    #[cfg(not(test))]
    let _ = what;
}
