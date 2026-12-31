# browntls-tokio

Asynchronous TLS streams for [Tokio](https://tokio.rs), built on
[browntls](https://github.com/OxiBelt/browntls).

`TlsConnector` and `TlsAcceptor` run a TLS 1.3 or TLS 1.2 handshake over any
transport that implements Tokio's `AsyncRead` and `AsyncWrite` (a `TcpStream`,
a `UnixStream`, an in-memory `DuplexStream`) and return a stream that
implements `AsyncRead`, `AsyncBufRead` and `AsyncWrite` over the plaintext.
They take the configurations of `browntls-core` and its defaults: TLS 1.3
alone, the three TLS 1.3 AEAD suites and the X25519MLKEM768 group alone, for
TLS, DTLS 1.3 and client authentication. TLS 1.2, other suites and
classical groups (`COMPAT_KX_GROUPS`) are opt-in on the configuration and
its provider.

> **Status.** browntls and this crate are in initial development and have
> not been independently reviewed or audited. Do not rely on them to protect
> real traffic yet.

Applications normally reach this crate through
[`browntls`](../browntls/README.md), whose `tokio` feature re-exports it as
the module `browntls::tokio`:

```toml
[dependencies]
browntls = { version = "0.2", features = ["tokio"] }
```

The items are the same ones (`browntls::tokio::TlsConnector` is
`browntls_tokio::TlsConnector`), and the features described
[below](#features) have the same names there. The examples in this file name
the items through this crate, `browntls_tokio`, and the protocol crate
through its re-export `browntls_tokio::browntls`.

Key logging is configured on the shared `browntls::ClientConfig` or
`ServerConfig`. It is disabled by default; see the facade's
[key logging](../browntls/README.md#key-logging) section for explicit file
sink construction and its secret exposure.

## Client

```rust,no_run
use std::sync::Arc;

use browntls_tokio::browntls::pki_types::ServerName;
use browntls_tokio::browntls::{ClientConfig, RootCertStore};
use browntls_tokio::TlsConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn get(roots: RootCertStore) -> std::io::Result<Vec<u8>> {
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let tcp = TcpStream::connect("example.com:443").await?;
    let name = ServerName::try_from("example.com").expect("valid DNS name");
    let mut tls = connector.connect(name, tcp).await?;

    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await?;
    tls.flush().await?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;
    Ok(response)
}
```

## Server

```rust,no_run
use std::sync::Arc;
use std::time::Duration;

use browntls_tokio::browntls::ServerConfig;
use browntls_tokio::TlsAcceptor;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

async fn serve(config: ServerConfig) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("[::]:8443").await?;
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            // Bound the handshake: a silent client would hold it forever.
            let accept = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp));
            let Ok(Ok(mut tls)) = accept.await else { return };
            let _ = tls.write_all(b"hello\n").await;
            let _ = tls.shutdown().await; // sends close_notify
        });
    }
}
```

## Encrypted Client Hello

The buffered and unbuffered `TlsConnector::from_ech_pem` install a client
ECH configuration from a parsed `browntls::ech::pem::EchPem`.
`TlsAcceptor::from_ech_pem` takes separate sets of decryption and retry
PEM objects for a server that decrypts ECH itself. Both take an owned TLS
configuration and the HPKE suites to use. They preserve the other TLS
settings, including certificate validation and the certificate resolver.
Use a TLS 1.3 configuration for the ECH client. The server's resolver
must also cover the public name so clients can authenticate an ECH
rejection.

In split mode (RFC 9849 §3.1) the server that holds the ECH keys forwards
the connections it decrypts to a back-end server and completes the others
itself. `ech_split::ClientFacingAcceptor::accept` reads a client's first
ClientHello and resolves to `Decided::Forward` or `Decided::Local`.
`Forward::server_name` names the back-end server to connect to, and
`Forward::relay` relays the connection to it: the client-facing server
inspects the handshake as far as a HelloRetryRequest requires, then copies
the bytes both ways until both directions end. `Local::into_stream` and
`Local::into_unbuffered_stream` complete the handshake with a buffered or
unbuffered `TlsAcceptor` whose configuration holds the same ECH keys, so
that a rejected client receives the retry configurations. The back-end
server sets `ServerConfig::ech_backend`. Choosing the back-end server and
opening its transport are the application's.

Over DTLS 1.3 (with the `dtls` feature), `ech_split::dtls` serves split
mode on one public UDP socket. `ClientFacingListener::new` returns the
listener and a `ClientFacingDriver`, which the application polls (`run`)
alongside it; no task is spawned. `ClientFacingListener::accept` returns
`Decided::Forward`, which `Forward::relay` relays over a UDP socket the
application opens and connects to the back-end server for this forward
alone (the back-end server's cookie, which it must send, validates the
client's address through that one-to-one tie), or `Decided::Local`, a
client of the client-facing server's own after its cookie exchange, which
runs on `dtls::low_level::DtlsDriver` over its `DatagramPipe`
(`Local::into_driver`). `ech::split::SplitLimits` and `QueueLimits` bound
the forwards, the local clients and the queued datagrams. Clients are
found by address only: migration through a client-facing server is not
supported.

## DTLS over UDP

The optional `dtls` feature provides `dtls::UdpClient` over a Tokio
`UdpSocket` the application binds and connects. Through the facade, enable
`browntls`'s `dtls` feature (which also enables `tokio`). This is a datagram
API, separate from the stream connector and acceptor above.

```rust,no_run
# #[cfg(feature = "dtls")]
# async fn example(config: std::sync::Arc<browntls_tokio::browntls::ClientConfig>) -> std::io::Result<()> {
use browntls_tokio::dtls::{Recv, UdpClient};
use browntls_tokio::browntls::pki_types::ServerName;
use std::time::Duration;
use tokio::net::UdpSocket;

let socket = UdpSocket::bind("127.0.0.1:0").await?;
socket.connect("127.0.0.1:4433").await?;
let name = ServerName::try_from("localhost").expect("valid DNS name");
let mut client = UdpClient::new(config, name, socket)?;
client.set_timeout(Some(Duration::from_secs(10)));
client.complete_handshake().await?;
assert!(!client.connection().is_handshaking());
client.send(b"hello").await?;
let mut buf = [0; 2048];
match client.recv(&mut buf).await? {
    Recv::Data(len) => { /* buf[..len], including a possible empty datagram */ }
    Recv::Closed => { /* authenticated close_notify */ }
}
client.close().await?;
# Ok(())
# }
```

The client takes ownership of the socket and starts no background task.
Enable the runtime's I/O and time drivers. Handshake, send, receive and close
drive core's datagrams and timers using elapsed `tokio::time::Instant` from
one fixed origin. `set_timeout` bounds each complete operation, including an
implicit handshake and protocol writes; incoming traffic does not restart
the deadline. Zero expires immediately. Without that limit core's handshake
retransmission limit still applies. Idle clients do no work; call an I/O
operation to process messages or overdue timers.

`new` and `from_connection` return before I/O; `connect` is a convenience
constructor that completes the handshake. Use the former constructors to
retain the client when cancelling a handshake. A `from_connection` connection
must be fresh, with no timers already driven under another clock origin.
`connection()` exposes negotiated parameters directly without a wrapper
cache. A live OCSP query is answered by the client's fetcher
(`set_revocation_fetcher`, see [Certificate status](#certificate-status-ocsp));
without one it returns `Unsupported` without bypassing verification.

Each send seals one whole application datagram. Oversized data returns
`InvalidInput`; inspect `connection().max_application_data()` after the
handshake for the current limit. Receive keeps whole records from one UDP
payload until consumed. A short application buffer returns `InvalidInput`
and retains the record; empty records return `Recv::Data(0)`, while only an
authenticated close returns `Recv::Closed`. Ordinary UDP payloads are read
into a 65,535-byte buffer; IPv6 jumbograms are unsupported. The receive side
never accumulates another UDP payload while plaintext from the current one
remains. Each poll does a bounded burst of work and then yields.

Cancellation and operation timeouts retain the client's protocol state,
plaintext ranges and pending ciphertext. Sealed ciphertext stays byte for
byte unchanged until the socket accepts the entire datagram, including after
an I/O error. A cancelled or failed send may already have accepted or sent
the application's data; the next operation first drains pending output.
Retrying the plaintext can therefore duplicate an application message. DTLS
does not reliably deliver application data. Close sends `close_notify`
without waiting for acknowledgement, can be resumed after cancellation,
and forbids later sends. Established clients can still receive. If a client
closes during the handshake, later handshake and receive calls return
`ConnectionAborted`. Dropping the client releases the socket and buffered
state.

`dtls::UdpServer` serves multiple peers on one unconnected Tokio UDP
socket. Call `next_event` to receive `Connected`, `Received`, `Closed`,
`Failed` and other events. `send_to` and `close` address a peer by its socket
address. The server requires a cookie sealer. It bounds pending handshakes,
established peers, and queued datagrams. Poll an operation to drive both
socket I/O and retransmission timers.

Encrypted Client Hello (RFC 9849, shared mode) works with a server
configuration that sets `ech` and a client configuration that sets
`ech_mode`. An accepted offer is the one exception to stateless cookie
admission: the connection that answered the first ClientHello holds the HPKE
context of the second, so the event server keeps it before the address is
verified. These unverified ECH retries have their own small bound
(`set_max_ech_retries`, 16 by default, counted by `ech_retries`; a new one
evicts the oldest) and expire after 10 seconds or the handshake timeout, if
shorter. They never count against or evict pending handshakes. The second
ClientHello verifies the address and makes the retry a pending handshake.
Rejected and GREASE offers keep no state. `connection(peer).ech_status()`, the
client's `connection().ech_status()` and `UdpSession::ech_status` report the
outcome.

For individually owned peers, `dtls::UdpListener::new` returns a listener
and a `SessionDriver`. Run the driver in a task owned by the application.
Each accepted `UdpSession` receives whole datagrams and can send and close
independently. `SessionLimits` bounds retained sessions and all queues.
Before and while the driver runs, the listener can change the event server's
bounds and timeouts (`set_max_handshakes`, `set_handshake_timeout`,
`set_max_ech_retries`, `set_ech_retry_timeout`) and the key that new sessions
issue connection IDs under (`set_connection_id_routing`).
Sends wait for command capacity. A full receive queue drops newly arriving
application datagrams while retaining close and error state.

`dtls::low_level` is the asynchronous low-level API, as `unbuffered` is for
TLS: `DtlsDriver<T, C>` (`ClientDriver`, `ServerDriver`) drives one
`browntls::dtls::ClientConnection` or `ServerConnection` over any
`DatagramTransport`, a trait of `poll_recv` and `poll_send` that carry one
whole datagram each. A connected `UdpSocket` (owned, borrowed or in an
`Arc`) is one; so are the channels of a demultiplexer of your own, a
datagram link other than UDP or a simulated network. `recv` lends each
record's plaintext where it was decrypted, in the driver's buffer, and
`recv_into` copies it. Handshake, send, KeyUpdate, close, 0-RTT
(`send_early_data`, and `recv_early_data` on a server), deadlines and
cancellation behave as on `UdpClient`, and `get_ref`, `get_mut` and
`into_parts` expose the connection and the transport. The caller owns
demultiplexing, admission (a server makes a driver from each
`browntls::dtls::Acceptor` connection with `with_clock_origin`) and
addresses: the driver runs no path validation and a transport stays bound
to one peer. It cannot answer return routability checks either: once they
are negotiated, its operations fail with `Unsupported`.

```rust,no_run
# #[cfg(feature = "dtls")]
# async fn example(config: std::sync::Arc<browntls_tokio::browntls::ClientConfig>) -> std::io::Result<()> {
use browntls_tokio::browntls::pki_types::ServerName;
use browntls_tokio::dtls::low_level::ClientDriver;
use tokio::net::UdpSocket;

let socket = UdpSocket::bind("127.0.0.1:0").await?;
socket.connect("127.0.0.1:4433").await?;
let name = ServerName::try_from("localhost").expect("valid DNS name");
let mut driver = ClientDriver::connect(config, name, socket).await?;
driver.send(b"hello").await?;
if let Some(record) = driver.recv().await? {
    record.make_ascii_uppercase(); // the driver's buffer, lent in place
}
driver.close().await?;
# Ok(())
# }
```

The client, event server, and session listener default to DTLS 1.3.
Use `new_with_versions` with `browntls::dtls::Versions` to enable DTLS 1.2,
with a TLS configuration that also enables TLS 1.2 and has TLS 1.2 suites
and groups. The certificates, suites and groups in the shared TLS
configuration determine the handshake.

To choose the server configuration from each ClientHello, by server name or
ALPN offer for example, give `UdpServer::new_with_settings` or
`UdpListener::new_with_settings` settings with a resolver
(`Settings::with_config_resolver`). Every configuration it returns must
share the `hello_retry_cookies` of the one given to the constructor. The
resolver is a plain callback and must not block.

Use the settings-based constructors with
`Settings::with_return_routability_checks` for RFC 9853 path validation.
Servers and listeners support basic and enhanced selection. A client can call
`replace_socket` with another UDP socket connected to the same server and
drive `recv` to answer path checks. Applications can retry data discarded
before validation. An event server keeps its original peer handle and reports
a validated address change through `ServerEvent::PeerAddressChanged`. An
existing `UdpSession` stays usable and exposes its latest validated address
through `peer_addr` and `peer_addr_changed`. `replace_socket` sends with the
server's next spare connection ID, if it has one (ask for spares with
`request_connection_ids`), and answers path checks that still reach the old
socket with `path_drop` for three seconds (RFC 9853 §5.2), under the ID the
old path used, so that no ID used since appears on the old path (nothing is
sent once that ID is no longer valid). This keeps the client's records on
the two paths unlinked by their ID. The server does the same in the other
direction once the client issued it spare IDs
(`issue_connection_ids(.., ConnectionIdUsage::Spare)`): it probes a new
address under a spare and sends with it once that address is adopted;
without one, its records still link the paths. The client and a
`UdpSession` (through its command queue) can also `issue_connection_ids`,
`request_connection_ids`, `rotate_outbound_connection_id` and `set_mtu`; a
session's `parameters` and `export_keying_material` report what its
connection negotiated.

A client restarted on the address of an established peer, without closing (RFC
9147 §5.11), first answers a cookie; its handshake then runs beside the
association, which keeps working until the new Finished arrives. The event
server then reports `Failed` for the old association and `Connected` for the
new one under the same address; the old `UdpSession` ends with that error and
the listener accepts a new one: check the new peer's identity again, since
without client authentication whoever completes a handshake from that address
takes it over. A forged ClientHello does not disturb the association, nor does
a forged unprotected alert end the new handshake (a real client's unprotected
failure alert is ignored too, so its handshake stays until it times out). A
ClientHello keeps no state unless the server accepts its Encrypted Client
Hello offer, whose connection counts as an unverified ECH retry (evicted like
the others, oldest first) and never displaces a restart whose cookie came
back. Up to four such unverified connections are kept per address, one per
ClientHello `random`; at that bound the oldest goes. One forged offer thus
does not displace the client's own, but four created after its first
ClientHello, or a flood of ECH retries, can. A retransmitted first ClientHello
makes such a connection send its HelloRetryRequest again (reflection, without
amplification), and a later ClientHello fragment, which has no `random`, goes
to every connection whose reassembly it continues, and is dropped otherwise
(also when it arrives before its own first fragment, which the client's
retransmission recovers). The first whose second ClientHello returns its
cookie drops the others. A ClientHello with another random, once its cookie
comes back, takes the place of an unfinished restart, so a handshake someone
else started does not lock the client out. For the same reason, someone who
can send from the address could replay a recent second ClientHello of another
handshake there and displace a pending restart, which may then have to start
over; the association stays. Only the address a peer was admitted from, while
the peer is still on it, can restart.

DTLS 1.3 post-handshake client authentication (RFC 9147 §5.8.4) needs a
client that offers it (`ClientConfig::enable_post_handshake_auth` and client
credentials) and a server with a client certificate verifier; with
`request_client_auth_after_handshake` the server leaves client
authentication out of the handshake for such clients. The event server's
`request_client_auth(peer)` sends a CertificateRequest to an established peer
and `ServerEvent::ClientAuthCompleted` reports the outcome (`Authenticated`,
after which `connection(peer)` returns the client's certificate, or
`Declined`) once per request; a certificate the verifier refuses ends the
association with `Failed`. An unknown or not yet established peer returns
`NotConnected`, and a request the connection refuses (no offer from the
client, or one still unanswered) returns `InvalidData`. A `UdpSession` sends
its request through the command queue with `request_client_auth`, then
`client_auth_completed` waits for the outcome and `client_auth_status`
returns the latest one; a refused certificate ends the session with an error.
The client answers by itself while a receive runs, so keep one running while
the server may ask. A verifier that needs a live OCSP lookup waits for the
server's fetcher (`set_revocation_fetcher`), and fails the peer without one.

`refresh_traffic_keys` sends a DTLS 1.3 KeyUpdate (RFC 9147 §8) at once:
on the client (after completing the handshake), on the event server for an
established peer (`refresh_traffic_keys(peer)`), and on a `UdpSession`
through its command queue. The sending key rotates once the peer
acknowledges the KeyUpdate, which operations retransmit until then, and the
peer is asked to rotate its own. DTLS 1.2 has no KeyUpdate and returns
`Unsupported`.

Exported authenticators (RFC 9261) work over DTLS 1.3 and DTLS 1.2. The
client has `request_authenticator`, `authenticator` and
`validate_authenticator` of its own (the last two complete the handshake
first); the event server reaches them through `connection_mut(peer)`; a
`UdpSession` has the same three, which travel its command queue (the
certificate as an `Arc<CertifiedKey>`; each call's input, request
extensions included, up to 65,535 bytes). They send
nothing: the application carries the messages, in datagrams of the
association or otherwise. Refusals are `InvalidData` errors wrapping the
connection's `Error` and leave the association open.

DTLS connections share a per-connection budget for handshake bytes retained
for retransmission. The default is 1 MiB;
`Settings::with_max_retained_handshake_bytes` accepts 128 KiB through 4 MiB.
At most 64 handshake messages are retained regardless of the byte budget.
Exceeding either limit fails the association with `internal_error`. This is
separate from `CommonState::set_buffer_limit`, which governs TLS send buffers.

`Settings::with_resumption_data` gives both servers a function that chooses
the application data stored with each session a client may resume. A
connection that resumes one returns it: `UdpSession::received_resumption_data`,
or `connection(peer)` on the event server. With a `ticketer` the data
travels in the client's next ClientHello, so only a short ticket is issued: at
most 768 bytes when the server allows DTLS 1.3, 256 with ECH.

DTLS 1.3 0-RTT (RFC 9147 §5.6) works with tickets. A client whose
configuration sets `enable_early_data` and that resumes with a ticket allowing
it calls `send_early_data` after `new` (or another constructor that does no
I/O) and before `complete_handshake`; each call is one datagram, sent after
the ClientHello. `is_early_data_accepted` tells after the handshake whether
the server took it; nothing is sent again by itself, so send with `send` what
was rejected and still matters. The servers require cookies, and a
HelloRetryRequest rejects early data, so they accept it only with
`Settings::with_early_data_without_cookie` (settings-based constructors), a
nonzero `max_early_data_size` and single-use tickets (no `ticketer`): a
ClientHello whose ticket was issued to the same address then skips the cookie
exchange. Its connection counts as a pending handshake, and until the
client's handshake keys validate the address it sends at most three times
what it received (RFC 9147 §5.1) and does not migrate. The event server
reports the early data as `ServerEvent::EarlyData` as it arrives, before
`Connected` and apart from `Received`; `connection(peer)` shows the pending
handshake, and `Failed` reports one that ends before `Connected`. A
`UdpSession` hands it over after the handshake, through `recv_early_data`
(and `is_early_data_accepted`), never through `recv`; the driver keeps it
under a session slot, within `receive_queue` datagrams. Early data can be
replayed by an attacker: act on it only for requests that are safe to repeat.
Without the setting nothing changes: every 0-RTT offer is rejected.

## Choosing the configuration per ClientHello

`LazyConfigAcceptor` reads the ClientHello before the server picks a
`ServerConfig`; `StartHandshake::into_stream` continues with it. A transport
that does not start with a ClientHello is answered with an alert, and
`take_io` hands it back, to answer a plain-text HTTP request, say.

```rust,no_run
use std::sync::Arc;

use browntls_tokio::browntls::server::Acceptor;
use browntls_tokio::browntls::ServerConfig;
use browntls_tokio::LazyConfigAcceptor;
use tokio::net::TcpStream;

async fn accept(
    tcp: TcpStream,
    by_name: impl Fn(Option<&str>) -> Arc<ServerConfig>,
) -> std::io::Result<()> {
    let start = LazyConfigAcceptor::new(Acceptor::default(), tcp).await?;
    let config = by_name(start.client_hello().server_name());
    let _tls = start.into_stream(config).await?;
    Ok(())
}
```

## 0-RTT early data

With `ClientConfig::enable_early_data` and `TlsConnector::early_data(true)`,
`connect` can return before the handshake when a TLS 1.3 ticket or an
external PSK permits early writes. A read, flush, shutdown, explicit
`finish_early_data()`, or write past the allowance finishes the handshake.

By default the client reports declined 0-RTT without sending it again.
Retain the original payload and use `finish_early_data()` or
`early_data_outcome()` to see how many bytes remain unresent. Ordinary
writes, flush, shutdown and kernel handoff return `EarlyDataNotResent`
until `acknowledge_rejected_early_data()` is called. The native client
split exposes the shared outcome on either half and acknowledgement on the
write half. Settle the early phase before a generic Tokio split when
application retry is required, or reunite the halves to acknowledge it.

Opt in separately by passing `RejectedEarlyDataPolicy::ResendIfSameAlpn`
with a nonzero `max_bytes` to `rejected_early_data_policy`.
The cap limits early writes and the plaintext retained for resend. The
retry requires the same concrete ALPN as the ticket-issuing connection or
provisioned PSK (RFC 9846 §4.3.10 and Appendix F.5). Absent, unknown or
different ALPN leaves the decision to the application. Counts describe
local TLS progress. The peer application may not have processed the bytes.

In report-only mode the application can use this sequence before it writes
ordinary data. A returned byte count tells the caller how much of its
retained payload needs a decision. The same sequence works with
`unbuffered::ClientTlsStream`.

```rust,no_run
use browntls_tokio::client::TlsStream;
use tokio::net::TcpStream;

async fn settle(tls: &mut TlsStream<TcpStream>) -> std::io::Result<usize> {
    tls.finish_early_data().await?;
    Ok(tls.acknowledge_rejected_early_data().unwrap_or(0))
}
```

A server that set `max_early_data_size` (with stateful session storage) reads
accepted early data through `server::TlsStream::early_data`, an `AsyncRead`
of its own: ordinary reads never return early data. By default `accept`
resolves after the handshake, when all of it is buffered. With
`TlsAcceptor::early_data(true)` (or `StartHandshake::early_data(true)` after a
`LazyConfigAcceptor`), `accept` resolves as soon as the server's flight is
written when the connection accepted early data, and the reader returns the
data as it arrives, without waiting for the client's Finished:

```rust,no_run
use browntls_tokio::TlsAcceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn serve(acceptor: TlsAcceptor, tcp: TcpStream) -> std::io::Result<()> {
    let mut tls = acceptor.early_data(true).accept(tcp).await?;
    if let Some(mut early) = tls.early_data() {
        // Not yet known to come from a client taking part now: see below.
        let mut request = [0; 16];
        early.read_exact(&mut request).await?;
    }
    // Sent at once with `ServerConfig::send_half_rtt_data`; otherwise the
    // write waits for the handshake.
    tls.write_all(b"response").await?;
    tls.flush().await?; // completes the handshake
    Ok(())
}
```

On such a stream an ordinary read, a flush or a shutdown completes the
handshake first; so does a write, unless `ServerConfig::send_half_rtt_data`
lets it go out ahead of the client's Finished (0.5-RTT data). The reader's end
of file comes with the end of the handshake, which the client only reaches
after the server's flight: read a request by its own framing to answer sooner.
A handshake that fails then fails every later operation. The reader borrows
the stream; a stream split with `into_split` reads its early data through the
read half's own reader, `ReadHalf::early_data`, while the write half answers:

```rust,no_run
use browntls_tokio::TlsAcceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn serve(acceptor: TlsAcceptor, tcp: TcpStream) -> std::io::Result<()> {
    let tls = acceptor.early_data(true).accept(tcp).await?;
    let (mut read, mut write) = tls.into_split();
    if let Some(mut early) = read.early_data().await? {
        let mut request = [0; 16];
        early.read_exact(&mut request).await?;
        write.write_all(b"response").await?; // 0.5-RTT with send_half_rtt_data
    }
    write.flush().await?; // completes the handshake
    Ok(())
}
```

Early data can be replayed by an attacker: send only requests that are safe to
repeat. On the server, a replay cannot complete a handshake, so early data read
after the handshake comes from a client that took part in it. Read before, it
may be a recorded ClientHello and early data sent again. For a resumed
session, browntls takes the session out of the server's session storage, which
makes a ticket good for one attempt as long as every server honouring it shares
that storage. For an external PSK, acceptance requires a per-key cutoff
and a committed decision from an application-supplied replay policy. Act
before the handshake completes only on requests that are safe to repeat
(RFC 9846 §8, RFC
8470 for HTTP), and bound the operations that complete the handshake with
timeouts of their own: the one around `accept` no longer covers them.

## Kernel TLS

`into_kernel_handoff` readies a client or server stream for kernel TLS
offload (the configuration needs `enable_secret_extraction`): it finishes a
0-RTT phase (a client's, or the handshake of a server stream returned
before its end), writes and flushes every queued record, reads exactly up to the
next record boundary (record by record until a client's answer is complete
when a server asked for a client certificate after the handshake and checks
it for revocation), and sets the plaintext already received aside. The
`KernelHandoff` it resolves to gives the transport, the connection (for
`dangerous_into_kernel_connection`, see `browntls_core::kernel`) and that
plaintext, which is read before anything the kernel delivers.

```rust,no_run
use browntls_tokio::client::TlsStream;
use tokio::net::TcpStream;

async fn offload(tls: TlsStream<TcpStream>) -> std::io::Result<()> {
    let handoff = match tls.into_kernel_handoff().await {
        Ok(handoff) => handoff,
        // Nothing is lost: `err.stream` (usable when the connection merely
        // cannot be offloaded) and `err.received` come back.
        Err(err) => return Err(err.into_io_error()),
    };
    let (tcp, conn, received) = handoff.into_parts();
    let (secrets, kernel_conn) = conn
        .dangerous_into_kernel_connection()
        .map_err(std::io::Error::other)?;
    // Install `secrets` on `tcp`, read `received` first, and give the
    // records the kernel passes back to `kernel_conn`.
    drop((tcp, secrets, kernel_conn, received));
    Ok(())
}
```

The transport must not read ahead of what it is asked for (no buffered
reader below the stream): the bytes after the record boundary are the
kernel's. 0-RTT data a server accepted and has not read comes first in the
plaintext set aside; it can be replayed, and `early_data_len` tells where it
ends.

Taking a stream apart with `into_inner` instead drops what only the stream
holds (an unfinished 0-RTT phase, a read error kept for the next read), and
the connection then refuses the handover while anything is in flight.

The streams over unbuffered connections (`browntls_tokio::unbuffered`) have
the same `into_kernel_handoff`. Their own buffers are what is in flight
there: it writes the encoded records the stream holds, has the connection
process the received bytes it holds (writing its answers), reads a partial
record up to its end and no further, and sets aside the plaintext and the
accepted 0-RTT data the stream holds. `KernelHandoff::into_parts` then
gives the transport, the unbuffered connection and that plaintext. A
configuration without `enable_secret_extraction` is refused before anything
is taken, even from a server stream returned before its handshake
completed.

## Certificate status (OCSP)

A browntls verifier that needs a certificate status response the peer did
not staple pauses its connection with a query for the application to
transport. With the `ocsp` feature, `browntls_tokio::revocation` answers
such queries for the streams of this crate:

- The application supplies the HTTP request as a callback
  (`FetchRevocation`, which closures implement). This crate has no HTTP
  client and adds no dependency. The responder URLs come from the peer's
  certificate, so the callback decides which responder may be asked for
  which issuer, checks the address it dials, follows no redirects and
  bounds the answer.
- A `RevocationFetcher` wraps the callback with a deadline, one fetch per
  request at a time (connections that ask for the same request share it
  and drive it from their own polls; it is dropped when none waits any
  more), a bounded cache, and bounds on the response size and on the
  fetches running at once.
- `revocation_fetcher` attaches it, in an `Arc`, to `TlsConnector`,
  `TlsAcceptor`, `LazyConfigAcceptor` and `StartHandshake`, buffered and
  unbuffered. Handshakes (those finished inside a stream returned early for
  0-RTT data included), reads that meet a certificate after the handshake,
  and `into_kernel_handoff` then answer the queries they meet. On an
  unbuffered stream a write or shutdown that finds the connection waiting
  fetches the answer too. The QUIC-TLS `Connector`, `Acceptor`,
  `PendingAcceptance` and `Session` have the same method (see
  [QUIC-TLS](#quic-tls)).
- Every answer goes to the connection, whose verifier authenticates it.
  Nothing in this crate parses a response or decides whether a certificate
  is good. A cached response that a connection refuses is forgotten.

A connection with no fetcher attached, or built without the feature, has
its queries answered as unavailable at once; the verifier's policy then
accepts or refuses the certificate. While a connection waits for an answer
it reads nothing from its transport, so a peer that goes away is noticed
only afterwards: the deadline bounds that wait. Deadlines use
`tokio::time`, so the runtime needs its time driver.

The DTLS adapters take the fetcher through `set_revocation_fetcher`, on
`UdpClient`, `UdpServer`, `UdpListener` and the low-level `DtlsDriver`, for
queries from then on. They differ from the streams in two ways. Without a
fetcher they refuse a connection that needs a lookup, rather than let the
policy decide without an answer. And while a lookup runs they go on reading,
retransmitting and, on a server, serving the other peers; a DTLS 1.3 client's
data that arrives before the lookup completed its handshake is dropped like a
lost datagram, and so is what a connected client sends after its next
KeyUpdate until its lookup ended. A waiting handshake keeps its slot and its
timeout, so keep the fetcher's deadline below it.

`revocation::staple::StapleRefresh` is the loop a server spawns to keep
its own stapled responses fresh. It asks browntls's `ServerStapleResolver`
which response is due, fetches it through the same application callback
(with a deadline, a size bound and a backoff after failures), and hands it
to the resolver's `install`, which staples it only after verifying it for
the server's certificate. The next refresh comes after half the lifetime
the installed response has left, within a configurable interval.

## Unbuffered streams

`browntls_tokio::unbuffered` has the same connector, acceptor and lazy
acceptor over browntls's unbuffered connection API. Its streams decrypt each
record where the transport put it, in one receive buffer of 18 437 bytes:
`AsyncBufRead` lends that plaintext without a copy, one record per
`fill_buf`, and `AsyncRead` copies it once (the streams above allocate per
record and copy the plaintext once for `AsyncBufRead`, twice for
`AsyncRead`). A write encrypts up to 65 536 bytes straight into the bytes
the transport is given.

```rust,no_run
use std::sync::Arc;

use browntls_tokio::browntls::ServerConfig;
use browntls_tokio::unbuffered::TlsAcceptor;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn echo(tcp: TcpStream, config: Arc<ServerConfig>) -> std::io::Result<()> {
    let mut tls = TlsAcceptor::from(config).accept(tcp).await?;
    loop {
        // The plaintext of one record, borrowed from the receive buffer.
        let record = tls.fill_buf().await?.to_vec();
        if record.is_empty() {
            break; // the peer's close_notify
        }
        tls.consume(record.len());
        tls.write_all(&record).await?;
        tls.flush().await?;
    }
    tls.shutdown().await
}
```

`get_ref` gives an `UnbufferedClientConnection` or
`UnbufferedServerConnection` (the negotiated parameters and exporters, no
reader, writer or I/O methods), and `into_parts` the connection with the
stream's buffers. The unbuffered connector starts in handshake-first mode.
Opt into early writes and, separately, into bounded automatic resend using
the same settings as the buffered connector. For kernel TLS use
`into_kernel_handoff` ([above](#kernel-tls)), which settles the stream and
empties its buffers first. `refresh_traffic_keys` (on a
stream, or the write half of either side) sends a TLS 1.3 KeyUpdate and
flushes it, in place of reaching the connection's `WriteTraffic` through
`get_mut`.

A server's accepted early data is collected during the handshake
(`TlsStream::early_data`). The unbuffered `TlsAcceptor` and `StartHandshake`
have the same `early_data` option as the buffered ones: when the connection
accepted early data, `accept` resolves once the server's flight is written,
`TlsStream::early_data_reader` returns the data as it arrives
(`AsyncRead`, and `AsyncBufRead` without a copy), and with
`ServerConfig::send_half_rtt_data` a write goes out at once, as 0.5-RTT data,
ahead of the client's Finished. Every other operation completes the handshake
first. The replay considerations of
[0-RTT early data](#0-rtt-early-data) apply unchanged:

```rust,no_run
use browntls_tokio::unbuffered::TlsAcceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn serve(acceptor: TlsAcceptor, tcp: TcpStream) -> std::io::Result<()> {
    let mut tls = acceptor.early_data(true).accept(tcp).await?;
    if let Some(mut early) = tls.early_data_reader() {
        // Possibly replayed: act only on requests safe to repeat.
        let mut request = [0; 16];
        early.read_exact(&mut request).await?;
        tls.write_all(b"response").await?; // 0.5-RTT data
    }
    tls.flush().await?; // completes the handshake
    Ok(())
}
```

While more than 16 KiB of answers to the peer are unwritten, reads take no
more input.

Client and server streams split with `into_split` into this crate's
`ReadHalf` and `WriteHalf` ([Behaviour](#behaviour)). A client's halves
report its early-data outcome. A server stream may be split in its early
phase: the read half reads the early data with `early_data_reader`, an
`AsyncRead` that takes turns with the write half, while the write half
answers it as 0.5-RTT data:

```rust,no_run
use browntls_tokio::unbuffered::TlsAcceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn serve(acceptor: TlsAcceptor, tcp: TcpStream) -> std::io::Result<()> {
    let tls = acceptor.early_data(true).accept(tcp).await?;
    let (mut read, mut write) = tls.into_split();
    if let Some(mut early) = read.early_data_reader().await? {
        // Possibly replayed: act only on requests safe to repeat.
        let mut request = [0; 16];
        early.read_exact(&mut request).await?;
        // 0.5-RTT data with `send_half_rtt_data`.
        write.write_all(b"response").await?;
    }
    write.flush().await?; // completes the handshake
    let mut more = [0; 16];
    read.read_exact(&mut more).await?; // 1-RTT data
    Ok(())
}
```

`tokio::io::split` also works for either stream. With the `coop` feature
unbuffered streams, their early-data readers and their handshake futures
take part in cooperative scheduling as the buffered ones do (see
[Behaviour](#behaviour)). Their handshake futures give access to the
transport through `get_ref` and `get_mut`.

## Priority pools

The `pool` module decides which encryption and decryption operations go
first. A `SmartQueryPool` hands out a limited number of permits; operations
that wait get theirs by a priority number, the largest first by default or
the smallest first with `PriorityOrder::Ascending`. Streams given a pool
take a permit for each read and write, so the records they decrypt and
encrypt wait for their turn; the records of one connection stay in order:

```rust,no_run
use std::sync::Arc;

use browntls_tokio::browntls::ServerConfig;
use browntls_tokio::pool::{QueryOptions, SmartQueryPool};
use browntls_tokio::TlsAcceptor;

# async fn run(config: Arc<ServerConfig>, tcp: tokio::net::TcpStream) -> std::io::Result<()> {
let queries = SmartQueryPool::new(QueryOptions::default());
let acceptor = TlsAcceptor::from(config).query_pool(queries, 10);
let mut tls = acceptor.accept(tcp).await?;
tls.set_query_priority(1); // a bulk transfer from now on
# Ok(())
# }
```

`SmartPool` seals and opens whole messages in the same order, on Tokio's
threads for blocking work, with AEAD contexts that a `SmartContextPool`
keeps for the next message with the same key:

```rust
use browntls_tokio::pool::{Aead, QueryOptions, SmartPool};

# #[tokio::main(flavor = "current_thread")]
# async fn main() -> Result<(), browntls_tokio::pool::PoolError> {
let pool = SmartPool::new(QueryOptions::default());
let key = [7; 32];
let urgent = pool.seal(Aead::Aes256Gcm, &key, [1; 12], b"", b"urgent", 10);
let later = pool.seal(Aead::Aes256Gcm, &key, [2; 12], b"", b"later", 0);
let sealed = urgent.await?;
let opened = pool.open(Aead::Aes256Gcm, &key, [1; 12], b"", sealed, 10).await?;
assert_eq!(opened, b"urgent");
later.await?;
# Ok(())
# }
```

Dropping a query removes it from the waiting queue. Work already running
continues, but its result is wiped if the query is dropped before taking it,
including after the result was queued. Awaiting the query transfers ownership
of its output to the caller; the caller decides when to wipe returned plaintext.

Unbuffered streams can also borrow their record buffers from a
`SmartContextPool` (`context_pool` on the unbuffered connector, acceptor
and `StartHandshake`): they hold one only while it has bytes in it and give
it back wiped, so idle connections hold none.

Connections handed to kernel TLS are not covered: the kernel protects
their records.

## Behaviour

- **Flushing.** Records the transport does not take at once stay queued: call
  `flush` when a batch of writes is done.
- **Write errors.** Buffered and unbuffered streams report plaintext accepted
  when a later transport write fails. The error is kept for the next
  nonempty write, flush, shutdown or kernel handoff, before that operation
  moves more data. Empty writes leave it pending. Retry only bytes the
  stream has not reported as accepted; a successful write still needs a
  flush to deliver queued records.
- **Closing.** `shutdown` sends `close_notify`, then shuts the transport's
  write side; later writes fail with `BrokenPipe` (RFC 9846 §6.1). The peer's
  `close_notify` reads as end of file; a transport that ends without one fails
  the read with `UnexpectedEof` (a truncation).
- **Splitting.** `into_split` on a stream gives a `ReadHalf` and a
  `WriteHalf` for two tasks, and `reunite` gives the stream back. TLS ties
  both directions to one connection state, so the halves take turns with the
  stream, one poll at a time. They never wait for each other's poll: a half
  that finds the other half's poll in progress returns `Pending` and is
  woken when that poll ends (turns are not queued, so it may find the stream
  taken again). If a poll of one half panics, every later operation of
  either half fails. `tokio::io::split` works too; it takes a blocking
  lock for every poll (a worker thread waits while the other half's poll
  runs, record protection included) and needs Tokio's `io-util` feature.
  `with_stream` on either half runs a closure on the stream in that half's
  turn: the way to `get_ref`, `get_mut` and the connection's methods while
  the stream is split.
- **Exported authenticators.** The RFC 9261 methods of the connections
  (`request_authenticator`, `authenticator`, `validate_authenticator`) need
  no I/O: call them on the connection that `get_mut` gives, or through a
  half's `with_stream`, and carry the messages in the application protocol.
  Making or validating an authenticator needs the completed handshake; a
  stream returned before it (0-RTT) completes it with a flush.
- **Errors.** TLS failures are `io::Error`s of kind `InvalidData` wrapping a
  `browntls_core::Error` (`err.get_ref()` then `downcast_ref`).
- **Handshake state.** The handshake futures (`Connect`, `Accept` and their
  fallible forms) give the connection through `connection()` and
  `connection_mut()` while the handshake runs, as `get_ref()` gives the
  transport: a caller that polls the future itself can see, say, the server
  name and ALPN protocol as soon as the ClientHello was processed (not
  authenticated until the handshake completes).
- **Answers.** A read that receives a message calling for an answer (a TLS
  1.3 `KeyUpdate` asking for ours, a post-handshake `CertificateRequest`)
  writes the answer at once if the transport has room, so a task that only
  reads does not leave the peer waiting for it. While more answers than the
  connection's send buffer limit (at most 64 KiB) are still unwritten, a
  read takes no more input and waits for the transport to take them (a
  write on another task that sends them wakes it), so a peer that keeps
  asking and reads nothing cannot make them pile up.
- **Key updates.** `refresh_traffic_keys` on a TLS 1.3 stream, or on the
  `WriteHalf` its `into_split` gives, sends a `KeyUpdate` (RFC 9846 §4.7.3)
  and flushes it: the sending key rotates and the peer is asked to rotate its
  own. It ends a 0-RTT phase first, as a flush does, and fails with
  `Unsupported` on TLS 1.2 and with `BrokenPipe` after `shutdown`.
- **Cooperative scheduling.** With the `coop` feature the streams,
  handshake futures and kernel handoff futures take part in Tokio's
  [cooperative scheduling](https://docs.rs/tokio/1/tokio/task/coop/index.html),
  as Tokio's sockets and channels do: an operation that completes takes one
  unit of the task's budget, and so does every read from the transport after
  the first in one poll. Once the budget is spent, an operation returns
  `Pending` and the task runs again after the others had their turn. A task
  that is always ready (a peer that sends faster than it is read, a transport
  that never waits) therefore cannot keep a worker thread to itself, whether
  or not the transport counts against the budget. Over a transport that
  counts too (Tokio's sockets), an operation that reaches it takes the
  transport's unit as well, so the task yields that much sooner. Wrap a
  future in `tokio::task::coop::unconstrained` to opt out for that future.
  As with Tokio's own resources, do not drive a stream from another executor
  blocked inside a Tokio task: a spent budget waits for Tokio's scheduler,
  which does not run meanwhile.

## QUIC-TLS

Use `browntls::tokio::quic` with the facade's `tokio` feature. Implement
`CryptoIo` on an existing QUIC transport. It supplies ordered CRYPTO
bytes per level, chooses and validates the version and accepts packet
keys. Support for v1 and v2 includes compatible version switching.
The transport retains responsibility for RFC 9368 parameter checks,
key retirement, packet processing, retransmission and deadlines.

Use `Connector::connect` or `Acceptor::accept` to create a session, then
await `Session::handshake`. For dynamic routing, await
`PendingAcceptance::accept`, inspect the outer hello, choose configuration
and use `into_session`. Validate the effective parameters even after
inspecting an ECH outer hello. Server 0-RTT requires an explicit check.

A `Connector` also starts clients with `connect_with_identity` (an RFC
9525 service identity), `with_alpn` (ALPN protocols for one connection)
and `connect_prepared` (a DNS service binding attempt whose transport is
QUIC). A prepared attempt brings its own `ClientConfig`; the connector
adds its revocation fetcher. All of them take the original version and
the encoded transport parameters, as `connect` does.

Use `Session::new` with a fresh core driver for other setup, such as a
fixed server's 0-RTT check. With the
`ocsp` feature, `Session::revocation_fetcher` gives such a session live
certificate status lookups. Attach the fetcher before driving it.

For RFC 10069, check `supports_quic_multipath()` before encoding local
parameters. Keep the installed 1-RTT handoff and check
`Session::selected_suite_supports_multipath()`. The carrier validates
fresh parameters, decides the path mode and calls `one_rtt_packet_keys`.
Additional paths require successful negotiation and handshake completion.
See the [Tokio example](../browntls/examples/quic_v2_tokio.rs).

Keep the session if a wait is cancelled. It retains partial writes, input
suffixes, verification state and key handoffs. Continue with `step` or
`poll_step` after TLS completion to process tickets and key updates. The
`quic-extended-key-update` feature exposes experimental EKU. Both peers
must also opt in at runtime. Enable this feature on the Tokio crate
when using it directly. If only core enables EKU through another dependency,
the session refuses a negotiated EKU handoff.

`Session::into_parts` takes a session apart at any point: the core driver,
the carrier, the action the session had not finished (the unsent rest of a
write, keys not installed yet, a decision not made) and the CRYPTO bytes the
driver has not consumed. Finish that action before asking the driver for
another, and give it the bytes before reading the carrier again. The caller
must also pass the carrier's selected version to the driver before those
reads, as the `SessionParts` documentation describes. The parts of a failed
session serve only to close the connection.

## Features

`native` (default), `rustcrypto`, `tls12` (default), `openpgp` (RFC 6091
OpenPGP certificates, off by default), `logging` (default),
`prefer-post-quantum` (default; no effect since X25519MLKEM768 is the only
default group), `zlib`, `brotli` and `zstd` are passed through to
`browntls-core`.

`coop` (default) makes the streams take part in Tokio's cooperative
scheduling (see above). It enables Tokio's `rt` feature, which is where Tokio
keeps the task budget; `rt` adds no dependency, and an application that runs
a Tokio runtime has it enabled already. Without `coop` the crate uses Tokio's
I/O traits only and takes nothing from the budget itself (a transport that
counts still does).

`ocsp` enables `browntls_tokio::revocation` (see above). It enables Tokio's
`time` feature for the deadlines, which adds no dependency.

`dtls` enables the datagram adapters and the low-level driver described
above and Tokio's `net`, `rt`, `sync` and `time` features (`rt` only to
check for a runtime before registering the duplicate of a replaced socket).
It adds no dependency and leaves the default feature set unchanged.

## Minimum supported Rust and Tokio versions

Rust: the workspace's pinned toolchain, Rust 1.101.0.

Tokio: 1.53, the newest long-term support line (supported by Tokio until
September 2027), or any later 1.x release.

## Acknowledgements

The polling design (a synchronous connection driven through `Read`/`Write`
adapters over the task context) follows
[tokio-rustls](https://github.com/rustls/tokio-rustls) (MIT OR Apache-2.0),
which is also the interoperability oracle in this crate's tests.

## License

[Apache-2.0](LICENSE).
