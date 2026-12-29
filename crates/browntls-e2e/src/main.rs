//! A command-line TLS peer for the Docker end-to-end test matrix
//! (`tests/e2e/`).
//!
//! ```text
//! browntls-e2e info
//! browntls-e2e openpgp-cert --key FILE --user-id UID --out FILE
//!     [--openpgp-created-at UNIX_SECONDS] (test fixture only)
//! browntls-e2e ech-keygen --out DIR --public-name NAME [--config-id N]
//!                        [--ech-pem [--ech-kem KEM]]
//! browntls-e2e server --listen ADDR [--cert FILE --key FILE] [--client-ca FILE]
//!                     [--accept N] [--sni-cert NAME,CERT,KEY]...
//!                     [--early-data] [--split] [ECH-SERVER...] [COMMON...]
//! browntls-e2e client-facing --listen ADDR --cert FILE --key FILE
//!                     --ech-config FILE --ech-key FILE
//!                     --backend NAME=HOST:PORT... [--accept N]
//!                     [ECH-SERVER...] [COMMON...]
//! browntls-e2e client --connect HOST:PORT --server-name NAME --ca FILE
//!                     [--reference-id dns:NAME|ip:ADDR|uri:URI|srv:ID]...
//!                     [--cert FILE --key FILE] [--message TEXT]
//!                     [--expect-reply TEXT] [--connections N] [--wait SECS]
//!                     [ECH-CLIENT...] [COMMON...]
//! browntls-e2e routed-half-rtt-server --listen ADDR --cert FILE --key FILE
//!                     [COMMON...]
//! browntls-e2e routed-half-rtt-control-server --listen ADDR
//!                     --cert FILE --key FILE [COMMON...]
//!
//! COMMON: --tls 1.2|1.3 (repeatable), --suite NAME (repeatable),
//!         --srp-user NAME --srp-password TEXT [--srp-group BITS],
//!         --group NAME (repeatable), --allow-mac-then-encrypt,
//!         --record-size-limit N|none, --delegated-credentials, --grease,
//!         --async (buffered Tokio), --unbuffered (unbuffered Tokio),
//!         --key-log (logs only in diagnostic builds with SSLKEYLOGFILE),
//!         --zstd-cert-compression (only when built with browntls/zstd),
//!         --key-update, --heartbeat,
//!         --tls12-psk-file FILE --tls12-psk-identity ID (see `tls12_psk.rs`),
//!         TLS 1.3 --external-psk-file FILE --external-psk-identity ID
//!         [--external-psk-import-context TEXT] (RFC 9258 importer only)
//!         [--external-psk-plain] (the PSK alone, without the RFC 9973
//!         certificate required otherwise)
//! CLIENT: --ticket-request NEW,RESUMPTION, --padding N
//!         --reference-id dns:NAME|ip:ADDR|uri:URI|srv:ID (repeatable)
//!         --revocation-full-chain
//! SERVER: --ocsp-staple FILE (repeatable, in chain order)
//! RFC 6066 §6 (TLS 1.2): client --trusted-ca-key TYPE:CA|pre_agreed,
//!         server --trusted-ca-chain CA,CERT,KEY (both repeatable; see
//!         `trusted_ca.rs`)
//! RFC 6961: --status-request-v2 (client and server)
//! RFC 8492 (TLS 1.2): --pwd-user NAME --pwd-password TEXT, server
//!         --pwd-salt HEX --pwd-protect-key FILE, client --pwd-protect-peer
//!         FILE (see `pwd.rs`)
//! RFC 6091 (TLS 1.2): --openpgp-cert FILE --openpgp-key FILE,
//!         --openpgp-peer FILE, --openpgp-send-fingerprint (see
//!         `openpgp.rs`)
//! RFC 4681/5878 (TLS 1.2): client --user-mapping-hint UPN,DOMAIN, server
//!         --accept-user-mapping, both --authz-provide FORMAT:VALUE and
//!         --authz-accept FORMAT (see `supplemental.rs`)
//! RFC 9261: --ea MODE [--ea-cert FILE --ea-key FILE] [--ea-scheme NAME]...
//!         [--ea-empty-context] (blocking client and server; see
//!         `exported_auth.rs`)
//! RFC 8844: --external-id-hash HEX|empty, --external-session-id TEXT,
//!         --peer-external-id-hash HEX|empty, --peer-external-session-id
//!         TEXT, --external-binding-required (see `external_binding.rs`)
//! RFC 7924 (TLS 1.2): client --cached-info-store, --cached-info-seed
//!         FILE, server --cached-info cert[,cert_req] (see `cached_info.rs`)
//! RFC 6066 §5 (TLS 1.2): client --certificate-url URL=PEM (repeatable),
//!         --certificate-url-pkipath URL=PEM[,PEM...], server
//!         --accept-certificate-url (see `certificate_url.rs`)
//! RFC 9963 (TLS 1.3): --rsa-pkcs1-legacy (client and server; see
//!         `rsa_pkcs1_legacy.rs`)
//! RFC 9162: client --ct-log IDFILE,SPKIFILE (repeatable), --ct-min-scts N,
//!         --ct-require-inclusion, server --transparency-info FILE (see
//!         `transparency.rs`)
//! ECH-SERVER: --ech-config FILE --ech-key FILE (shared mode), --ech-backend,
//!         --ech-trial-decryption, --ech-public-name-check
//! ECH-CLIENT: --ech-config-list FILE, --ech-grease, --ech-random-config-id,
//!         --ech-retry
//! ```
//!
//! Without `--tls`, `--suite` and `--group` a peer runs on the library
//! defaults: TLS 1.3 (DTLS 1.3) alone, the three TLS 1.3 AEAD suites and
//! X25519MLKEM768 alone. `--tls 1.2` opts into every certificate suite and
//! `COMPAT_KX_GROUPS` too, unless `--suite` or `--group` names a list.
//!
//! `quic-client` and `quic-server` run QUIC-TLS (RFC 9001) handshakes over a
//! test transport on TCP (see `quic_peer.rs`); they take `--alpn PROTO`
//! (repeatable), the ECH options and `--early-data` for 0-RTT.
//! `quic-client-facing` is the client-facing server of ECH split mode over
//! the same transport (see `quic_client_facing.rs`): `--backend` as for
//! `client-facing`, and its back-end servers are `quic-server
//! --ech-backend`.
//!
//! `dtls-client` and `dtls-server` use UDP with the same credentials and
//! `--tls` options: `1.2` selects DTLS 1.2, `1.3` selects DTLS 1.3, and
//! repeating both permits either. With no `--tls`, DTLS remains 1.3 only.
//! By default DTLS performs one full certificate handshake and a
//! request/reversed reply exchange, then checks both close alerts.
//! `--dtls-cid` opts into nonempty bidirectional connection IDs.
//! `--srtp PROFILE[,PROFILE...]` (blocking adapter) enables DTLS-SRTP and
//! reports the profile and SRTP keys (see `dtls_srtp.rs`).
//! `--dtls12-resumption session-id|ticket` with `--tls 1.2` performs a full
//! then a resumed exchange; use `--connections 2` or `--accept 2`.
//! `--dtls-rebind basic|enhanced` selects the Kubernetes rebind scenario,
//! with two exchanges on one CID/RRC association. `--post-handshake-auth`
//! makes the client offer post-handshake authentication and the server
//! request the client's certificate before its reply (`--tls 1.3` alone).
//! `--early-data` (`--tls 1.3` alone, `--connections 2` or `--accept 2`)
//! makes the client send its second request as 0-RTT data on a resumed
//! connection and the server accept it without the cookie exchange.
//! `--ech-config`/`--ech-key`, `--ech-config-list` and `--ech-grease` apply.
//! `--key-update` (DTLS 1.3, not with `--dtls-rebind`) makes the client
//! send a KeyUpdate before its request and the server one before its reply,
//! each at once through `refresh_traffic_keys`; the data that follows keeps
//! the old keys until the peer acknowledges it (RFC 9147 §8).
//!
//! `dtls-client-facing` and `dtls-backend-relay` run the authenticated,
//! multi-container DTLS ECH split test topology. The front takes
//! `--listen`, `--ech-config`, `--ech-key`, repeatable
//! `--backend INNER_NAME=RELAY_ADDR`, and `--tunnel-server-name`. It also
//! takes `--cert`/`--key` for the shared-mode public-name service. The
//! protected tunnel uses either `--tunnel-psk-file` plus
//! `--tunnel-psk-identity`, or `--tunnel-cert`/`--tunnel-key`/
//! `--tunnel-ca` for mutual certificates. The relay takes `--listen`, a
//! loopback `--connect` target, the same `--tunnel-server-name`, and either
//! the same PSK pair or `--tunnel-cert`/`--tunnel-key`/
//! `--tunnel-client-ca`. `--async` selects the Tokio adapters. These split
//! commands disable 0-RTT, resumption, and key logging; run the backend with
//! `dtls-server --ech-backend` and the client with `dtls-client`.
//!
//! `server --early-data` (with `--unbuffered`) issues tickets that allow
//! 0-RTT data and sends application data ahead of the client's Finished
//! (`send_half_rtt_data`). On a connection that accepted early data it reads
//! the request from the early data before the handshake completes and
//! answers it at once, as 0.5-RTT data; its `connection` event reports
//! `early_data` and `half_rtt` (the reply left while the handshake was
//! still in progress).
//!
//! `server --split` (with `--unbuffered`) splits each connection with the
//! unbuffered stream's `into_split`: the read half reads the request (with
//! `--early-data`, from the early data through its `early_data_reader`),
//! the write half sends the reply, and the halves are put back together to
//! close. Its `connection` event reports `"split":true`.
//!
//! `--key-update` (TLS 1.3) makes the client send a KeyUpdate after the
//! handshake and before its request, and the server one before its reply,
//! both asking the peer to update its keys too (RFC 9846 §4.7.3); the
//! request or reply that follows is protected by the new keys. Both report
//! `"key_update":true` once `refresh_traffic_keys` succeeded (not with
//! `server --early-data`).
//!
//! `--status-request-v2` turns on RFC 6961 (TLS 1.2): a server staples the
//! DER OCSP responses of `--ocsp-staple`, one per certificate of its chain,
//! as an `ocsp_multi` list, and a client asks for that list.
//! `--revocation-full-chain` gives the client a revocation policy covering
//! every certificate of the chain; its `connection` event reports the
//! result as `revocation` (`none` without a policy).
//! `--heartbeat` (blocking `client` and `server`) advertises RFC 6520
//! `peer_allowed_to_send`: each side answers the peer's requests and, when
//! the peer allows them, sends one request and waits for the response: the
//! client before its request, the server after reading the request and
//! before its reply (see `heartbeat.rs`).
//!
//! `--record-size-limit` sets the RFC 8449 limit to announce (`none`: no
//! extension); `--grease` sends RFC 8701 GREASE values (a client in its
//! ClientHello, a server in its TLS 1.3 CertificateRequest and
//! NewSessionTicket messages); `--ticket-request` sends the RFC 9149
//! extension; `--padding` pads the ClientHello to at least N bytes (RFC
//! 7685). TLS 1.3 authentication with ML-DSA keys
//! (`draft-ietf-tls-mldsa-06`) needs no option: the native provider's
//! defaults verify and offer the `mldsa44`, `mldsa65` and `mldsa87`
//! schemes and load ML-DSA private keys. `--async`
//! runs TLS connections through the buffered `browntls-tokio`
//! adapters and `--unbuffered` through its unbuffered adapters, both on a
//! single-threaded Tokio runtime. For DTLS, `--async` selects the Tokio
//! UDP client and server and reports `"io":"tokio-dtls"`. It cannot be
//! combined with `--dtls-rebind`.
//!
//! SRP (RFC 5054, TLS 1.2): `--srp-user` and `--srp-password` are a
//! client's credentials (`--ca` is then optional: a plain SRP server sends
//! no certificate), or a server's one user, whose verifier it computes at
//! start in the `--srp-group` group (2048 bits by default); a server
//! without `--cert` serves plain SRP only. `--suite` also names the SRP
//! suites, which are offered only when named. A server's `connection`
//! event reports the authenticated `srp_username` (`none` without SRP).
//! The password is a per-run test credential, given on the command line.
//!
//! Encrypted Client Hello (RFC 9849): `ech-keygen` writes an X25519 key for
//! every native HPKE suite with that KEM to `DIR/ech-config` (one
//! `ECHConfig`), `DIR/ech-config-list` (an `ECHConfigList`) and
//! `DIR/ech-key` (the raw private key). `--ech-config`/`--ech-key` make a
//! server decrypt itself (shared mode); `--ech-backend` makes it the
//! back-end server of split mode. `client-facing` is the client-facing
//! server of split mode: it decrypts each connection's ClientHello and
//! relays the connection to the back-end server named by the inner server
//! name, or completes the handshake itself (with the public name's
//! certificate and the retry configurations) when ECH is not accepted.
//! With `--async` or `--unbuffered` it runs over `browntls::tokio::ech_split`
//! instead: the relay is `Forward::relay`, and a local connection is
//! completed through the buffered or unbuffered Tokio streams.
//! `--sni-cert` adds a certificate for one server name, such as the public
//! name. For RFC 9934, `ech-keygen --ech-pem` writes `ech.pem` and
//! `ech-public.pem`. Shared and client-facing servers take repeatable
//! `--ech-pem FILE` decryption bundles and ordered `--ech-retry-pem FILE`
//! retry lists. Clients can use one public-only `--ech-pem FILE`.
//! A client with `--ech-config-list` offers ECH (`--ech-grease` sends
//! GREASE instead); with `--ech-retry` it retries once with the server's
//! retry configurations after a rejection.
//!
//! The server answers the first line of each connection with the line
//! reversed (as `openssl s_server -rev` does), then closes the connection
//! with `close_notify`. The client sends one line per connection and checks
//! the reply; with `--connections 2` the second connection may resume the
//! first session. Suite and group names are those of the browntls `Debug`
//! output (`TLS13_AES_128_GCM_SHA256`, `X25519MLKEM768`, `secp256r1`).
//!
//! Results are written to standard output as one JSON object per line, for
//! the harness to check: `listening`, `connection` (negotiated protocol
//! version, cipher suite, key exchange group, handshake kind, ECH status,
//! the server name a server saw, and the data exchanged), `client-facing`
//! (the client-facing server's decision), `relayed` (the bytes a Tokio
//! client-facing server relayed each way, or `reset` when a peer reset the
//! connection at its end), `ech-rejected` (a client's
//! rejection), `ech-required` (a server whose client refused the rejection,
//! as expected before a retry) and `error`. The exit status is non-zero
//! after any error.
//!
//! The peer depends on the `browntls` facade crate alone, as an application
//! does: the protocol through its root and the Tokio streams through
//! `browntls::tokio`.
//!
//! This is test tooling: it loads keys from files given on the command line
//! and has no hardening beyond the library defaults it configures.
//! The `--key-log` flag installs the diagnostic sink. The sink can emit
//! traffic secrets only in builds that enable the `key-log` feature.

mod async_io;
mod cached_info;
mod certificate_url;
mod client_facing;
mod client_facing_tokio;
mod dtls;
#[cfg(browntls_relay_starvation_probe)]
mod dtls_relay_starvation;
#[cfg(browntls_route_probe)]
mod dtls_route_probe_client;
mod dtls_split;
mod dtls_srtp;
mod early_data;
mod ech_options;
mod exported_auth;
mod external_binding;
mod heartbeat;
#[cfg(feature = "zstd")]
mod observed_zstd;
mod openpgp;
mod options;
mod output;
mod pwd;
mod quic_client_facing;
mod quic_multipath;
mod quic_peer;
mod quic_wire;
#[cfg(target_os = "linux")]
mod routed_half_rtt;
mod rsa_pkcs1_legacy;
mod supplemental;
mod svcb_client;
mod tls12_psk;
mod tls_client;
mod transparency;
mod trusted_ca;
mod unbuffered_io;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::{Duration, Instant};

use browntls::crypto::CryptoProvider;
use browntls::crypto::native::delegated_credential;
use browntls::ech::EchServerConfig;
use browntls::pki_types::pem::PemObject;
use browntls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use browntls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use browntls::sign::CertifiedKey;
use browntls::{ConnectionCommon, ServerConfig, ServerConnection, SideData, StreamOwned};

use client_facing::client_facing;
use options::{Options, certs, read_file, required, roots};
use output::{Value, emit, info, is_ech_required, negotiated, tls_error};

/// Time allowed for a single read or write on an established connection.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest line either side accepts.
const MAX_LINE: usize = 16 * 1024;

/// The `max_early_data_size` of `server --early-data`: room for a request
/// line.
const EARLY_DATA_ALLOWANCE: u32 = MAX_LINE as u32 + 2;

type Result<T, E = String> = std::result::Result<T, E>;

fn certified_key_with_credential(
    side: browntls::Side,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    provider: &CryptoProvider,
) -> Result<CertifiedKey> {
    let mut certified =
        CertifiedKey::from_der(chain, key, provider).map_err(|error| error.to_string())?;
    let cert = certified
        .end_entity_cert()
        .map_err(|error| error.to_string())?;
    let issued = delegated_credential::generate(
        side,
        cert,
        certified.key.as_ref(),
        &[browntls::SignatureScheme::ECDSA_NISTP256_SHA256],
        browntls::SignatureScheme::ECDSA_NISTP256_SHA256,
        24 * 60 * 60,
    )
    .map_err(|error| error.to_string())?;
    certified = match side {
        browntls::Side::Server => {
            certified.with_delegated_credential(issued.credential, issued.signing_key, provider)
        }
        browntls::Side::Client => certified.with_client_delegated_credential(
            issued.credential,
            issued.signing_key,
            provider,
        ),
    }
    .map_err(|error| error.to_string())?;
    Ok(certified)
}

fn configured_record_size_limit(options: &Options) -> Value {
    match options.record_size_limit {
        None => "default".into(),
        Some(None) => "none".into(),
        Some(Some(limit)) => limit.to_string().into(),
    }
}

fn zstd_compression_diagnostic(options: &Options) -> Option<(&'static str, Value)> {
    if !options.zstd_cert_compression {
        return None;
    }
    #[cfg(feature = "zstd")]
    {
        Some((
            "zstd_certificate_messages_received",
            Value::Num(observed_zstd::received()),
        ))
    }
    #[cfg(not(feature = "zstd"))]
    None
}

/// The `key_update` field of a connection that sent a KeyUpdate
/// (`--key-update`) before its application data.
fn key_update_field(options: &Options) -> Option<(&'static str, Value)> {
    options
        .key_update
        .then_some(("key_update", Value::Bool(true)))
}

/// `--key-update` on a blocking TLS stream: completes the handshake, then
/// queues a KeyUpdate that asks the peer to update its keys too (RFC 9846
/// §4.7.3). The next write sends it ahead of its data, which the new keys
/// protect.
fn key_update<C, S>(tls: &mut StreamOwned<C, TcpStream>) -> Result<()>
where
    C: DerefMut + Deref<Target = ConnectionCommon<S>>,
    S: SideData,
{
    if tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    if tls.conn.protocol_version() != Some(browntls::ProtocolVersion::TLSv1_3) {
        return Err("--key-update needs TLS 1.3".into());
    }
    tls.conn
        .refresh_traffic_keys()
        .map_err(|e| format!("key update: {e}"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((cmd, rest)) if cmd == "server" => Options::parse(rest, cmd).and_then(|o| server(&o)),
        Some((cmd, rest)) if cmd == "client" => {
            Options::parse(rest, cmd).and_then(|o| tls_client::client(&o))
        }
        Some((cmd, rest)) if cmd == "dtls-server" => {
            Options::parse(rest, cmd).and_then(|o| dtls::server(&o))
        }
        Some((cmd, rest)) if cmd == "dtls-client" => {
            Options::parse(rest, cmd).and_then(|o| dtls::client(&o))
        }
        Some((cmd, rest)) if cmd == "dtls-client-facing" => {
            Options::parse(rest, cmd).and_then(|o| dtls_split::client_facing(&o))
        }
        Some((cmd, rest)) if cmd == "dtls-backend-relay" => {
            Options::parse(rest, cmd).and_then(|o| dtls_split::backend_relay(&o))
        }
        #[cfg(browntls_route_probe)]
        Some((cmd, rest)) if cmd == "dtls-route-probe" => dtls_route_probe_client::run(rest),
        #[cfg(browntls_route_probe)]
        Some((cmd, rest)) if cmd == "dtls-route-probe-control" => {
            dtls_split::route_probe_control(rest)
        }
        #[cfg(browntls_relay_starvation_probe)]
        Some((cmd, rest)) if cmd == "dtls-relay-starvation-probe" => {
            dtls_relay_starvation::run(rest)
        }
        Some((cmd, rest)) if cmd == "svcb-client" => svcb_client::run(rest),
        Some((cmd, rest)) if cmd == "quic-route-probe" => quic_multipath::run(rest),
        Some((cmd, rest)) if cmd == "quic-server" => {
            Options::parse(rest, cmd).and_then(|o| quic_peer::server(&o))
        }
        Some((cmd, rest)) if cmd == "quic-client" => {
            Options::parse(rest, cmd).and_then(|o| quic_peer::client(&o))
        }
        Some((cmd, rest)) if cmd == "quic-client-facing" => {
            Options::parse(rest, cmd).and_then(|o| quic_client_facing::client_facing(&o))
        }
        Some((cmd, rest)) if cmd == "client-facing" => {
            Options::parse(rest, cmd).and_then(|o| client_facing(&o))
        }
        #[cfg(target_os = "linux")]
        Some((cmd, rest)) if cmd == "routed-half-rtt-server" => {
            Options::parse(rest, "server").and_then(|o| routed_half_rtt::server(&o, true))
        }
        #[cfg(target_os = "linux")]
        Some((cmd, rest)) if cmd == "routed-half-rtt-control-server" => {
            Options::parse(rest, "server").and_then(|o| routed_half_rtt::server(&o, false))
        }
        Some((cmd, rest)) if cmd == "openpgp-cert" => {
            Options::parse(rest, cmd).and_then(|o| openpgp::make_certificate(&o))
        }
        Some((cmd, rest)) if cmd == "ech-keygen" => {
            Options::parse(rest, cmd).and_then(|o| ech_options::keygen(&o))
        }
        Some((cmd, rest))
            if matches!(
                cmd.as_str(),
                "early-data-server"
                    | "early-data-client"
                    | "half-rtt-refresh-server"
                    | "half-rtt-refresh-client"
            ) =>
        {
            early_data::run(cmd, rest)
        }
        Some((cmd, rest)) if cmd == "info" && rest.is_empty() => {
            info();
            Ok(())
        }
        _ => {
            let usage = concat!(
                "usage: browntls-e2e info | ech-keygen | openpgp-cert | server | client-facing | client",
                " | dtls-server | dtls-client | dtls-client-facing | dtls-backend-relay",
                " | quic-server | quic-client | quic-client-facing | quic-route-probe",
                " | svcb-client",
                " | early-data-server | early-data-client",
                " | half-rtt-refresh-server | half-rtt-refresh-client"
            )
            .to_owned();
            #[cfg(target_os = "linux")]
            let usage = usage + " | routed-half-rtt-server | routed-half-rtt-control-server";
            Err(usage + " [OPTIONS]")
        }
    };
    if let Err(e) = result {
        emit(&[("event", "error".into()), ("message", e.into())]);
        std::process::exit(1);
    }
}

/// Picks the certificate for the ClientHello's server name, falling back to
/// the default one.
#[derive(Debug)]
struct SniResolver {
    default: Arc<CertifiedKey>,
    by_name: Vec<(String, Arc<CertifiedKey>)>,
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = client_hello.server_name();
        Some(
            self.by_name
                .iter()
                .find(|(n, _)| Some(n.as_str()) == name)
                .map_or_else(|| self.default.clone(), |(_, k)| k.clone()),
        )
    }
}

// ---------------------------------------------------------------- transport

fn set_timeouts(sock: &TcpStream) -> Result<()> {
    sock.set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| sock.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(|e| format!("socket timeouts: {e}"))
}

/// Reads one line, without its line ending.
fn read_line(r: &mut impl Read) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() >= MAX_LINE => return Err("line too long".into()),
            Ok(_) => line.push(byte[0]),
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| "line is not UTF-8".into())
}

/// Sends `close_notify`, half-closes the socket and drains what the peer
/// still sends, so that closing does not reset a connection whose last
/// records the peer has not read yet.
fn close<C, S>(tls: &mut StreamOwned<C, TcpStream>)
where
    C: DerefMut + Deref<Target = ConnectionCommon<S>>,
    S: SideData,
{
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let _ = tls.sock.shutdown(Shutdown::Write);
    let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut sink = [0u8; 4096];
    while matches!(tls.sock.read(&mut sink), Ok(n) if n > 0) {}
}

// ------------------------------------------------------------------- server

/// The server configuration of `--cert`/`--key` (and `--sni-cert`), with
/// the common options and the ECH keys of `ech`.
fn server_config(o: &Options, ech: Option<Arc<EchServerConfig>>) -> Result<Arc<ServerConfig>> {
    let srp = o.srp_server()?;
    let pwd = pwd::server(o)?;
    let chain = o.chain()?;
    let provider = o.provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(o.versions())
        .map_err(|e| e.to_string())?;
    let builder = match &o.client_ca {
        Some(ca) if o.rsa_pkcs1_legacy => {
            builder.with_client_cert_verifier(rsa_pkcs1_legacy::verifier(o, ca)?)
        }
        Some(ca) => builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider.clone())
                .build()
                .map_err(|e| e.to_string())?,
        ),
        None => builder.with_no_client_auth(),
    };
    if chain.is_none() && o.tls12_psk_file.is_none() {
        // TLS-PWD without a certificate (RFC 8492 §2).
        if let Some(pwd) = pwd {
            if srp.is_some() {
                return Err("SRP and TLS-PWD need a certificate to share a server".into());
            }
            let mut config = builder.with_pwd_only(pwd);
            config.allow_mac_then_encrypt = o.allow_mac_then_encrypt;
            return Ok(Arc::new(config));
        }
        // SRP without a certificate (RFC 5054 §2.7).
        let srp = srp.ok_or("--cert and --key are required")?;
        let mut config = builder.with_srp_only(srp);
        config.allow_mac_then_encrypt = o.allow_mac_then_encrypt;
        return Ok(Arc::new(config));
    }
    let mut config = if let Some(psks) = tls12_psk::psk_only(o, chain.is_none())? {
        builder.with_tls12_psks_only(psks)
    } else if !o.trusted_ca_chains.is_empty() {
        if !o.sni_certs.is_empty() || o.delegated_credentials || !o.ocsp_staples.is_empty() {
            return Err("--trusted-ca-chain cannot be combined with --sni-cert, \
                 --delegated-credentials or OCSP staples"
                .into());
        }
        let (chain, key) = chain.ok_or("--cert and --key are required")?;
        let fallback = CertifiedKey::from_der(chain, key, &provider).map_err(|e| e.to_string())?;
        let resolver = trusted_ca::resolver(o, Arc::new(fallback))?
            .ok_or("--trusted-ca-chain without chains")?;
        builder.with_cert_resolver(resolver)
    } else if o.sni_certs.is_empty() {
        let (chain, key) = chain.ok_or("--cert and --key are required")?;
        if o.delegated_credentials {
            let certified =
                certified_key_with_credential(browntls::Side::Server, chain, key, &provider)?;
            builder.with_cert_resolver(Arc::new(browntls::sign::SingleCertAndKey::from(certified)))
        } else if !o.ocsp_staples.is_empty() || o.transparency_info.is_some() {
            let certified = o.stapled_key(chain, key, &provider)?;
            builder.with_cert_resolver(Arc::new(browntls::sign::SingleCertAndKey::from(certified)))
        } else {
            builder
                .with_single_cert(chain, key)
                .map_err(|e| e.to_string())?
        }
    } else {
        let certified = |chain, key: PrivateKeyDer<'static>| {
            let certified = if o.delegated_credentials {
                certified_key_with_credential(browntls::Side::Server, chain, key, &provider)?
            } else {
                CertifiedKey::from_der(chain, key, &provider).map_err(|e| e.to_string())?
            };
            Ok::<Arc<CertifiedKey>, String>(Arc::new(certified))
        };
        let (chain, key) = chain.ok_or("--cert and --key are required")?;
        let mut by_name = Vec::new();
        for (name, cert, key) in &o.sni_certs {
            let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e:?}"))?;
            by_name.push((name.clone(), certified(certs(cert)?, key)?));
        }
        builder.with_cert_resolver(Arc::new(SniResolver {
            default: certified(chain, key)?,
            by_name,
        }))
    };
    config.allow_mac_then_encrypt = o.allow_mac_then_encrypt;
    config.srp = srp;
    config.pwd = pwd;
    if let Some(limit) = o.record_size_limit {
        config.record_size_limit = limit;
    }
    config.enable_grease = o.grease;
    config.enable_delegated_credentials = o.delegated_credentials;
    config.enable_status_request_v2 = o.status_request_v2;
    config.heartbeat = heartbeat::mode(o);
    if o.key_log {
        config.key_log = Arc::new(browntls::KeyLogFile::new());
    }
    if o.zstd_cert_compression {
        #[cfg(feature = "zstd")]
        {
            config.cert_compressors = vec![&browntls::compress::ZSTD];
            config.cert_decompressors = vec![&observed_zstd::OBSERVED_ZSTD];
        }
    }
    if let Some(psk) = o.external_psk()? {
        config.external_psks = Some(Arc::new(vec![psk]));
        config.cert_with_extern_psk = !o.external_psk_plain;
        config.require_cert_with_extern_psk = !o.external_psk_plain;
        config.require_external_psk = true;
    }
    tls12_psk::server(o, &mut config)?;
    supplemental::server(o, &mut config)?;
    openpgp::server(o, &mut config)?;
    external_binding::server(o, &mut config)?;
    cached_info::server(o, &mut config)?;
    certificate_url::server(o, &mut config);
    if o.early_data {
        config.max_early_data_size = EARLY_DATA_ALLOWANCE;
        config.send_half_rtt_data = true;
    }
    config.ech = ech;
    config.ech_backend = o.ech_backend;
    Ok(Arc::new(config))
}

fn listen(o: &Options) -> Result<TcpListener> {
    let listen = required(o.listen.as_ref(), "--listen")?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    emit(&[
        ("event", "listening".into()),
        ("addr", addr.to_string().into()),
    ]);
    Ok(listener)
}

fn server(o: &Options) -> Result<()> {
    let config = server_config(o, o.ech_server()?)?;
    if o.async_io && o.unbuffered_io {
        return Err("--async and --unbuffered are mutually exclusive".into());
    }
    if o.early_data && !o.unbuffered_io {
        return Err("server --early-data needs --unbuffered".into());
    }
    if o.split_io && !o.unbuffered_io {
        return Err("server --split needs --unbuffered".into());
    }
    if o.early_data && o.key_update {
        return Err("server --early-data and --key-update are separate cases".into());
    }
    if o.heartbeat && (o.async_io || o.unbuffered_io) {
        return Err("--heartbeat needs the blocking streams".into());
    }
    if o.unbuffered_io {
        return unbuffered_io::server(o, config);
    }
    if o.async_io {
        return async_io::server(o, config);
    }
    let listener = listen(o)?;
    let mut failed = None;
    for index in 0..o.accept {
        let (sock, peer) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let result = set_timeouts(&sock).and_then(|()| {
            let conn = ServerConnection::new(config.clone()).map_err(|e| e.to_string())?;
            serve(StreamOwned::new(conn, sock), index, o)
        });
        if let Err(e) = result {
            emit(&[
                ("event", "error".into()),
                ("index", Value::Num(index)),
                ("peer", peer.to_string().into()),
                ("message", e.clone().into()),
            ]);
            failed = Some(e);
        }
    }
    failed.map_or(Ok(()), |e| {
        Err(format!("at least one connection failed: {e}"))
    })
}

/// Answers one line on `tls`. A client refusing our ECH rejection
/// (`ech_required`) is reported as such, not as an error.
fn serve(
    mut tls: StreamOwned<ServerConnection, TcpStream>,
    index: usize,
    o: &Options,
) -> Result<()> {
    #[cfg(feature = "zstd")]
    observed_zstd::reset();
    let certificate_url = certificate_url::complete_handshake(o, &mut tls)?;
    let exported_authenticator = exported_auth::server(o, &mut tls)?;
    let line = match read_line(&mut tls) {
        Ok(line) => line,
        Err(e) => {
            return match tls_error(&mut tls.conn) {
                Some(err) if is_ech_required(&err) => {
                    emit(&[
                        ("event", "ech-required".into()),
                        ("role", "server".into()),
                        ("index", Value::Num(index)),
                        ("ech", format!("{:?}", tls.conn.ech_status()).into()),
                    ]);
                    Ok(())
                }
                Some(err) => Err(format!("{e}: {err}")),
                None => Err(e),
            };
        }
    };
    // After the request: `gnutls-cli` answers a request only while it
    // waits for data, and then reads nothing from its input until data
    // comes.
    let heartbeat = heartbeat::exchange(o, &mut tls)?;
    if o.key_update {
        key_update(&mut tls)?;
    }
    let reply: String = line.chars().rev().collect();
    tls.write_all(format!("{reply}\n").as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    tls.flush().map_err(|e| format!("write: {e}"))?;
    let mut fields = vec![
        ("event", "connection".into()),
        ("role", "server".into()),
        ("index", Value::Num(index)),
    ];
    fields.extend(negotiated(&tls.conn));
    if let Some(field) = zstd_compression_diagnostic(o) {
        fields.push(field);
    }
    fields.extend(key_update_field(o));
    fields.extend(heartbeat);
    fields.push(("ech", format!("{:?}", tls.conn.ech_status()).into()));
    fields.push((
        "delegated_credential",
        Value::Bool(tls.conn.client_delegated_credential().is_some()),
    ));
    fields.push((
        "record_size_limit_configured",
        configured_record_size_limit(o),
    ));
    fields.push((
        "server_name",
        tls.conn.server_name().unwrap_or("none").to_owned().into(),
    ));
    fields.push((
        "srp_username",
        tls.conn.srp_username().unwrap_or("none").to_owned().into(),
    ));
    fields.push((
        "pwd_username",
        tls.conn.pwd_username().unwrap_or("none").to_owned().into(),
    ));
    fields.extend(supplemental::server_fields(o, &tls.conn));
    fields.extend(openpgp::fields(o, &tls.conn));
    fields.extend(exported_authenticator);
    fields.extend(external_binding::fields(o, &tls.conn));
    fields.extend(cached_info::fields(o, &tls.conn));
    fields.extend(certificate_url::fields(o, certificate_url));
    fields.extend(rsa_pkcs1_legacy::fields(o));
    fields.push(("received", line.into()));
    fields.push(("sent", reply.into()));
    emit(&fields);
    close(&mut tls);
    Ok(())
}

fn service_identity(references: &[String]) -> Result<Option<browntls::ServiceIdentity>> {
    use browntls::{ReferenceIdentifier as RefId, SrvId, UriId};
    if references.is_empty() {
        return Ok(None);
    }
    let mut parsed = Vec::with_capacity(references.len());
    for reference in references {
        let (kind, value) = reference
            .split_once(':')
            .ok_or_else(|| format!("invalid --reference-id {reference:?}; expected TYPE:VALUE"))?;
        parsed.push(match kind {
            "dns" => RefId::Dns(
                browntls::pki_types::DnsName::try_from(value.to_owned())
                    .map_err(|e| format!("invalid DNS reference {value:?}: {e}"))?,
            ),
            "ip" => RefId::Ip(
                browntls::pki_types::IpAddr::try_from(value)
                    .map_err(|e| format!("invalid IP reference {value:?}: {e:?}"))?,
            ),
            "uri" => RefId::Uri(
                UriId::try_from(value)
                    .map_err(|e| format!("invalid URI reference {value:?}: {e}"))?,
            ),
            "srv" => RefId::Srv(
                SrvId::try_from(value)
                    .map_err(|e| format!("invalid SRV reference {value:?}: {e}"))?,
            ),
            _ => return Err(format!("unknown --reference-id type {kind:?}")),
        });
    }
    browntls::ServiceIdentity::new(parsed)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Connects to `addr`, retrying while the server is starting up.
fn connect_with_retry(addr: &str, wait: Duration) -> Result<TcpStream> {
    let deadline = Instant::now() + wait;
    loop {
        match TcpStream::connect(addr) {
            Ok(sock) => return Ok(sock),
            Err(e) if Instant::now() >= deadline => return Err(format!("connect {addr}: {e}")),
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}
