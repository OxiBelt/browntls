//! Accepting DTLS 1.3 clients without keeping state for unverified
//! addresses (RFC 9147 §5.1).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::MAX_HELLO_VERIFY_REQUESTS;
use super::connection::ServerConnection;
use super::state::Settings;
use super::wire::{self, HandshakeHeader, Header};
use crate::enums::{AlertDescription, ContentType, HandshakeType};
use crate::error::Error;
use crate::msgs::codec::Reader;
use crate::msgs::enums::{AlertLevel, ExtensionType};
use crate::sync::Arc;

/// Answers the datagrams of clients a server has no connection for.
///
/// A ClientHello without a cookie gets a HelloRetryRequest carrying one,
/// bound to the client's address, and nothing is kept: a spoofed source
/// address costs the server one small datagram and no memory. Only a
/// ClientHello that comes back with the cookie (`message_seq` 1, RFC 9147
/// §5.2) gets a [`ServerConnection`]. One that comes back with a cookie
/// that is not valid for its address is answered, still statelessly, by
/// one datagram no larger than its own: a DTLS 1.3 client gets a fatal
/// `illegal_parameter` alert ([`Accepted::Rejected`], RFC 9147 §5.1), a
/// DTLS 1.2 client a fresh HelloVerifyRequest ([`Accepted::Retry`], RFC
/// 6347 §4.2.1).
///
/// The cookie is checked before anything is kept, also for a second
/// ClientHello split over several datagrams: its first fragment, which
/// must hold the cookie, must arrive first. Clients that complete no
/// handshake still cost a connection each: bound how many a server keeps,
/// and drop those that make no progress.
///
/// The exception is a first ClientHello whose Encrypted Client Hello offer
/// the configuration accepts ([`Accepted::EchRetry`]): the second
/// ClientHello can only be decrypted with the HPKE context of the first
/// (RFC 9849 §7.1), so the connection that sent the HelloRetryRequest is
/// kept before the address is verified. A rejected offer, or a GREASE one,
/// keeps nothing.
///
/// Another is a first ClientHello answered without the cookie exchange
/// under [`Settings::with_early_data_without_cookie`]: 0-RTT with a
/// single-use ticket issued to this very address (RFC 9147 §5.1). Its
/// connection is returned as [`Accepted::Connection`] before the address is
/// validated; the ticket, taken from the session cache, bounds such
/// connections to one per ticket, and until the client's handshake keys
/// validate the address the connection sends at most three times what it
/// received.
///
/// A server that keeps an association with an address hands a ClientHello
/// from that address to [`Self::accept_restart`] instead: a client
/// restarted on the same address and port (RFC 9147 §5.11, RFC 6347
/// §4.2.8), which goes through the cookie exchange also with early data;
/// [`Self::client_hello_random`] tells the ClientHellos of two clients on
/// one address apart.
pub struct Acceptor {
    config: Arc<crate::ServerConfig>,
    settings: Settings,
    /// `settings` without the cookie exchange skip for 0-RTT.
    restart: Settings,
}

/// What [`Acceptor::accept`] made of a datagram.
#[derive(Debug)]
#[non_exhaustive]
pub enum Accepted {
    /// Nothing that starts a handshake: drop the datagram.
    Ignored,
    /// A first ClientHello, answered by the HelloRetryRequest datagram in
    /// `out` (a HelloVerifyRequest for DTLS 1.2); nothing was kept. Also a
    /// DTLS 1.2 ClientHello whose cookie is not valid for this address,
    /// answered by a fresh HelloVerifyRequest (RFC 6347 §4.2.1).
    Retry,
    /// A ClientHello that answers our HelloRetryRequest: its connection,
    /// which has processed the datagram. Keep it for this address.
    ///
    /// With [`Settings::with_early_data_without_cookie`], also a first
    /// ClientHello answered without the cookie exchange
    /// ([`ServerConnection::skipped_cookie_exchange`]): nothing was written
    /// to `out`, and its first flight is to be sent through the connection
    /// as usual. Its address is not validated yet: its sending is limited
    /// (RFC 9147 §5.1). Early data that shares the ClientHello's datagram
    /// is kept for [`ServerConnection::take_acceptor_early_data`] (browntls
    /// clients send it in datagrams of its own).
    Connection(Box<ServerConnection>),
    /// A first ClientHello whose Encrypted Client Hello offer was accepted,
    /// answered by the HelloRetryRequest datagram in `out`: its connection,
    /// which holds the HPKE context the second ClientHello needs (RFC 9849
    /// §7.1) and checks its cookie. Also a back-end server's first inner
    /// ClientHello of ECH split mode
    /// ([`ServerConfig::ech_backend`](crate::ServerConfig::ech_backend)),
    /// whose HelloRetryRequest confirms acceptance and keeps a random
    /// cookie, which validates the client's address for the client-facing
    /// server. Give it this address's next datagrams.
    /// The address is not verified yet: keep few of these, apart from
    /// verified connections, and drop them soon. With a key log, each
    /// accepted first ClientHello handed to `accept`, a retransmitted or
    /// replayed one included, logs its `ECH_SECRET` and `ECH_CONFIG`
    /// (RFC 9850 §2.3) again.
    EchRetry(Box<ServerConnection>),
    /// A ClientHello refused with a fatal alert, the unprotected datagram
    /// in `out`; nothing was kept. Send it as a [`Self::Retry`] answer.
    ///
    /// A second DTLS 1.3 ClientHello whose cookie is not valid for this
    /// address (forged, expired, sealed under a retired key, or issued to
    /// another address) gets `illegal_parameter` (RFC 9147 §5.1): the
    /// client's handshake fails with that alert, and the application may
    /// start a new one, which begins without a cookie. A second
    /// ClientHello whose cookie is valid but which then fails (for example
    /// because the configuration changed since the cookie was issued) gets
    /// the alert of that failure. The datagram is no larger than the one
    /// received.
    Rejected,
}

impl Acceptor {
    /// An acceptor for servers with `config`, which must set
    /// `hello_retry_cookies`, allow TLS 1.3 and contain a cipher suite
    /// usable with DTLS 1.3. To choose the configuration from each
    /// ClientHello, give [`Self::new_with_settings`] a resolver
    /// ([`Settings::with_config_resolver`]).
    pub fn new(config: Arc<crate::ServerConfig>) -> Result<Self, Error> {
        Self::new_with_versions(config, super::Versions::default())
    }

    /// Validates clients under an explicit DTLS version policy.
    pub fn new_with_versions(
        config: Arc<crate::ServerConfig>,
        versions: super::Versions,
    ) -> Result<Self, Error> {
        Self::new_with_settings(config, Settings::default().with_versions(versions))
    }

    /// Validates clients using the selected DTLS version and CID settings.
    pub fn new_with_settings(
        config: Arc<crate::ServerConfig>,
        settings: Settings,
    ) -> Result<Self, Error> {
        ServerConnection::new_with_settings(config.clone(), &[], settings.clone())?;
        let mut restart = settings.clone();
        restart.early_data_without_cookie = false;
        Ok(Self {
            config,
            settings,
            restart,
        })
    }

    /// Issues the connection IDs of the connections made from now on under
    /// `key` ([`Settings::with_connection_id_routing`]): for changing
    /// routing keys while serving ([rotation]). Connections made before
    /// keep issuing under the key they began with.
    ///
    /// # Errors
    ///
    /// [`Error::General`] when this acceptor's settings have no connection
    /// IDs of [`ConnectionIdRoutingKey::CID_LEN`] bytes; nothing changes
    /// then.
    ///
    /// [rotation]: super::ConnectionIdRoutingKey#rotation
    /// [`ConnectionIdRoutingKey::CID_LEN`]: super::ConnectionIdRoutingKey::CID_LEN
    pub fn set_connection_id_routing(
        &mut self,
        key: super::ConnectionIdRoutingKey,
    ) -> Result<(), Error> {
        let settings = self
            .settings
            .clone()
            .with_connection_id_routing(key.clone());
        ServerConnection::new_with_settings(self.config.clone(), &[], settings.clone())?;
        self.settings = settings;
        self.restart.cid_routing = Some(key);
        Ok(())
    }

    /// The configuration of the connections this acceptor makes, or with a
    /// resolver the default one.
    pub(crate) fn config(&self) -> &Arc<crate::ServerConfig> {
        &self.config
    }

    /// Whether `datagram` starts with an unprotected epoch-0 record that
    /// holds a ClientHello fragment, as the datagram of a client starting
    /// a handshake does. Nothing is authenticated: it may be forged.
    pub fn is_client_hello(datagram: &[u8]) -> bool {
        first_client_hello(datagram).is_some()
    }

    /// The `random` of the ClientHello whose first fragment starts
    /// `datagram`, as [`Self::is_client_hello`] finds one. A client keeps
    /// it for the ClientHello that answers a HelloRetryRequest or
    /// HelloVerifyRequest (RFC 9846 §4.1.2, RFC 6347 §4.2.1) and for
    /// retransmissions, so it tells another client's ClientHello from the
    /// same address apart. Nothing is authenticated.
    pub fn client_hello_random(datagram: &[u8]) -> Option<[u8; 32]> {
        let (header, fragment, _) = first_client_hello(datagram)?;
        if header.fragment_offset != 0 {
            return None;
        }
        // legacy_version, then random.
        fragment.get(2..34)?.try_into().ok()
    }

    /// Like [`Self::accept`], for a ClientHello from the address of an
    /// association the server keeps, such as a client restarted on the same
    /// address and port (RFC 9147 §5.11, RFC 6347 §4.2.8). The cookie exchange
    /// is never skipped, also not for 0-RTT under
    /// [`Settings::with_early_data_without_cookie`]: until a ClientHello
    /// returns a valid cookie, which proves that the client receives at that
    /// address, nothing is kept, except for an accepted Encrypted Client Hello
    /// offer ([`Accepted::EchRetry`]), whose connection is unverified state as
    /// from [`Self::accept`]. Keep the existing association until the new
    /// connection completes its handshake, then abandon it: a ClientHello
    /// forged with the address must not end it. Keep unverified connections
    /// under the same bound as other ECH retries, and let a verified one take
    /// the place of an unverified one. The new connection ignores unprotected
    /// (epoch 0) alerts, which anyone who knows the address could forge: it
    /// ends only on a protected alert, an error, or a timeout. The cost: a real
    /// client's unprotected failure alert (DTLS 1.3 before handshake keys, DTLS
    /// 1.2 before ChangeCipherSpec) is ignored too, so its connection stays
    /// until the handshake timeout, or the ECH retry timeout while unverified;
    /// servers keep one verified connection per association, and the unverified
    /// ones under their bounds. The setting stays with a connection that
    /// carries on after the association ends, which is harmless.
    pub fn accept_restart(
        &self,
        datagram: &mut [u8],
        peer_address: &[u8],
        out: &mut Vec<u8>,
        now: Duration,
    ) -> Result<Accepted, Error> {
        self.accept_with(true, datagram, peer_address, out, now)
    }

    fn valid_v12_cookie(&self, cookie: &[u8], address: &[u8]) -> bool {
        #[cfg(feature = "tls12")]
        {
            self.settings
                .versions
                .allows(crate::ProtocolVersion::TLSv1_2)
                && crate::server::cookie::dtls12_cookie_is_valid(&self.config, cookie, address)
        }
        #[cfg(not(feature = "tls12"))]
        {
            let _ = (cookie, address);
            false
        }
    }

    /// Whether `cookie`, in a ClientHello with `message_seq`, is one of
    /// ours for `peer_address`: a HelloRetryRequest cookie in the second
    /// ClientHello, or a HelloVerifyRequest cookie in the ClientHello that
    /// answers one of up to [`MAX_HELLO_VERIFY_REQUESTS`] HelloVerifyRequests
    /// (RFC 6347 §4.2.1). Each counts only in its own field: the connection
    /// would not take it from the other one, and a DTLS 1.2 connection would
    /// then answer with a HelloVerifyRequest and be kept for a ClientHello
    /// that need not resemble this one.
    fn valid_cookie(&self, cookie: Cookie<'_>, message_seq: u16, peer_address: &[u8]) -> bool {
        match cookie {
            Cookie::Extension(bytes) => {
                message_seq == 1
                    && crate::server::cookie::dtls_cookie_is_valid(
                        &self.config,
                        bytes,
                        peer_address,
                    )
            }
            Cookie::Legacy(bytes) => {
                message_seq <= MAX_HELLO_VERIFY_REQUESTS
                    && self.valid_v12_cookie(bytes, peer_address)
            }
        }
    }

    /// Answers a ClientHello whose cookie is not valid for this address
    /// (forged, expired, sealed under a key since retired, or issued to
    /// another address), still without keeping anything, with one datagram
    /// no larger than the `received` bytes:
    ///
    /// - a HelloVerifyRequest cookie (or any cookie on a DTLS 1.2-only
    ///   endpoint) gets a fresh HelloVerifyRequest, as a ClientHello
    ///   without a cookie would (RFC 6347 §4.2.1: "SHOULD treat it the same
    ///   as a ClientHello with no cookie", which recovers from a cookie
    ///   key change). It mirrors the ClientHello's `message_seq`, which
    ///   the client expects next.
    /// - a HelloRetryRequest cookie in a second ClientHello gets an
    ///   unprotected fatal `illegal_parameter` alert (RFC 9147 §5.1, also
    ///   §5.3 for a `legacy_cookie` on a DTLS 1.3-only endpoint). A second
    ///   HelloRetryRequest is no answer: the client must abort on one
    ///   (RFC 9846 §4.1.4). The alert fails the client's handshake; a new
    ///   one, if the application starts it, begins without a cookie. An
    ///   expired cookie is an invalid one.
    ///
    /// Anything else (a ClientHello no browntls or RFC client sends) is
    /// ignored.
    fn refuse(
        &self,
        cookie: Cookie<'_>,
        message_seq: u16,
        record_seq: u64,
        received: usize,
        peer_address: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<Accepted, Error> {
        let versions = self.settings.versions;
        let legacy = matches!(cookie, Cookie::Legacy(_));
        let rechallenge = (legacy || !versions.allows(crate::ProtocolVersion::TLSv1_3))
            && versions.allows(crate::ProtocolVersion::TLSv1_2)
            && message_seq <= MAX_HELLO_VERIFY_REQUESTS;
        let (typ, body, accepted) = if rechallenge {
            #[cfg(feature = "tls12")]
            {
                let encoded =
                    crate::server::cookie::dtls12_hello_verify_request(&self.config, peer_address)?;
                let body = super::v12::canonical(&encoded, message_seq);
                (ContentType::Handshake, body, Accepted::Retry)
            }
            #[cfg(not(feature = "tls12"))]
            {
                let _ = peer_address;
                return Ok(Accepted::Ignored);
            }
        } else if message_seq == 1 && versions.allows(crate::ProtocolVersion::TLSv1_3) {
            let alert = alloc::vec![
                u8::from(AlertLevel::Fatal),
                u8::from(AlertDescription::IllegalParameter),
            ];
            (ContentType::Alert, alert, Accepted::Rejected)
        } else {
            return Ok(Accepted::Ignored);
        };
        if wire::PLAINTEXT_HEADER_LEN + body.len() > received {
            return Ok(Accepted::Ignored);
        }
        wire::put_plaintext_header(
            out,
            typ,
            crate::ProtocolVersion::DTLSv1_2,
            0,
            record_seq,
            body.len() as u16,
        );
        out.extend_from_slice(&body);
        Ok(accepted)
    }

    /// Handles `datagram` from `peer_address`, for which the server has no
    /// connection. A reply to send back (a HelloRetryRequest or
    /// HelloVerifyRequest, or an alert) is appended to `out`.
    ///
    /// # Errors
    ///
    /// Only a failure of the server's own, never of the client's, such as a
    /// configuration from the resolver ([`Settings::with_config_resolver`])
    /// that cannot answer a first ClientHello. Nothing is kept or to be sent
    /// then.
    pub fn accept(
        &self,
        datagram: &mut [u8],
        peer_address: &[u8],
        out: &mut Vec<u8>,
        now: Duration,
    ) -> Result<Accepted, Error> {
        self.accept_with(false, datagram, peer_address, out, now)
    }

    /// Whether a first ClientHello split over datagrams goes unanswered:
    /// only a DTLS 1.2 HelloVerifyRequest needs no more than its start.
    fn needs_whole_hello(&self) -> bool {
        self.settings
            .versions
            .allows(crate::ProtocolVersion::TLSv1_3)
    }

    fn accept_with(
        &self,
        restart: bool,
        datagram: &mut [u8],
        peer_address: &[u8],
        out: &mut Vec<u8>,
        now: Duration,
    ) -> Result<Accepted, Error> {
        let Some((header, fragment, record_seq)) = first_client_hello(datagram) else {
            return Ok(Accepted::Ignored);
        };
        #[cfg(feature = "tls12")]
        if !self.needs_whole_hello()
            && header.message_seq == 0
            && header.fragment_offset == 0
            && header.fragment_length < header.length
            && header.length <= crate::msgs::handshake::MAX_HANDSHAKE_SIZE
            && fragment.len() >= 34
        {
            // The address-only cookie needs no transcript. Challenge a
            // fragmented first hello without keeping pre-cookie state.
            let encoded =
                crate::server::cookie::dtls12_hello_verify_request(&self.config, peer_address)?;
            let challenge = super::v12::canonical(&encoded, 0);
            if wire::PLAINTEXT_HEADER_LEN + challenge.len() <= datagram.len() {
                wire::put_plaintext_header(
                    out,
                    ContentType::Handshake,
                    crate::ProtocolVersion::DTLSv1_2,
                    0,
                    record_seq,
                    challenge.len() as u16,
                );
                out.extend_from_slice(&challenge);
                return Ok(Accepted::Retry);
            }
            return Ok(Accepted::Ignored);
        }
        let retried = match header.message_seq {
            0 => false,
            // Nothing is kept for a later ClientHello unless it starts
            // with a valid cookie for this address.
            seq => match cookie_of(&header, fragment) {
                Some(cookie) if self.valid_cookie(cookie, seq, peer_address) => true,
                Some(cookie) => {
                    return self.refuse(cookie, seq, record_seq, datagram.len(), peer_address, out);
                }
                None => return Ok(Accepted::Ignored),
            },
        };
        let settings = if restart {
            &self.restart
        } else {
            &self.settings
        };
        let mut conn = ServerConnection::new_with_settings(
            self.config.clone(),
            peer_address,
            settings.clone(),
        )?;
        conn.inner.dtls_mut().needs_whole_hello = self.needs_whole_hello();
        if restart {
            // An off-path attacker who knows the address could end the
            // restart with one forged plaintext alert. The existing
            // association keeps working, so the replacement only times out.
            conn.inner.dtls_mut().ignore_unprotected_alerts = true;
        }
        if retried {
            conn.continue_after_stateless_retry(header.message_seq);
        }
        let received = match conn.read_datagram(datagram, now) {
            Ok(received) => received,
            // The cookie verified the address: the client learns why its
            // ClientHello failed (RFC 9147 §5.1: a cookie that no longer
            // matches the configuration is illegal_parameter), from one
            // alert datagram.
            Err(_) if retried => {
                let start = out.len();
                if conn.write_datagram(out, now).unwrap_or(false)
                    && out.len() - start <= datagram.len()
                {
                    return Ok(Accepted::Rejected);
                }
                out.truncate(start);
                return Ok(Accepted::Ignored);
            }
            // Our own fault, not the client's: the resolver's configuration
            // cannot serve anyone, which the caller should hear of.
            Err(err) if conn.resolved_config_refused() => return Err(err),
            // A broken first ClientHello, or one the configuration resolver
            // refused, fails the connection; its alert is not worth sending
            // to an address nobody verified.
            Err(_) => return Ok(Accepted::Ignored),
        };
        // 0-RTT data after the ClientHello in its datagram: kept for
        // `ServerConnection::take_acceptor_early_data`.
        conn.inner
            .dtls_mut()
            .hold_early_data(datagram, received.early_data());
        if retried {
            return Ok(Accepted::Connection(Box::new(conn)));
        }
        if !conn.answered_with_retry() {
            if conn.skipped_cookie_exchange() {
                // RFC 9147 §5.1: 0-RTT with an address-bound ticket.
                return Ok(Accepted::Connection(Box::new(conn)));
            }
            // Part of a first ClientHello, or a cookie exchange turned off
            // in a configuration it cannot be (`new` requires cookies).
            return Ok(Accepted::Ignored);
        }
        conn.write_datagram(out, now)?;
        if conn.retry_keeps_state() {
            return Ok(Accepted::EchRetry(Box::new(conn)));
        }
        Ok(Accepted::Retry)
    }
}

/// The ClientHello fragment that starts `datagram`, if it starts with an
/// unprotected handshake record holding one.
pub(super) fn first_client_hello(datagram: &[u8]) -> Option<(HandshakeHeader, &[u8], u64)> {
    let record = wire::parse_record(datagram, 0)?;
    if record.body.len() > crate::msgs::message::MAX_PLAINTEXT_LEN {
        return None;
    }
    let Header::Plaintext {
        typ: ContentType::Handshake,
        epoch: 0,
        seq,
        ..
    } = record.header
    else {
        return None;
    };
    let (header, fragment, _) = HandshakeHeader::read(datagram.get(record.body)?)?;
    (header.typ == u8::from(HandshakeType::ClientHello)).then_some((header, fragment, seq))
}

/// Where a ClientHello carried its cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cookie<'a> {
    /// In `legacy_cookie`: a DTLS 1.2 HelloVerifyRequest cookie.
    Legacy(&'a [u8]),
    /// In the `cookie` extension: a DTLS 1.3 HelloRetryRequest cookie.
    Extension(&'a [u8]),
}

/// The cookie of a ClientHello from its first fragment, wherever it is
/// among the extensions that fragment holds: a split ClientHello must
/// carry it in its first fragment, which is why browntls clients, as RFC
/// 9147 §5.1 suggests, send it first. `None` for any other fragment.
fn cookie_of<'a>(header: &HandshakeHeader, fragment: &'a [u8]) -> Option<Cookie<'a>> {
    if header.fragment_offset != 0 {
        return None;
    }
    let mut r = Reader::init(fragment);
    // legacy_version, random
    r.take(2 + 32)?;
    // legacy_session_id, legacy_cookie, cipher_suites,
    // legacy_compression_methods
    let id_len = usize::from(*r.take(1)?.first()?);
    r.take(id_len)?;
    let cookie_len = usize::from(*r.take(1)?.first()?);
    let legacy_cookie = r.take(cookie_len)?;
    if !legacy_cookie.is_empty() {
        return Some(Cookie::Legacy(legacy_cookie));
    }
    for len_bytes in [2, 1] {
        let len = r.take(len_bytes)?;
        let len = len.iter().fold(0usize, |acc, b| acc << 8 | usize::from(*b));
        r.take(len)?;
    }
    // extensions<8..2^16-1>, as far as this fragment holds them
    r.take(2)?;
    let cookie_type = u16::from(ExtensionType::Cookie).to_be_bytes();
    loop {
        let typ = r.take(2)?;
        let len = r.take(2)?;
        let body = r.take(usize::from(u16::from_be_bytes([len[0], len[1]])))?;
        if typ != cookie_type {
            continue;
        }
        // struct { opaque cookie<1..2^16-1>; } Cookie;
        let (len, cookie) = body.split_first_chunk::<2>()?;
        return (usize::from(u16::from_be_bytes(*len)) == cookie.len() && !cookie.is_empty())
            .then_some(Cookie::Extension(cookie));
    }
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::Acceptor").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A first ClientHello fragment with `extensions`, each a type and a
    /// body.
    fn fragment(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = alloc::vec![0xfe, 0xfd];
        out.extend_from_slice(&[7; 32]);
        // session id, legacy_cookie, one suite, one compression method
        out.extend_from_slice(&[0, 0, 0, 2, 0x13, 0x01, 1, 0]);
        let mut ext = Vec::new();
        for (typ, body) in extensions {
            ext.extend_from_slice(&typ.to_be_bytes());
            ext.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            ext.extend_from_slice(body);
        }
        out.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&ext);
        out
    }

    fn header(fragment_offset: u32) -> HandshakeHeader {
        HandshakeHeader {
            typ: 1,
            length: 1000,
            message_seq: 1,
            fragment_offset,
            fragment_length: 100,
        }
    }

    #[test]
    fn finds_the_cookie_wherever_the_first_fragment_holds_it() {
        let cookie: &[u8] = &[0, 3, 9, 8, 7];
        let first = fragment(&[(44, cookie), (43, &[2, 0xfe, 0xfc])]);
        let found = Some(Cookie::Extension(&[9, 8, 7][..]));
        assert_eq!(cookie_of(&header(0), &first), found);
        let later = fragment(&[(43, &[2, 0xfe, 0xfc]), (10, &[0, 2, 0, 29]), (44, cookie)]);
        assert_eq!(cookie_of(&header(0), &later), found);
        // Cut off before the cookie, or not the first fragment.
        assert_eq!(cookie_of(&header(0), &later[..later.len() - 2]), None);
        assert_eq!(cookie_of(&header(10), &first), None);
        // No cookie, or a malformed one.
        assert_eq!(
            cookie_of(&header(0), &fragment(&[(43, &[2, 0xfe, 0xfc])])),
            None
        );
        assert_eq!(cookie_of(&header(0), &fragment(&[(44, &[0, 4, 1])])), None);
        assert_eq!(cookie_of(&header(0), &fragment(&[(44, &[0, 0])])), None);
    }
}
