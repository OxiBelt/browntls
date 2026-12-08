//! The TLS 1.2 server handshake with a PSK cipher suite (RFC 4279 §2,
//! RFC 5489 §2): no certificate in either direction, an unsigned
//! ServerKeyExchange with the identity hint (and, for `ECDHE_PSK`, the
//! ECDH parameters), and the key named by the ClientKeyExchange. The
//! session gets no ID or ticket: it is not resumed (see
//! [`crate::psk::tls12`]).

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{
    CompleteClientHelloHandling, ExpectCcs, emit_handshake, emit_server_hello_done, mac_order,
};
use crate::common_state::{ConnectionRandoms, HandshakeKind, Side};
use crate::conn::State;
use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::enums::{AlertDescription, HandshakeType};
use crate::error::{Error, PeerIncompatible};
use crate::hash_hs::HandshakeHash;
use crate::log::debug;
use crate::msgs::base::{Payload, PayloadU16};
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, PskClientKeyExchange,
    PskServerKeyExchange, ServerEcdhParams, ServerKeyExchangePayload, SessionId,
};
use crate::msgs::message::Message;
use crate::psk::ResolvesServerTls12Psk;
use crate::server::hs::{NextStateOrError, ServerContext};
use crate::server::server_conn::{ServerConfig, ServerConnectionData};
use crate::sync::Arc;
use crate::tls12::{ConnectionSecrets, Tls12CipherSuite, Tls12PskKeyExchange};

impl CompleteClientHelloHandling {
    /// Answers a ClientHello for which a PSK suite was selected; for
    /// `ECDHE_PSK`, `selected_kxg` is the ECDHE group.
    pub(in crate::server) fn handle_psk_client_hello(
        mut self,
        cx: &mut ServerContext<'_>,
        chm: &Message<'_>,
        client_hello: &ClientHelloPayload,
        selected_kxg: Option<&'static dyn SupportedKxGroup>,
        tls13_enabled: bool,
    ) -> NextStateOrError {
        let Some(resolver) = self.config.tls12_psks.clone() else {
            return Err(Error::general("TLS 1.2 PSK suite without keys"));
        };
        let secure_renegotiation = self.begin(cx, chm, client_hello, tls13_enabled)?;
        self.session_id = SessionId::empty();
        self.send_ticket = false;
        cx.common.handshake_kind = Some(HandshakeKind::Full);
        self.emit_server_hello(
            cx,
            client_hello,
            secure_renegotiation,
            &super::CertStatusAnswer::None,
            (None, None),
            false,
            None,
        );

        let server_kx = match (self.suite.psk, selected_kxg) {
            (Some(Tls12PskKeyExchange::EcdhePsk), Some(group)) => Some((group, group.start()?)),
            (Some(Tls12PskKeyExchange::EcdhePsk), None) => {
                return Err(Error::general("ECDHE_PSK suite without a group"));
            }
            _ => None,
        };
        let hint = resolver
            .identity_hint()
            .filter(|hint| hint.len() <= usize::from(u16::MAX));
        // RFC 4279 §2: a `PSK` server without a hint omits the
        // ServerKeyExchange; RFC 5489 §2: an `ECDHE_PSK` one always sends
        // it, with an empty hint if need be.
        if server_kx.is_some() || hint.is_some() {
            let skx = PskServerKeyExchange {
                hint: PayloadU16::new(hint.unwrap_or_default().to_vec()),
                ecdh: server_kx
                    .as_ref()
                    .map(|(group, kx)| ServerEcdhParams::new(group.name(), kx.pub_key())),
            };
            let mut body = Vec::new();
            skx.encode(&mut body);
            emit_handshake(
                &mut self.transcript,
                cx.common,
                HandshakeMessagePayload(HandshakePayload::ServerKeyExchange(
                    ServerKeyExchangePayload::Unknown(Payload::new(body)),
                )),
            );
        }
        emit_server_hello_done(&mut self.transcript, cx.common);

        Ok(Box::new(ExpectPskClientKx {
            config: self.config,
            transcript: self.transcript,
            randoms: self.randoms,
            suite: self.suite,
            using_ems: self.using_ems,
            using_etm: self.using_etm,
            server_kx: server_kx.map(|(_, kx)| kx),
            resolver,
        }))
    }
}

/// The length of the decoy key that stands in for an unknown identity's:
/// long enough for every suite (RFC 8442 §5).
const DECOY_KEY_LEN: usize = 32;

/// Waits for the ClientKeyExchange that names the key.
struct ExpectPskClientKx {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
    using_ems: bool,
    using_etm: bool,
    /// Our ECDH share, for `ECDHE_PSK`.
    server_kx: Option<Box<dyn ActiveKeyExchange>>,
    resolver: Arc<dyn ResolvesServerTls12Psk>,
}

impl State<ServerConnectionData> for ExpectPskClientKx {
    fn handle(self: Box<Self>, cx: &mut ServerContext<'_>, m: Message<'_>) -> NextStateOrError {
        let mut st = *self;
        let client_kx = require_handshake_msg!(
            m,
            HandshakeType::ClientKeyExchange,
            HandshakePayload::ClientKeyExchange
        )?;
        st.transcript.add_message(&m);
        let ckx = PskClientKeyExchange::read_bytes(client_kx.bytes(), st.server_kx.is_some())
            .map_err(|err| {
                cx.common
                    .send_fatal_alert(AlertDescription::DecodeError, err)
            })?;

        // RFC 4279 §2: an identity we do not know may be answered with
        // unknown_psk_identity or, to hide that it is unknown, by carrying
        // on "as if the PSK identity existed but the key was incorrect".
        // The identity is unauthenticated until the client's Finished
        // verifies.
        let reveal = st.config.reveal_unknown_psk_identities;
        let psk = match st
            .resolver
            .resolve(&ckx.identity.0)
            .filter(|psk| psk.usable_by_server(cx.data.sni.as_ref()))
        {
            // RFC 8442 §5: at least 192-bit keys for the AES-256 suites.
            Some(psk) if psk.strong_enough_for(st.suite) => Some(psk),
            Some(_) if reveal => {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::InsufficientSecurity,
                    PeerIncompatible::PskTooShortForCipherSuite,
                ));
            }
            None if reveal => {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::UnknownPSKIdentity,
                    PeerIncompatible::UnknownPskIdentity,
                ));
            }
            // Hidden: a random decoy key, which the client cannot hold, so
            // its Finished fails to decrypt exactly as under a wrong key.
            // A key too short for the suite is hidden too, as refusing it
            // would tell that the identity exists.
            _ => {
                debug!("TLS 1.2 PSK identity unknown or unusable; carrying on with a decoy key");
                None
            }
        };
        let mut decoy = [0u8; DECOY_KEY_LEN];
        if psk.is_none() {
            st.config
                .provider
                .secure_random
                .fill(&mut decoy)
                .map_err(|err| {
                    cx.common
                        .send_fatal_alert(AlertDescription::InternalError, err)
                })?;
        }
        let key = psk.as_ref().map_or(&decoy[..], |psk| psk.key());

        // RFC 7627 §4: the session hash covers the transcript through
        // ClientKeyExchange.
        let ems_seed = st.using_ems.then(|| st.transcript.current_hash());
        let ecdhe = st.server_kx.is_some();
        let kx = match (st.server_kx, &ckx.ecdh) {
            (Some(kx), Some(peer)) => Some((kx, &peer.public.0[..])),
            _ => None,
        };
        let secrets =
            ConnectionSecrets::from_psk_key_exchange(kx, key, ems_seed, st.randoms, st.suite)
                .map_err(|err| match err {
                    Error::PeerMisbehaved(_) => cx
                        .common
                        .send_fatal_alert(AlertDescription::IllegalParameter, err),
                    other => other,
                })?;
        if ecdhe {
            cx.common.kx_state.complete();
        }

        #[cfg(feature = "key-log")]
        crate::key_log::emit(
            &*st.config.key_log,
            "CLIENT_RANDOM",
            &secrets.randoms.client,
            secrets.master_secret(),
        );
        cx.common
            .start_encryption_tls12(&secrets, Side::Server, mac_order(st.using_etm));
        // Reported once the client's Finished verifies (never, with the
        // decoy).
        cx.common.tls12_psk = psk;

        Ok(Box::new(ExpectCcs {
            config: st.config,
            secrets,
            transcript: st.transcript,
            session_id: SessionId::empty(),
            using_ems: st.using_ems,
            resuming: false,
            send_ticket: false,
        }))
    }
}
