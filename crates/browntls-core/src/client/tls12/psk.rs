//! The TLS 1.2 client handshake with a PSK cipher suite (RFC 4279 §2,
//! RFC 5489 §2): no certificate in either direction, an unsigned
//! ServerKeyExchange (optional for `PSK` without an identity hint), and a
//! ClientKeyExchange that names our key. The session is not stored for
//! resumption (see [`crate::psk::tls12`]).

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{
    ClientConnectionData, ClientContext, CompleteServerHelloHandling, ConnectionSecrets, ExpectCcs,
    ExpectNewTicket, NextStateOrError, emit_finished, mac_order,
};
use crate::client::ClientConfig;
use crate::common_state::{ConnectionRandoms, HandshakeKind, KxState, Side};
use crate::conn::State;
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::{Error, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::log::trace;
use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
use crate::msgs::codec::Codec;
use crate::msgs::handshake::{
    ClientEcdhParams, HandshakeMessagePayload, HandshakePayload, PskClientKeyExchange,
    PskServerKeyExchange, ServerEcdhParams, ServerHelloPayload, SessionId,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::sync::Arc;
use crate::tls12::{Tls12CipherSuite, Tls12PskKeyExchange};
use crate::verify::{HandshakeSignatureValid, ServerCertVerified};
use browntls_pki::ServerName;

impl CompleteServerHelloHandling {
    /// Continues a full handshake for which the server selected a PSK
    /// suite.
    pub(super) fn full_psk(
        self,
        cx: &mut ClientContext<'_>,
        suite: &'static Tls12CipherSuite,
        server_hello: &ServerHelloPayload,
        must_issue_new_ticket: bool,
    ) -> NextStateOrError {
        // No certificate goes either way with a PSK suite (RFC 4279 §2):
        // a server acknowledging an extension about one is refused. An
        // acknowledged status_request is the exception: it does not commit
        // the server to a CertificateStatus (RFC 6066 §8), which the PSK
        // states never accept, and Botan sends it whenever offered.
        let ext = &server_hello.extensions;
        if ext.sct_list.is_some()
            || ext.transparency_info.is_some()
            || ext.client_certificate_url.is_some()
            || ext.trusted_ca_keys_ack.is_some()
            || ext.cached_info.is_some()
            || ext.server_certificate_type.is_some()
            || ext.client_certificate_type.is_some()
            // RFC 4680: SupplementalData needs a server Certificate to
            // follow (RFC 4681, RFC 5878), so none is agreed on here.
            || ext.supplemental.types().next().is_some()
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::UnsupportedExtension,
                PeerMisbehaved::UnsolicitedServerHelloExtension,
            ));
        }
        if cx.common.handshake_kind.is_none() {
            cx.common.handshake_kind = Some(HandshakeKind::Full);
        }
        Ok(Box::new(ExpectPskServerKx(PskHandshake {
            config: self.config,
            session_id: server_hello.session_id,
            server_name: self.server_name,
            randoms: self.randoms,
            using_ems: self.using_ems,
            using_etm: self.using_etm,
            transcript: self.transcript,
            suite,
            must_issue_new_ticket,
        })))
    }
}

/// What the PSK states carry.
struct PskHandshake {
    config: Arc<ClientConfig>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    randoms: ConnectionRandoms,
    using_ems: bool,
    using_etm: bool,
    transcript: HandshakeHash,
    suite: &'static Tls12CipherSuite,
    must_issue_new_ticket: bool,
}

impl PskHandshake {
    fn ecdhe(&self) -> bool {
        self.suite.psk == Some(Tls12PskKeyExchange::EcdhePsk)
    }
}

/// Waits for the ServerKeyExchange, which a `PSK` server without an
/// identity hint leaves out (RFC 4279 §2).
struct ExpectPskServerKx(PskHandshake);

impl State<ClientConnectionData> for ExpectPskServerKx {
    fn handle(self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        let mut st = self.0;
        let opaque = match &m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerKeyExchange(opaque)),
                ..
            } => opaque,
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerHelloDone),
                ..
            } if !st.ecdhe() => {
                return Box::new(ExpectPskServerDone {
                    st,
                    server_params: None,
                })
                .handle(cx, m);
            }
            payload => {
                let expected: &[HandshakeType] = match st.ecdhe() {
                    true => &[HandshakeType::ServerKeyExchange],
                    false => &[
                        HandshakeType::ServerKeyExchange,
                        HandshakeType::ServerHelloDone,
                    ],
                };
                return Err(crate::check::inappropriate_handshake_message(
                    payload,
                    &[ContentType::Handshake],
                    expected,
                ));
            }
        };
        let skx = PskServerKeyExchange::read_bytes(&opaque.get_encoding(), st.ecdhe()).map_err(
            |err| {
                cx.common
                    .send_fatal_alert(AlertDescription::DecodeError, err)
            },
        )?;
        st.transcript.add_message(&m);
        // RFC 4279 §5.2: without an application profile, the hint is
        // ignored.
        trace!("TLS 1.2 PSK identity hint of {} bytes", skx.hint.0.len());
        // RFC 8422 §5.4: the group must be one we offered.
        if let Some(params) = &skx.ecdh
            && st
                .config
                .find_kx_group(params.curve_params.named_group, ProtocolVersion::TLSv1_2)
                .is_none()
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::SelectedUnofferedKxGroup,
            ));
        }
        Ok(Box::new(ExpectPskServerDone {
            st,
            server_params: skx.ecdh,
        }))
    }
}

/// Waits for ServerHelloDone (a CertificateRequest is not allowed, RFC
/// 4279 §2), then sends our flight.
struct ExpectPskServerDone {
    st: PskHandshake,
    server_params: Option<ServerEcdhParams>,
}

impl State<ClientConnectionData> for ExpectPskServerDone {
    fn handle(self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        let Self {
            mut st,
            server_params,
        } = *self;
        match &m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerHelloDone),
                ..
            } => {}
            payload => {
                return Err(crate::check::inappropriate_handshake_message(
                    payload,
                    &[ContentType::Handshake],
                    &[HandshakeType::ServerHelloDone],
                ));
            }
        }
        st.transcript.add_message(&m);

        // Offered only with such a key (`hs::may_offer_suite`).
        let Some(psk) = crate::psk::tls12::client_key(&st.config.tls12_psks, &st.server_name)
            .filter(|psk| psk.strong_enough_for(st.suite))
            .cloned()
        else {
            return Err(Error::general("no TLS 1.2 PSK for the selected suite"));
        };

        let kx = match &server_params {
            Some(params) => {
                let group = st
                    .config
                    .find_kx_group(params.curve_params.named_group, ProtocolVersion::TLSv1_2)
                    .ok_or_else(|| {
                        cx.common.send_fatal_alert(
                            AlertDescription::IllegalParameter,
                            PeerMisbehaved::SelectedUnofferedKxGroup,
                        )
                    })?;
                cx.common.kx_state = KxState::Started(group);
                Some(group.start()?)
            }
            None => None,
        };
        let ckx = PskClientKeyExchange {
            identity: PayloadU16::new(psk.identity().to_vec()),
            ecdh: kx.as_ref().map(|kx| ClientEcdhParams {
                public: PayloadU8::new(kx.pub_key().to_vec()),
            }),
        };
        let mut body = Vec::new();
        ckx.encode(&mut body);
        let ckx = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientKeyExchange(Payload::new(body)),
            )),
        };
        cx.common.hash_tls12(&mut st.transcript, &ckx);
        cx.common.send_msg(ckx, false);

        // RFC 7627 §4: the session hash covers the transcript through
        // ClientKeyExchange.
        let ems_seed = st.using_ems.then(|| st.transcript.current_hash());
        let ecdhe = kx.is_some();
        let kx = match (kx, &server_params) {
            (Some(kx), Some(params)) => Some((kx, &params.public.0[..])),
            _ => None,
        };
        let secrets =
            ConnectionSecrets::from_psk_key_exchange(kx, psk.key(), ems_seed, st.randoms, st.suite)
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
            .start_encryption_tls12(&secrets, Side::Client, mac_order(st.using_etm));
        // Reported once the server's Finished verifies.
        cx.common.tls12_psk = Some(psk);

        cx.common.send_change_cipher_spec();
        emit_finished(&secrets, &mut st.transcript, cx.common);

        // The key authenticates the server; there is no certificate.
        let next = ExpectCcs {
            config: st.config,
            secrets,
            resuming_session: None,
            session_id: st.session_id,
            server_name: st.server_name,
            using_ems: st.using_ems,
            transcript: st.transcript,
            ticket: None,
            resuming: false,
            cert_verified: ServerCertVerified::assertion(),
            sig_verified: HandshakeSignatureValid::assertion(),
            cached_info: None,
        };
        Ok(if st.must_issue_new_ticket {
            Box::new(ExpectNewTicket { next })
        } else {
            Box::new(next)
        })
    }
}
