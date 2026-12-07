//! The TLS 1.2 server handshake (RFC 5246 §7.3, RFC 8422, RFC 7627, RFC 5077,
//! RFC 5746).

mod certificate_url;
mod client_auth;
#[cfg(feature = "openpgp")]
pub(super) mod openpgp;
#[cfg(not(feature = "openpgp"))]
#[path = "tls12/openpgp_off.rs"]
pub(super) mod openpgp;
mod psk;
#[cfg(feature = "native")]
mod pwd;
pub(crate) mod resumption;
#[cfg(feature = "native")]
mod srp;
mod status_request_v2;
mod ticket;
mod traffic;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use client_auth::{ExpectCertificate, ExpectCertificateVerify};
use status_request_v2::CertStatusAnswer;
use ticket::{emit_ticket, make_session_value};
use traffic::{ExpectCcs, emit_finished};

use super::common::{
    ActiveCertifiedKey, ClientCertAwaitingProof, client_revocation_enabled, transparency_info_for,
};
use super::hs::{self, NextStateOrError, ServerContext};
use super::server_conn::{ServerConfig, ServerConnectionData};
use crate::cached_info::ServerHelloCachedInfo;
use crate::cached_info::server::ServerCachedInfo;
use crate::common_state::{CommonState, ConnectionRandoms, HandshakeKind, Side};
use crate::conn::State;
use crate::crypto::cipher::Tls12MacOrder;
use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::enums::{
    AlertDescription, CertificateType, CipherSuite, HandshakeType, ProtocolVersion, SignatureScheme,
};
use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::log::{debug, trace};
use crate::msgs::base::{Payload, PayloadU8};
use crate::msgs::codec::Codec;
use crate::msgs::enums::{ClientCertificateType, Compression, ECPointFormat};
use crate::msgs::handshake::{
    CertificateChain, CertificateRequestPayload, ClientEcdhParams, ClientHelloPayload,
    ClientSessionTicket, DOWNGRADE_SENTINEL_TLS12, HandshakeMessagePayload, HandshakePayload,
    ServerEcdhParams, ServerExtensions, ServerHelloPayload, ServerKeyExchange,
    ServerKeyExchangeParams, ServerKeyExchangePayload, SessionId, encode_tls12_raw_key,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist::ServerSessionValue;
use crate::sync::Arc;
use crate::tls12::{ConnectionSecrets, Tls12CipherSuite};
use crate::verify::DigitallySignedStruct;

/// The MAC order negotiated for a block cipher suite (RFC 7366).
fn mac_order(using_etm: bool) -> Tls12MacOrder {
    if using_etm {
        Tls12MacOrder::EncryptThenMac
    } else {
        Tls12MacOrder::MacThenEncrypt
    }
}

pub(super) struct CompleteClientHelloHandling {
    pub(super) config: Arc<ServerConfig>,
    pub(super) transcript: HandshakeHash,
    pub(super) session_id: SessionId,
    pub(super) suite: &'static Tls12CipherSuite,
    pub(super) using_ems: bool,
    pub(super) using_etm: bool,
    pub(super) randoms: ConnectionRandoms,
    pub(super) send_ticket: bool,
    pub(super) cert_types: hs::NegotiatedCertTypes,
    /// Whether the certificate resolver said it chose with the client's
    /// `trusted_ca_keys` (RFC 6066 §6).
    pub(super) trusted_ca_keys_ack: bool,
}

impl CompleteClientHelloHandling {
    /// What every full TLS 1.2 handshake does with the ClientHello first:
    /// the downgrade sentinel, the RFC 5746 and RFC 8844 checks, the DTLS
    /// connection ID and return routability choices, and the transcript.
    /// Returns whether the client supports secure renegotiation.
    fn begin(
        &mut self,
        cx: &mut ServerContext<'_>,
        chm: &Message<'_>,
        client_hello: &ClientHelloPayload,
        tls13_enabled: bool,
    ) -> Result<bool, Error> {
        // RFC 8446 §4.1.3: a TLS 1.3-capable server negotiating TLS 1.2 marks
        // its random so a downgraded client can detect the downgrade.
        if tls13_enabled {
            self.randoms.server[24..].copy_from_slice(&DOWNGRADE_SENTINEL_TLS12);
        }

        // RFC 5746 §3.6: an initial handshake's renegotiation_info is empty.
        if let Some(ri) = &client_hello.extensions.renegotiation_info
            && !ri.0.is_empty()
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::HandshakeFailure,
                PeerMisbehaved::UnexpectedCleartextExtension,
            ));
        }
        // RFC 8844: in every handshake, full or resumed.
        crate::external_binding::handshake::server_check(
            cx.common,
            self.config.external_binding.as_ref(),
            &client_hello.extensions,
            false,
        )?;
        crate::heartbeat::handshake::server_check(
            cx.common,
            self.config.heartbeat,
            self.config.provider.secure_random,
            &client_hello.extensions,
        )?;
        if let Some(dtls) = cx.common.dtls.as_deref_mut() {
            let peer = client_hello.extensions.connection_id.as_ref();
            if dtls.cid.supports_v12_selection(peer, self.suite.record) {
                dtls.cid.select(peer, true)?;
            }
            dtls.select_rrc(client_hello.extensions.return_routability_check.is_some());
        }
        crate::dtls::srtp::server_select(cx.common, client_hello.extensions.use_srtp.as_ref())?;
        // RFC 5746 §3.6: a client signals secure renegotiation support.
        let client_supports_secure_renegotiation = client_hello
            .cipher_suites
            .contains(&CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
            || client_hello.extensions.renegotiation_info.is_some();

        if let Some(dtls) = &cx.common.dtls {
            if let MessagePayload::Handshake { encoded, .. } = &chm.payload {
                self.transcript.add(&crate::dtls::canonical12(
                    encoded.bytes(),
                    dtls.received_seq,
                ));
            }
        } else {
            self.transcript.add_message(chm);
        }
        Ok(client_supports_secure_renegotiation)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_client_hello(
        mut self,
        cx: &mut ServerContext<'_>,
        // `None` for plain SRP (RFC 5054 §2.7) and TLS-PWD (RFC 8492) only.
        server_key: Option<ActiveCertifiedKey<'_>>,
        chm: &Message<'_>,
        client_hello: &ClientHelloPayload,
        // `None` for SRP suites only.
        selected_kxg: Option<&'static dyn SupportedKxGroup>,
        sigschemes_ext: Vec<SignatureScheme>,
        tls13_enabled: bool,
    ) -> NextStateOrError {
        let client_supports_secure_renegotiation =
            self.begin(cx, chm, client_hello, tls13_enabled)?;

        let sigschemes = self.suite.resolve_sig_schemes(&sigschemes_ext);
        // Plain SRP signs nothing (RFC 5054 §2.7).
        if sigschemes.is_empty() && server_key.is_some() {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::HandshakeFailure,
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }

        let ticket_requested = client_hello.extensions.session_ticket.is_some();

        // RFC 8844 §5: a bound connection neither resumes nor is resumed.
        // An OpenPGP peer is not recorded in sessions.
        let server_certs = server_key.as_ref().map_or(&[][..], |k| k.get_cert());
        let resumable = resumption::bind(cx, &self.config, self.suite, server_certs, &self.cert_types)
                && !client_revocation_enabled(&self.config)
                && self.config.external_binding.is_none()
                && cx.common.openpgp.is_none()
                // RFC 8492: TLS-PWD sessions are not resumed (see crate::pwd).
                && self.suite.kx != crate::crypto::KeyExchangeAlgorithm::ECCPWD;
        // RFC 5077 §3.4: a ticket takes precedence over a session ID.
        if resumable
            && let Some(ClientSessionTicket::Offer(ticket)) =
                &client_hello.extensions.session_ticket
            && (!cx.common.is_dtls() || resumption::ticketer(&self.config, cx.common).enabled())
            && let Some(resume) = resumption::ticketer(&self.config, cx.common)
                .decrypt(ticket.bytes())
                .and_then(|plain| {
                    resumption::decode(
                        cx,
                        &self.config,
                        &plain,
                        Some(resumption::ticketer(&self.config, cx.common).lifetime()),
                    )
                })
            && hs::can_resume(self.suite.into(), &cx.data.sni, self.using_ems, &resume)
        {
            return self.start_resumption(
                cx,
                client_hello,
                &client_hello.session_id,
                resume,
                ticket_requested,
            );
        }

        if resumable
            && (!cx.common.is_dtls()
                || !matches!(
                    &client_hello.extensions.session_ticket,
                    Some(ClientSessionTicket::Offer(_))
                ))
            && !client_hello.session_id.is_empty()
            && let Some(resume) = self
                .config
                .session_storage
                .get(&resumption::key(
                    cx.common,
                    client_hello.session_id.as_ref(),
                ))
                .and_then(|plain| resumption::decode(cx, &self.config, &plain, None))
            && hs::can_resume(self.suite.into(), &cx.data.sni, self.using_ems, &resume)
        {
            // The entry stays in the cache for later resumptions unless this
            // connection fails (RFC 5246 §7.2.2).
            cx.data.tls12_session = Some((
                self.config.session_storage.clone(),
                resumption::key(cx.common, client_hello.session_id.as_ref()).into_owned(),
            ));
            return self.start_resumption(
                cx,
                client_hello,
                &client_hello.session_id,
                resume,
                ticket_requested,
            );
        }

        // RFC 4680 §3: supplemental data, in a full handshake over a
        // stream only, and never with a plain SRP or TLS-PWD suite, whose
        // flight has no Certificate (RFC 5054 §2.7, RFC 8492) and so no
        // place for the client's check. A session that carried some is
        // not resumable: an abbreviated handshake carries none (RFC 5878
        // §2). A user mapping hint maps an X.509 client certificate (RFC
        // 4681 §1), so it is not agreed on when OpenPGP was selected.
        if !cx.common.is_dtls() && server_key.is_some() {
            let x509_request =
                self.config.verifier.offer_client_auth() && cx.common.openpgp.is_none();
            cx.data.supplemental = crate::supplemental::server::negotiate(
                cx.common,
                &self.config,
                &client_hello.extensions,
                x509_request,
            )?;
        }
        let resumable = resumable && cx.data.supplemental.allows_resumption();

        // A session created without client authentication would also
        // bypass a verifier that requires fresh authentication later.
        self.send_ticket = resumable
            && ticket_requested
            && resumption::ticketer(&self.config, cx.common).enabled();
        self.session_id =
            if resumable && !self.send_ticket && self.config.session_storage.can_cache() {
                SessionId::random(self.config.provider.secure_random)?
            } else {
                SessionId::empty()
            };
        cx.common.handshake_kind = Some(HandshakeKind::Full);

        // RFC 5054 §2.5.1: look the SRP user up before answering, so that
        // a refusal (unknown_psk_identity) comes right after the
        // ClientHello.
        #[cfg(feature = "native")]
        let srp_start = srp::start(cx, &self.config, self.suite, client_hello)?;
        // RFC 8492 §4.5.1.1: so is the TLS-PWD user, and its password
        // element derived.
        #[cfg(feature = "native")]
        let pwd_start = pwd::start(cx, &self.config, self.suite, client_hello, &self.randoms)?;

        // RFC 6066 §8 or RFC 6961 §2.2; plain SRP has no certificate whose
        // status could be sent.
        let status = match server_key.as_ref() {
            Some(key) => CertStatusAnswer::choose(
                cx.common,
                &self.config,
                client_hello,
                key.certified_key(),
                self.cert_types.server,
            )?,
            None => CertStatusAnswer::None,
        };
        // RFC 6962 §3.3.1: the SCT list only answers a client's request.
        let sct_list = client_hello
            .extensions
            .sct_request
            .and_then(|()| server_key.as_ref()?.get_sct_list());
        let evidence = (
            sct_list,
            server_key.as_ref().and_then(|key| {
                transparency_info_for(key.certified_key(), client_hello, self.cert_types.server)
            }),
        );

        // RFC 7250 §3: a raw key changes the encoding of a Certificate, the
        // client's included.
        let raw_key = self.cert_types.server == Some(CertificateType::RawPublicKey);
        cx.common.tls12_peer_raw_key =
            self.cert_types.client == Some(CertificateType::RawPublicKey);

        // RFC 7924 §4.1, §4.2: the Certificate and CertificateRequest, each
        // in full or replaced by the fingerprint the client cached.
        let cached = ServerCachedInfo::new(
            &self.config.cached_info,
            &self.config.provider,
            // Plain SRP has no Certificate to replace, and RFC 7924 does not
            // replace OpenPGP ones (X.509 and raw public key ones it does).
            if cx.common.is_dtls() || server_key.is_none() || cx.common.openpgp.is_some() {
                None
            } else {
                client_hello.extensions.cached_info.as_ref()
            },
            match (&cx.common.openpgp, raw_key) {
                (Some(_), _) => openpgp::certificate_message(&self.config),
                (None, true) => raw_key_certificate_message(server_certs),
                (None, false) => certificate_message(server_certs),
            },
            // RFC 5246 §7.4.4: a server without a certificate (plain SRP,
            // RFC 5054 §2.7) requests none from the client.
            match (&server_key, cx.common.openpgp.is_some()) {
                (None, _) => None,
                (Some(_), true) => openpgp::certificate_request(&self.config)?,
                (Some(_), false) => certificate_request(&self.config)?,
            }
            .map(|request| HandshakeMessagePayload(HandshakePayload::CertificateRequest(request))),
        );
        cx.common.cached_info.replaced = cached.replaced();

        self.emit_server_hello(
            cx,
            client_hello,
            client_supports_secure_renegotiation,
            &status,
            evidence,
            false,
            cached.extension(),
        );
        // RFC 4680 §3: our SupplementalData directly follows the ServerHello.
        let entries = crate::supplemental::server::entries(&self.config, &cx.data.supplemental);
        crate::supplemental::handshake::emit(cx.common, &mut self.transcript, entries);
        if server_key.is_some() {
            emit_handshake(&mut self.transcript, cx.common, cached.certificate);
        }
        status.emit(&mut self.transcript, cx.common);
        let signing_key = server_key.as_ref().map(|key| key.get_key());
        #[cfg(feature = "native")]
        let srp_kx = match srp_start {
            Some(start) => Some(srp::emit_server_kx(
                &mut self.transcript,
                cx.common,
                &sigschemes,
                signing_key,
                &self.randoms,
                start,
            )?),
            None => {
                pwd_start.map(|start| pwd::emit_server_kx(&mut self.transcript, cx.common, start))
            }
        };
        #[cfg(not(feature = "native"))]
        let srp_kx: Option<Box<dyn ActiveKeyExchange>> = None;
        let kx = match (srp_kx, selected_kxg, signing_key) {
            (Some(kx), _, _) => kx,
            (None, Some(group), Some(signing_key)) => emit_server_kx(
                &mut self.transcript,
                cx.common,
                &sigschemes,
                group,
                signing_key,
                &self.randoms,
            )?,
            _ => return Err(Error::General("no key exchange for the suite".into())),
        };
        let doing_client_auth = cached.certificate_request.is_some();
        if let Some(request) = cached.certificate_request {
            trace!("Sending CertificateRequest {:?}", request);
            emit_handshake(&mut self.transcript, cx.common, request);
        }
        emit_server_hello_done(&mut self.transcript, cx.common);

        if doing_client_auth {
            let certificate_url = certificate_url::acknowledged(
                cx.common,
                &self.config,
                client_hello,
                &self.cert_types,
            );
            Ok(Box::new(ExpectCertificate {
                certificate_url,
                config: self.config,
                transcript: self.transcript,
                randoms: self.randoms,
                session_id: self.session_id,
                suite: self.suite,
                using_ems: self.using_ems,
                using_etm: self.using_etm,
                server_kx: kx,
                send_ticket: self.send_ticket,
            }))
        } else {
            Ok(Box::new(ExpectClientKx {
                config: self.config,
                transcript: self.transcript,
                randoms: self.randoms,
                session_id: self.session_id,
                suite: self.suite,
                using_ems: self.using_ems,
                using_etm: self.using_etm,
                server_kx: kx,
                client_cert: None,
                send_ticket: self.send_ticket,
            }))
        }
    }

    fn start_resumption(
        mut self,
        cx: &mut ServerContext<'_>,
        client_hello: &ClientHelloPayload,
        id: &SessionId,
        resumedata: ServerSessionValue,
        ticket_requested: bool,
    ) -> NextStateOrError {
        debug!("Resuming connection");

        // RFC 7627 §5.3: a session may not drop the extended master secret.
        if resumedata.extended_ms && !self.using_ems {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::HandshakeFailure,
                PeerMisbehaved::ResumptionAttemptedWithVariedEms,
            ));
        }

        let client_supports_secure_renegotiation = client_hello
            .cipher_suites
            .contains(&CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
            || client_hello.extensions.renegotiation_info.is_some();

        self.session_id = *id;
        self.send_ticket =
            ticket_requested && resumption::ticketer(&self.config, cx.common).enabled();
        self.emit_server_hello(
            cx,
            client_hello,
            client_supports_secure_renegotiation,
            &CertStatusAnswer::None,
            (None, None),
            true,
            None,
        );

        let secrets = ConnectionSecrets::new_resume(
            self.randoms,
            self.suite,
            &resumedata.master_secret.0,
            resumedata.extended_ms,
        );
        #[cfg(feature = "key-log")]
        crate::key_log::emit(
            &*self.config.key_log,
            "CLIENT_RANDOM",
            &secrets.randoms.client,
            secrets.master_secret(),
        );
        cx.common
            .start_encryption_tls12(&secrets, Side::Server, mac_order(self.using_etm));
        cx.common.peer_certificates = resumedata.client_cert_chain.clone();
        cx.data.received_resumption_data = Some(resumedata.application_data.0.clone());
        // RFC 5054 §2.5.1.1: the session's SRP identity, whatever the `srp`
        // extension of this ClientHello says.
        cx.data.srp_username = resumedata.srp_username.clone();
        cx.common.handshake_kind = Some(HandshakeKind::Resumed);
        if let Some(dtls) = &mut cx.common.dtls {
            dtls.set_v12_resuming();
        }

        if self.send_ticket {
            let value = make_session_value(cx, &self.config, &secrets, self.suite, self.using_ems)?;
            emit_ticket(&mut self.transcript, cx, &self.config, value)?;
        }
        cx.common.send_change_cipher_spec();
        emit_finished(&secrets, &mut self.transcript, cx.common);

        Ok(Box::new(ExpectCcs {
            config: self.config,
            secrets,
            transcript: self.transcript,
            session_id: self.session_id,
            using_ems: self.using_ems,
            resuming: true,
            send_ticket: false,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_server_hello(
        &mut self,
        cx: &mut ServerContext<'_>,
        client_hello: &ClientHelloPayload,
        secure_renegotiation: bool,
        status: &CertStatusAnswer<'_>,
        // The SCT list (RFC 6962) and `TransItemList` (RFC 9162) to send.
        (sct_list, transparency_info): (Option<&[u8]>, Option<&[u8]>),
        resuming: bool,
        cached_info: Option<ServerHelloCachedInfo>,
    ) {
        let mut extensions = ServerExtensions {
            connection_id: cx
                .common
                .dtls
                .as_deref()
                .and_then(|dtls| dtls.cid.response()),
            return_routability_check: cx
                .common
                .dtls
                .as_deref()
                .and_then(|dtls| dtls.rrc_negotiated.then_some(())),
            use_srtp: crate::dtls::srtp::server_answer(cx.common),
            // RFC 5746 §3.6: echo an empty renegotiation_info to a capable
            // client.
            renegotiation_info: secure_renegotiation.then(PayloadU8::empty),
            extended_master_secret: self.using_ems.then_some(()),
            // RFC 7366 §2: acknowledged only for a block cipher suite.
            encrypt_then_mac: self.using_etm.then_some(()),
            // RFC 8422 §5.2: we only send uncompressed points.
            ec_point_formats: client_hello
                .extensions
                .ec_point_formats
                .as_ref()
                .map(|_| vec![ECPointFormat::Uncompressed]),
            session_ticket_ack: self.send_ticket.then_some(()),
            status_request_ack: status.status_request_ack(),
            status_request_v2_ack: status.status_request_v2_ack(),
            sct_list: sct_list.map(|list| Payload::new(list.to_vec())),
            transparency_info: transparency_info.map(|list| Payload::new(list.to_vec())),
            client_certificate_type: self.cert_types.client,
            server_certificate_type: self.cert_types.server,
            // RFC 6066 §5: never on resumption, which sends no certificate,
            // nor with a PSK suite, which asks for none.
            client_certificate_url: (!resuming
                && self.suite.psk.is_none()
                && certificate_url::acknowledged(
                    cx.common,
                    &self.config,
                    client_hello,
                    &self.cert_types,
                ))
            .then_some(()),
            // RFC 6091 §3.2.
            cert_type: openpgp::server_hello_answer(
                &self.config,
                client_hello,
                cx.common,
                self.suite,
                resuming,
            ),
            alpn: cx
                .common
                .alpn_protocol
                .clone()
                .map(crate::msgs::handshake::ProtocolName::from),
            // RFC 6066 §3: never acknowledged when resuming a session.
            server_name_ack: (!resuming)
                .then(|| client_hello.sni().map(|_| ()))
                .flatten(),
            // RFC 6066 §6: an empty trusted_ca_keys when the client's list
            // guided the chain we send; a resumed session sends no chain.
            trusted_ca_keys_ack: (!resuming
                && cx.common.openpgp.is_none()
                && self.trusted_ca_keys_ack
                && client_hello.extensions.trusted_ca_keys.is_some())
            .then_some(()),
            // RFC 8449 §4: answered in the TLS 1.2 ServerHello.
            record_size_limit: hs::record_size_limit_ack(
                cx.common,
                &self.config,
                client_hello,
                ProtocolVersion::TLSv1_2,
            ),
            // RFC 7924 §4: the types replaced by their fingerprint.
            cached_info,
            ..Default::default()
        };
        // RFC 4680: the supplemental data types agreed on, never when
        // resuming.
        if !resuming {
            crate::supplemental::server::answer(&cx.data.supplemental, &mut extensions);
        }
        // RFC 8844 §3.2, §4.3: answered in the TLS 1.2 ServerHello.
        crate::external_binding::handshake::server_answer(
            self.config.external_binding.as_ref(),
            &client_hello.extensions,
            &mut extensions,
        );
        crate::heartbeat::handshake::server_answer(cx.common, &mut extensions);
        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    legacy_version: ProtocolVersion::TLSv1_2,
                    random: self.randoms.server.into(),
                    session_id: self.session_id,
                    cipher_suite: self.suite.common.suite,
                    compression_method: Compression::Null,
                    extensions,
                    dtls: cx.common.is_dtls(),
                }),
            )),
        };
        trace!("sending server hello {:?}", sh);
        cx.common.hash_tls12(&mut self.transcript, &sh);
        cx.common.send_msg(sh, false);
    }
}

/// The Certificate message for `certs`.
fn certificate_message(
    certs: &[browntls_pki::CertificateDer<'static>],
) -> HandshakeMessagePayload<'static> {
    let chain = CertificateChain(
        certs
            .iter()
            .map(|c| browntls_pki::CertificateDer::from_slice(c.as_ref()).into_owned())
            .collect(),
    );
    HandshakeMessagePayload(HandshakePayload::Certificate(chain))
}

/// The Certificate message for the raw public key `certs` holds (RFC 7250
/// §3: the key alone, without the X.509 list around it).
fn raw_key_certificate_message(
    certs: &[browntls_pki::CertificateDer<'static>],
) -> HandshakeMessagePayload<'static> {
    HandshakeMessagePayload(HandshakePayload::Unknown((
        HandshakeType::Certificate,
        Payload::new(encode_tls12_raw_key(certs.first().map(|key| key.as_ref()))),
    )))
}

/// Sends `payload` unprotected and adds it, as sent, to the transcript.
fn emit_handshake(
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
    payload: HandshakeMessagePayload<'_>,
) {
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(payload),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
}

fn emit_server_kx(
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
    sigschemes: &[SignatureScheme],
    group: &'static dyn SupportedKxGroup,
    signing_key: &dyn crate::sign::SigningKey,
    randoms: &ConnectionRandoms,
) -> Result<Box<dyn ActiveKeyExchange>, Error> {
    let kx = group.start()?;
    let params = ServerEcdhParams::new(group.name(), kx.pub_key());

    // RFC 5246 §7.4.3: sign client_random || server_random || params.
    let mut msg = Vec::with_capacity(64 + 128);
    msg.extend_from_slice(&randoms.client);
    msg.extend_from_slice(&randoms.server);
    params.encode(&mut msg);

    let signer = signing_key.choose_scheme(sigschemes).ok_or_else(|| {
        common.send_fatal_alert(
            AlertDescription::HandshakeFailure,
            PeerIncompatible::NoSignatureSchemesInCommon,
        )
    })?;
    // The list had no TLS 1.3-only scheme (ML-DSA, the legacy schemes of
    // RFC 9963); a signer naming one anyway ignored it.
    if signer.scheme().is_tls13_only() {
        return Err(common.send_fatal_alert(
            AlertDescription::InternalError,
            Error::general("signing key chose a TLS 1.3-only signature scheme"),
        ));
    }
    let sig = signer.sign(&msg)?;
    let skx = ServerKeyExchange {
        params: ServerKeyExchangeParams::Ecdh(params),
        dss: DigitallySignedStruct::new(signer.scheme(), sig),
    };
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ServerKeyExchange(ServerKeyExchangePayload::Known(skx)),
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
    Ok(kx)
}

/// The schemes a client may sign its TLS 1.2 CertificateVerify with: the
/// verifier's, without those defined for TLS 1.3 only (ML-DSA and the
/// legacy schemes of RFC 9963). The CertificateRequest lists exactly these
/// and no other is accepted.
pub(super) fn client_auth_schemes(config: &ServerConfig) -> Vec<SignatureScheme> {
    config
        .verifier
        .supported_verify_schemes()
        .into_iter()
        .filter(|scheme| !scheme.is_tls13_only())
        .collect()
}

/// The CertificateRequest, if the configuration wants client
/// authentication.
fn certificate_request(config: &ServerConfig) -> Result<Option<CertificateRequestPayload>, Error> {
    if !config.verifier.offer_client_auth() {
        return Ok(None);
    }
    let sigschemes = client_auth_schemes(config);
    if sigschemes.is_empty() {
        return Err(Error::general(
            "client certificate verifier supports no signature schemes for TLS 1.2",
        ));
    }
    let cr = CertificateRequestPayload {
        certtypes: vec![
            ClientCertificateType::RSASign,
            ClientCertificateType::ECDSASign,
        ],
        sigschemes,
        canames: config.verifier.root_hint_subjects().to_vec(),
    };
    Ok(Some(cr))
}

fn emit_server_hello_done(transcript: &mut HandshakeHash, common: &mut CommonState) {
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ServerHelloDone,
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
}

struct ExpectClientKx {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    randoms: ConnectionRandoms,
    session_id: SessionId,
    suite: &'static Tls12CipherSuite,
    using_ems: bool,
    using_etm: bool,
    server_kx: Box<dyn ActiveKeyExchange>,
    client_cert: Option<ClientCertAwaitingProof>,
    send_ticket: bool,
}

impl State<ServerConnectionData> for ExpectClientKx {
    fn handle(mut self: Box<Self>, cx: &mut ServerContext<'_>, m: Message<'_>) -> NextStateOrError {
        // RFC 4680 §3: the client's SupplementalData comes first.
        if crate::supplemental::handshake::intercept(
            cx.common,
            &mut cx.data.supplemental,
            &m,
            &mut self.transcript,
        )? {
            return Ok(self);
        }
        let mut st = *self;
        let client_kx = require_handshake_msg!(
            m,
            HandshakeType::ClientKeyExchange,
            HandshakePayload::ClientKeyExchange
        )?;
        st.transcript.add_message(&m);

        // RFC 5054 §2.8.3: an SRP `A` has a two-byte length.
        let peer = match st.suite.kx {
            crate::crypto::KeyExchangeAlgorithm::SRP => {
                srp_client_public(client_kx.bytes()).map(PayloadU8::new)
            }
            // RFC 8492 §4.5.1.3: the element and scalar, which the key
            // exchange decodes again.
            crate::crypto::KeyExchangeAlgorithm::ECCPWD => pwd_client_kx(client_kx.bytes())
                .map(|()| PayloadU8::new(client_kx.bytes().to_vec())),
            _ => ClientEcdhParams::read_bytes(client_kx.bytes()).map(|p| p.public),
        }
        .map_err(|err| {
            cx.common
                .send_fatal_alert(AlertDescription::DecodeError, err)
        })?;

        // RFC 7627 §4: the session hash covers the transcript through
        // ClientKeyExchange.
        let ems_seed = st.using_ems.then(|| st.transcript.current_hash());
        let secrets = ConnectionSecrets::from_key_exchange(
            st.server_kx,
            &peer.0,
            ems_seed,
            st.randoms,
            st.suite,
        )
        .map_err(|err| match err {
            Error::PeerMisbehaved(_) => cx
                .common
                .send_fatal_alert(AlertDescription::IllegalParameter, err),
            other => other,
        })?;
        cx.common.kx_state.complete();

        #[cfg(feature = "key-log")]
        crate::key_log::emit(
            &*st.config.key_log,
            "CLIENT_RANDOM",
            &secrets.randoms.client,
            secrets.master_secret(),
        );
        cx.common
            .start_encryption_tls12(&secrets, Side::Server, mac_order(st.using_etm));

        match st.client_cert {
            Some(client_cert) => Ok(Box::new(ExpectCertificateVerify {
                config: st.config,
                secrets,
                transcript: st.transcript,
                session_id: st.session_id,
                using_ems: st.using_ems,
                client_cert,
                send_ticket: st.send_ticket,
            })),
            None => Ok(Box::new(ExpectCcs {
                config: st.config,
                secrets,
                transcript: st.transcript,
                session_id: st.session_id,
                using_ems: st.using_ems,
                resuming: false,
                send_ticket: st.send_ticket,
            })),
        }
    }
}

/// `ClientSRPPublic` (RFC 5054 §2.8.3); an error in a build without SRP,
/// which never selects an SRP suite.
fn srp_client_public(body: &[u8]) -> Result<Vec<u8>, crate::error::InvalidMessage> {
    #[cfg(feature = "native")]
    {
        crate::srp::read_client_public(body)
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = body;
        Err(
            crate::error::InvalidMessage::UnsupportedKeyExchangeAlgorithm(
                crate::crypto::KeyExchangeAlgorithm::SRP,
            ),
        )
    }
}

/// Checks `ClientECPWDParams` (RFC 8492 §4.5.1.3); an error in a build
/// without TLS-PWD, which never selects a TLS-PWD suite.
fn pwd_client_kx(body: &[u8]) -> Result<(), crate::error::InvalidMessage> {
    #[cfg(feature = "native")]
    {
        crate::pwd::read_client_kx(body).map(|_| ())
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = body;
        Err(
            crate::error::InvalidMessage::UnsupportedKeyExchangeAlgorithm(
                crate::crypto::KeyExchangeAlgorithm::ECCPWD,
            ),
        )
    }
}
