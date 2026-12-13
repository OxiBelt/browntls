//! The TLS 1.2 client handshake after the ServerHello (RFC 5246 §7.3,
//! RFC 8422, RFC 7627, RFC 5077, RFC 5746).

mod certificate_url;
mod client_flight;
#[cfg(feature = "openpgp")]
pub(super) mod openpgp;
#[cfg(not(feature = "openpgp"))]
#[path = "tls12/openpgp_off.rs"]
pub(super) mod openpgp;
mod psk;
#[cfg(feature = "native")]
mod pwd;
mod server_hello;
#[cfg(feature = "native")]
mod srp;
pub(super) mod status_request_v2;
pub(super) use server_hello::CompleteServerHelloHandling;

use alloc::boxed::Box;
use alloc::vec::Vec;

use browntls_pki::ServerName;

use super::client_conn::ClientConnectionData;
use super::common::{ClientAuthDetails, ClientHelloDetails, ServerCertDetails};
use super::hs::{ClientContext, NextStateOrError};
use super::{ClientConfig, hs, tls13};
use crate::cached_info::client::{self as cached_info, ClientCachedInfo};
use crate::common_state::{CommonState, ConnectionRandoms, HandshakeKind, KxState, Side};
use crate::conn::State;
use crate::crypto::KeyExchangeAlgorithm;
use crate::crypto::cipher::Tls12MacOrder;
use crate::ct::constant_time_eq;
use crate::enums::{
    AlertDescription, ContentType, HandshakeType, ProtocolVersion, SignatureScheme,
};
use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::log::{debug, warning};
use crate::msgs::base::{Payload, PayloadU8};
use crate::msgs::codec::Codec;
use crate::msgs::enums::ECPointFormat;
use crate::msgs::handshake::{
    CertificateChain, ClientEcdhParams, HandshakeMessagePayload, HandshakePayload,
    NewSessionTicketPayload, ServerEcdhParams, ServerHelloPayload, ServerKeyExchangeParams,
    SessionId, encode_tls12_raw_key,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist;
use crate::suites::PartiallyExtractedSecrets;
use crate::sync::Arc;
use crate::tls12::{ConnectionSecrets, Tls12CipherSuite};
use crate::verify::{DigitallySignedStruct, HandshakeSignatureValid, ServerCertVerified};

/// How many HelloRequests we answer with `no_renegotiation` before giving up.
const MAX_HELLO_REQUESTS: u8 = 16;

/// The MAC order negotiated for a block cipher suite (RFC 7366).
fn mac_order(using_etm: bool) -> Tls12MacOrder {
    if using_etm {
        Tls12MacOrder::EncryptThenMac
    } else {
        Tls12MacOrder::MacThenEncrypt
    }
}

struct ExpectCertificate {
    config: Arc<ClientConfig>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    randoms: ConnectionRandoms,
    using_ems: bool,
    using_etm: bool,
    transcript: HandshakeHash,
    suite: &'static Tls12CipherSuite,
    may_send_cert_status: bool,
    sct_list: Option<Vec<u8>>,
    transparency_info: Option<Vec<u8>>,
    must_issue_new_ticket: bool,
    hello: ClientHelloDetails,
}

impl State<ClientConnectionData> for ExpectCertificate {
    fn handle(mut self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        // RFC 4680 §3: the server's SupplementalData comes first.
        if crate::supplemental::handshake::intercept(
            cx.common,
            &mut cx.data.supplemental,
            &m,
            &mut self.transcript,
        )? {
            return Ok(self);
        }
        // RFC 7924 §4.1: the chain may be restored from the cached_info
        // store; the transcript has the message as sent.
        // RFC 6091 §3.3: an OpenPGP certificate in place of the chain.
        let server_cert_chain = match cx.common.openpgp.is_some() {
            true => {
                openpgp::take_server_certificate(cx, &self.config, &self.server_name, &m)?;
                CertificateChain::default()
            }
            false => cached_info::take_certificate(cx.common, self.hello.cached_info.as_mut(), &m)?,
        };
        self.transcript.add_message(&m);

        let server_cert = ServerCertDetails {
            cert_chain: server_cert_chain,
            ocsp: Vec::new(),
            scts: self.sct_list.into_iter().map(Some).collect(),
            transparency_info: self.transparency_info,
        };

        if self.may_send_cert_status {
            Ok(Box::new(ExpectCertificateStatusOrServerKx {
                config: self.config,
                session_id: self.session_id,
                server_name: self.server_name,
                randoms: self.randoms,
                using_ems: self.using_ems,
                using_etm: self.using_etm,
                transcript: self.transcript,
                suite: self.suite,
                server_cert,
                must_issue_new_ticket: self.must_issue_new_ticket,
                hello: self.hello,
            }))
        } else {
            Ok(Box::new(ExpectServerKx {
                config: self.config,
                session_id: self.session_id,
                server_name: self.server_name,
                randoms: self.randoms,
                using_ems: self.using_ems,
                using_etm: self.using_etm,
                transcript: self.transcript,
                suite: self.suite,
                server_cert,
                must_issue_new_ticket: self.must_issue_new_ticket,
                hello: self.hello,
            }))
        }
    }
}

struct ExpectCertificateStatusOrServerKx {
    config: Arc<ClientConfig>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    randoms: ConnectionRandoms,
    using_ems: bool,
    using_etm: bool,
    transcript: HandshakeHash,
    suite: &'static Tls12CipherSuite,
    server_cert: ServerCertDetails,
    must_issue_new_ticket: bool,
    hello: ClientHelloDetails,
}

impl State<ClientConnectionData> for ExpectCertificateStatusOrServerKx {
    fn handle(self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        match &m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerKeyExchange(..)),
                ..
            } => Box::new(ExpectServerKx {
                config: self.config,
                session_id: self.session_id,
                server_name: self.server_name,
                randoms: self.randoms,
                using_ems: self.using_ems,
                using_etm: self.using_etm,
                transcript: self.transcript,
                suite: self.suite,
                server_cert: self.server_cert,
                must_issue_new_ticket: self.must_issue_new_ticket,
                hello: self.hello,
            })
            .handle(cx, m),
            MessagePayload::Handshake {
                parsed:
                    HandshakeMessagePayload(
                        HandshakePayload::CertificateStatus(..)
                        | HandshakePayload::CertificateStatusMulti(..),
                    ),
                ..
            } => Box::new(ExpectCertificateStatus {
                config: self.config,
                session_id: self.session_id,
                server_name: self.server_name,
                randoms: self.randoms,
                using_ems: self.using_ems,
                using_etm: self.using_etm,
                transcript: self.transcript,
                suite: self.suite,
                server_cert: self.server_cert,
                must_issue_new_ticket: self.must_issue_new_ticket,
                hello: self.hello,
            })
            .handle(cx, m),
            payload => Err(crate::check::inappropriate_handshake_message(
                payload,
                &[ContentType::Handshake],
                &[
                    HandshakeType::ServerKeyExchange,
                    HandshakeType::CertificateStatus,
                ],
            )),
        }
    }
}

struct ExpectCertificateStatus {
    config: Arc<ClientConfig>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    randoms: ConnectionRandoms,
    using_ems: bool,
    using_etm: bool,
    transcript: HandshakeHash,
    suite: &'static Tls12CipherSuite,
    server_cert: ServerCertDetails,
    must_issue_new_ticket: bool,
    hello: ClientHelloDetails,
}

impl State<ClientConnectionData> for ExpectCertificateStatus {
    fn handle(mut self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        // RFC 6066 §8 `ocsp`, or RFC 6961 §2.2 `ocsp_multi`.
        self.server_cert.ocsp = status_request_v2::certificate_status(
            cx.common,
            &self.hello,
            self.server_cert.cert_chain.0.len(),
            &m,
        )?;
        self.transcript.add_message(&m);

        Ok(Box::new(ExpectServerKx {
            config: self.config,
            session_id: self.session_id,
            server_name: self.server_name,
            randoms: self.randoms,
            using_ems: self.using_ems,
            using_etm: self.using_etm,
            transcript: self.transcript,
            suite: self.suite,
            server_cert: self.server_cert,
            must_issue_new_ticket: self.must_issue_new_ticket,
            hello: self.hello,
        }))
    }
}

/// The server's key exchange parameters and the signature over them, which
/// only plain SRP suites go without (RFC 5054 §2.7).
struct ServerKxDetails {
    params: ServerKxParams,
    sig: Option<DigitallySignedStruct>,
}

enum ServerKxParams {
    Ecdh(ServerEcdhParams),
    #[cfg(feature = "native")]
    Srp(crate::srp::ServerSrpParams),
    #[cfg(feature = "native")]
    Pwd(crate::pwd::ServerPwdParams),
}

impl ServerKxParams {
    /// The parameters as the ServerKeyExchange signature covers them.
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ecdh(params) => params.encode(out),
            #[cfg(feature = "native")]
            Self::Srp(params) => out.extend_from_slice(params.encoded()),
            // Never signed; for completeness. A decoded message's fields
            // each fit their one-byte length, so encoding cannot fail.
            #[cfg(feature = "native")]
            Self::Pwd(params) => {
                if let Ok(body) = params.server_kx() {
                    out.extend_from_slice(body.bytes());
                }
            }
        }
    }
}

/// Whether `suite` authenticates the server without a certificate: plain
/// SRP (RFC 5054 §2.7) and TLS-PWD (RFC 8492). The server sends no
/// Certificate, an unsigned ServerKeyExchange and no CertificateRequest.
fn is_certless(suite: &Tls12CipherSuite) -> bool {
    (suite.kx == KeyExchangeAlgorithm::SRP && suite.sign.is_empty())
        || suite.kx == KeyExchangeAlgorithm::ECCPWD
}

/// Whether a TLS 1.2 suite can authenticate an explicit certificate identity.
pub(super) fn authenticates_server_certificate(suite: &Tls12CipherSuite) -> bool {
    suite.psk.is_none() && !is_certless(suite)
}

/// Refuses an SRP or TLS-PWD suite we did not offer: one we have no
/// credentials for, or any in a build without SRP and TLS-PWD.
fn check_srp_selected(
    cx: &mut ClientContext<'_>,
    config: &ClientConfig,
    suite: &Tls12CipherSuite,
) -> Result<(), Error> {
    #[cfg(feature = "native")]
    let offered = match suite.kx {
        KeyExchangeAlgorithm::SRP => config.srp.is_some(),
        KeyExchangeAlgorithm::ECCPWD => config.pwd.is_some() && !cx.common.is_dtls(),
        _ => true,
    };
    #[cfg(not(feature = "native"))]
    let offered = {
        let _ = config;
        !matches!(
            suite.kx,
            KeyExchangeAlgorithm::SRP | KeyExchangeAlgorithm::ECCPWD
        )
    };
    if !offered {
        return Err(cx.common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::SelectedUnofferedCipherSuite,
        ));
    }
    Ok(())
}

struct ExpectServerKx {
    config: Arc<ClientConfig>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    randoms: ConnectionRandoms,
    using_ems: bool,
    using_etm: bool,
    transcript: HandshakeHash,
    suite: &'static Tls12CipherSuite,
    server_cert: ServerCertDetails,
    must_issue_new_ticket: bool,
    hello: ClientHelloDetails,
}

impl State<ClientConnectionData> for ExpectServerKx {
    fn handle(mut self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        let opaque_kx = require_handshake_msg!(
            m,
            HandshakeType::ServerKeyExchange,
            HandshakePayload::ServerKeyExchange
        )?;
        self.transcript.add_message(&m);

        let server_kx = match self.suite.kx {
            #[cfg(feature = "native")]
            KeyExchangeAlgorithm::SRP => srp::decode_server_kx(cx, self.suite, opaque_kx)?,
            #[cfg(feature = "native")]
            KeyExchangeAlgorithm::ECCPWD => pwd::decode_server_kx(cx, &self.config, opaque_kx)?,
            _ => {
                let decoded = opaque_kx.unwrap_given_kxa(self.suite.kx).map_err(|err| {
                    cx.common
                        .send_fatal_alert(AlertDescription::DecodeError, err)
                })?;
                let ServerKeyExchangeParams::Ecdh(params) = decoded.params;

                // RFC 8422 §5.4: the group must be one we offered.
                if self
                    .config
                    .find_kx_group(params.curve_params.named_group, ProtocolVersion::TLSv1_2)
                    .is_none()
                {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::SelectedUnofferedKxGroup,
                    ));
                }
                ServerKxDetails {
                    params: ServerKxParams::Ecdh(params),
                    sig: Some(decoded.dss),
                }
            }
        };

        Ok(Box::new(ExpectServerDoneOrCertReq {
            config: self.config,
            session_id: self.session_id,
            server_name: self.server_name,
            randoms: self.randoms,
            using_ems: self.using_ems,
            using_etm: self.using_etm,
            transcript: self.transcript,
            suite: self.suite,
            server_cert: self.server_cert,
            server_kx,
            must_issue_new_ticket: self.must_issue_new_ticket,
            hello: self.hello,
        }))
    }
}

struct ExpectServerDoneOrCertReq {
    config: Arc<ClientConfig>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    randoms: ConnectionRandoms,
    using_ems: bool,
    using_etm: bool,
    transcript: HandshakeHash,
    suite: &'static Tls12CipherSuite,
    server_cert: ServerCertDetails,
    server_kx: ServerKxDetails,
    must_issue_new_ticket: bool,
    hello: ClientHelloDetails,
}

impl ExpectServerDoneOrCertReq {
    fn certificate_request(
        mut self: Box<Self>,
        cx: &mut ClientContext<'_>,
        m: &Message<'_>,
        certreq: &crate::msgs::handshake::CertificateRequestPayload,
    ) -> NextStateOrError {
        // RFC 5246 §7.4.4: an anonymous server (plain SRP, RFC 5054 §2.7)
        // must not request client authentication.
        if is_certless(self.suite) {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::HandshakeFailure,
                PeerMisbehaved::CertificateRequestWithoutServerCertificate,
            ));
        }
        self.transcript.add_message(m);
        debug!("Got CertificateRequest {:?}", certreq);

        // RFC 5246 §7.4.4: the schemes must be non-empty (checked by the
        // codec). Schemes defined for TLS 1.3 only (ML-DSA and the legacy
        // schemes of RFC 9963) are not ones a TLS 1.2 CertificateVerify
        // can use, so the resolver and the key do not see them.
        let sigschemes: Vec<SignatureScheme> = certreq
            .sigschemes
            .iter()
            .copied()
            .filter(|scheme| !scheme.is_tls13_only())
            .collect();
        let client_auth = match cx.common.openpgp.is_some() {
            true => {
                openpgp::check_certificate_request(cx.common, certreq)?;
                openpgp::client_auth(&self.config, &certreq.certtypes, &sigschemes)
            }
            false => ClientAuthDetails::resolve(
                &*self.config.client_auth_cert_resolver,
                Some(&certreq.canames),
                Some(&certreq.certtypes),
                &sigschemes,
                None,
                None,
            ),
        };
        Ok(Box::new(ExpectServerDone {
            config: self.config,
            session_id: self.session_id,
            server_name: self.server_name,
            randoms: self.randoms,
            using_ems: self.using_ems,
            using_etm: self.using_etm,
            transcript: self.transcript,
            suite: self.suite,
            server_cert: self.server_cert,
            server_kx: self.server_kx,
            client_auth: Some(client_auth),
            must_issue_new_ticket: self.must_issue_new_ticket,
            hello: self.hello,
        }))
    }
}

impl State<ClientConnectionData> for ExpectServerDoneOrCertReq {
    fn handle(mut self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        // RFC 7924 §4.2: a CertificateRequest replaced by its fingerprint.
        if let Some(certreq) = cached_info::restored_certificate_request(
            cx.common,
            self.hello.cached_info.as_mut(),
            &m,
        )? {
            return self.certificate_request(cx, &m, &certreq);
        }
        match &m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateRequest(certreq)),
                ..
            } => self.certificate_request(cx, &m, certreq),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerHelloDone),
                ..
            } => Box::new(ExpectServerDone {
                config: self.config,
                session_id: self.session_id,
                server_name: self.server_name,
                randoms: self.randoms,
                using_ems: self.using_ems,
                using_etm: self.using_etm,
                transcript: self.transcript,
                suite: self.suite,
                server_cert: self.server_cert,
                server_kx: self.server_kx,
                client_auth: None,
                must_issue_new_ticket: self.must_issue_new_ticket,
                hello: self.hello,
            })
            .handle(cx, m),
            payload => Err(crate::check::inappropriate_handshake_message(
                payload,
                &[ContentType::Handshake],
                &[
                    HandshakeType::ServerHelloDone,
                    HandshakeType::CertificateRequest,
                ],
            )),
        }
    }
}

struct ExpectServerDone {
    config: Arc<ClientConfig>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    randoms: ConnectionRandoms,
    using_ems: bool,
    using_etm: bool,
    transcript: HandshakeHash,
    suite: &'static Tls12CipherSuite,
    server_cert: ServerCertDetails,
    server_kx: ServerKxDetails,
    client_auth: Option<ClientAuthDetails>,
    must_issue_new_ticket: bool,
    hello: ClientHelloDetails,
}

/// Sends our Certificate: `certkey`'s chain, or, when we negotiated an RFC
/// 7250 raw public key (`raw_key`), its key in the TLS 1.2 raw key form.
fn emit_certificate(
    transcript: &mut HandshakeHash,
    certkey: Option<&crate::sign::CertifiedKey>,
    raw_key: bool,
    common: &mut CommonState,
) {
    let payload = match raw_key {
        true => HandshakePayload::Unknown((
            HandshakeType::Certificate,
            Payload::new(encode_tls12_raw_key(
                certkey
                    .and_then(|ck| ck.cert.first())
                    .map(|key| key.as_ref()),
            )),
        )),
        false => HandshakePayload::Certificate(CertificateChain(
            certkey
                .map(|ck| {
                    ck.cert
                        .iter()
                        .map(|c| browntls_pki::CertificateDer::from_slice(c.as_ref()))
                        .collect()
                })
                .unwrap_or_default(),
        )),
    };
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(payload)),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
}

fn emit_client_kx(transcript: &mut HandshakeHash, pub_key: &[u8], common: &mut CommonState) {
    let ecdh = ClientEcdhParams {
        public: PayloadU8::new(pub_key.to_vec()),
    };
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ClientKeyExchange(Payload::new(ecdh.get_encoding())),
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
}

fn emit_certverify(
    transcript: &mut HandshakeHash,
    signer: &dyn crate::sign::Signer,
    common: &mut CommonState,
) -> Result<(), Error> {
    // RFC 5246 §7.4.8: the signature covers all handshake messages so far.
    let Some(message) = transcript.take_handshake_buf() else {
        return Err(Error::general(
            "TLS 1.2 client authentication needs the raw transcript",
        ));
    };
    let scheme = signer.scheme();
    // The key chose from a list without the TLS 1.3-only schemes (ML-DSA
    // and the legacy schemes of RFC 9963); a signer naming one anyway
    // ignored that list.
    if scheme.is_tls13_only() {
        return Err(common.send_fatal_alert(
            AlertDescription::InternalError,
            Error::general("signing key chose a TLS 1.3-only signature scheme"),
        ));
    }
    let sig = signer.sign(&message)?;
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::CertificateVerify(DigitallySignedStruct::new(scheme, sig)),
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
    Ok(())
}

fn emit_finished(
    secrets: &ConnectionSecrets,
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
) {
    let vh = transcript.current_hash();
    let verify_data = secrets.client_verify_data(&vh);
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::Finished(
            Payload::new(verify_data),
        ))),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, true);
}

struct ExpectNewTicket {
    next: ExpectCcs,
}

impl State<ClientConnectionData> for ExpectNewTicket {
    fn handle(
        mut self: Box<Self>,
        _cx: &mut ClientContext<'_>,
        m: Message<'_>,
    ) -> NextStateOrError {
        let nst: &NewSessionTicketPayload = require_handshake_msg!(
            m,
            HandshakeType::NewSessionTicket,
            HandshakePayload::NewSessionTicket
        )?;
        self.next.transcript.add_message(&m);
        if !nst.ticket.0.is_empty() {
            self.next.ticket = Some((nst.ticket.0.clone(), nst.lifetime_hint));
        }
        Ok(Box::new(self.next))
    }
}

struct ExpectCcs {
    config: Arc<ClientConfig>,
    secrets: ConnectionSecrets,
    resuming_session: Option<persist::Tls12ClientSessionValue>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    using_ems: bool,
    transcript: HandshakeHash,
    ticket: Option<(Vec<u8>, u32)>,
    resuming: bool,
    cert_verified: ServerCertVerified,
    sig_verified: HandshakeSignatureValid,
    cached_info: Option<ClientCachedInfo>,
}

impl State<ClientConnectionData> for ExpectCcs {
    fn expects_dtls12_ccs(&self) -> bool {
        true
    }

    fn handle(self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        match m.payload {
            MessagePayload::ChangeCipherSpec(..) => {}
            payload => {
                return Err(crate::check::inappropriate_message(
                    &payload,
                    &[ContentType::ChangeCipherSpec],
                ));
            }
        }
        // RFC 5246 §7.1: everything after this is protected.
        cx.common.start_decrypting_tls12();
        Ok(Box::new(ExpectFinished {
            config: self.config,
            secrets: self.secrets,
            resuming_session: self.resuming_session,
            session_id: self.session_id,
            server_name: self.server_name,
            using_ems: self.using_ems,
            transcript: self.transcript,
            ticket: self.ticket,
            resuming: self.resuming,
            cert_verified: self.cert_verified,
            sig_verified: self.sig_verified,
            cached_info: self.cached_info,
        }))
    }
}

struct ExpectFinished {
    config: Arc<ClientConfig>,
    secrets: ConnectionSecrets,
    resuming_session: Option<persist::Tls12ClientSessionValue>,
    session_id: SessionId,
    server_name: ServerName<'static>,
    using_ems: bool,
    transcript: HandshakeHash,
    ticket: Option<(Vec<u8>, u32)>,
    resuming: bool,
    cert_verified: ServerCertVerified,
    sig_verified: HandshakeSignatureValid,
    cached_info: Option<ClientCachedInfo>,
}

impl ExpectFinished {
    fn save_session(&mut self, cx: &mut ClientContext<'_>) {
        // RFC 8844 §5: nothing of a bound connection is used in another; a
        // PSK session is not resumed (see `crate::psk::tls12`).
        if self.config.revocation_enabled()
            || self.config.external_binding.is_some()
            || self.secrets.suite().psk.is_some()
        {
            return;
        }
        // RFC 5878 §2: an abbreviated handshake cannot carry supplemental
        // data, so a session that had some is not resumed; an OpenPGP
        // session would resume without its peer's certificate. RFC 8492:
        // TLS-PWD sessions are not resumed either (see crate::pwd).
        if !cx.data.supplemental.allows_resumption()
            || cx.common.openpgp.is_some()
            || self.secrets.suite().kx == KeyExchangeAlgorithm::ECCPWD
        {
            return;
        }
        // Without a replacement, keep the original ticket and its expiry.
        if cx.common.is_dtls() && self.resuming && self.ticket.is_none() {
            if let Some(value) = &self.resuming_session {
                self.config
                    .resumption
                    .store
                    .set_dtls12_session(self.server_name.clone(), value.clone());
            }
            return;
        }
        let (ticket, lifetime) = self.ticket.take().unwrap_or_default();
        // Without a session ID or ticket there is nothing to resume with.
        if self.session_id.is_empty() && ticket.is_empty() {
            debug!("Session not saved: server didn't allocate id or ticket");
            return;
        }
        let Ok(now) = self.config.current_time() else {
            return;
        };
        let cert_chain = cx.common.peer_certificates.clone().unwrap_or_default();
        let session_id = if cx.common.is_dtls() && !ticket.is_empty() {
            SessionId::empty()
        } else {
            self.session_id
        };
        let mut value = persist::Tls12ClientSessionValue::new(
            self.secrets.suite(),
            session_id,
            ticket,
            self.secrets.master_secret(),
            Arc::new(cert_chain),
            &self.config.session_binding(),
            now,
            lifetime,
            self.using_ems,
        );
        // RFC 5054 §2.5.1.1: an SRP session is bound to its user name.
        #[cfg(feature = "native")]
        if self.secrets.suite().kx == KeyExchangeAlgorithm::SRP {
            value.srp_username = self.config.srp.as_ref().map(|c| c.username().into());
        }
        value.common.bind_server_identity(
            &self.server_name,
            cx.data.service_identity.as_ref(),
            cx.common.matched_service_identity.as_ref(),
        );
        if cx.common.is_dtls() {
            value.set_dtls12();
            self.config
                .resumption
                .store
                .set_dtls12_session(self.server_name.clone(), value);
        } else {
            self.config
                .resumption
                .store
                .set_tls12_session(self.server_name.clone(), value);
        }
    }
}

impl State<ClientConnectionData> for ExpectFinished {
    fn handle(self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        let mut st = *self;
        let finished =
            require_handshake_msg!(m, HandshakeType::Finished, HandshakePayload::Finished)?;

        let vh = st.transcript.current_hash();
        let expect_verify_data = st.secrets.server_verify_data(&vh);
        if !constant_time_eq(&expect_verify_data, finished.bytes()) {
            return Err(cx
                .common
                .send_fatal_alert(AlertDescription::DecryptError, Error::DecryptError));
        }
        st.transcript.add_message(&m);
        // The server has proved it holds the TLS 1.2 PSK we named.
        cx.common.external_psk_confirmed = cx.common.tls12_psk.is_some();

        if st.resuming {
            // Abbreviated handshake: the server finished first; now we do.
            cx.common.send_change_cipher_spec();
            emit_finished(&st.secrets, &mut st.transcript, cx.common);
        }

        // RFC 7924 §7: messages received in full are cached only now that
        // the handshake has completed.
        if let Some(cached) = st.cached_info.take() {
            cached.handshake_completed(&st.config, &st.server_name);
        }
        st.save_session(cx);
        if let Some(group) = cx.common.negotiated_key_exchange_group() {
            st.config
                .resumption
                .store
                .set_kx_hint(st.server_name.clone(), group.name());
        }
        cx.common.start_traffic();

        Ok(Box::new(ExpectTraffic {
            secrets: st.secrets,
            hello_requests: 0,
            _cert_verified: st.cert_verified,
            _sig_verified: st.sig_verified,
            _resuming_session: st.resuming_session,
        }))
    }
}

struct ExpectTraffic {
    secrets: ConnectionSecrets,
    hello_requests: u8,
    _cert_verified: ServerCertVerified,
    _sig_verified: HandshakeSignatureValid,
    _resuming_session: Option<persist::Tls12ClientSessionValue>,
}

impl State<ClientConnectionData> for ExpectTraffic {
    fn handle(mut self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        match m.payload {
            MessagePayload::ApplicationData(payload) => cx.common.take_received_plaintext(payload),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::HelloRequest),
                ..
            } => {
                // RFC 5746 §4.2: we never renegotiate; say so and carry on.
                self.hello_requests = self.hello_requests.saturating_add(1);
                if self.hello_requests > MAX_HELLO_REQUESTS {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::UnexpectedMessage,
                        PeerMisbehaved::TooManyRenegotiationRequests,
                    ));
                }
                warning!("Refusing renegotiation request");
                cx.common
                    .send_warning_alert(AlertDescription::NoRenegotiation);
            }
            payload => {
                return Err(crate::check::inappropriate_handshake_message(
                    &payload,
                    &[ContentType::ApplicationData, ContentType::Handshake],
                    &[HandshakeType::HelloRequest],
                ));
            }
        }
        Ok(self)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.secrets.export_keying_material(output, label, context)
    }

    fn extract_secrets(&self) -> Result<PartiallyExtractedSecrets, Error> {
        self.secrets.extract_secrets(Side::Client)
    }
}
