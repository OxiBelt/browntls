//! The HelloRetryRequest of a TLS 1.3 server (RFC 9846 §4.1.4), with a
//! stateless cookie when one is configured (§4.3.2), and the DTLS cookie
//! exchange (RFC 9147 §5.1).

use alloc::boxed::Box;
use alloc::vec;

use super::early_data::{ExpectAndSkipRejectedEarlyData, max_early_data_size};
use super::flight::{HrrEch, emit_fake_ccs, emit_hello_retry_request, hello_retry_request};
use super::{CompleteClientHelloHandling, STATEFUL_COOKIE_LEN};
use crate::common_state::HandshakeKind;
use crate::crypto::SupportedKxGroup;
use crate::ech::server::ServerEch;
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::handshake::{ClientHelloPayload, SessionId};
use crate::msgs::message::Message;
use crate::server::cookie::{DtlsRetry, RetryCookie};
use crate::server::hs::{self, HandshakeHashOrBuffer, NextStateOrError, ServerContext};

impl CompleteClientHelloHandling {
    /// Answers `client_hello` (`chm`) with a HelloRetryRequest: for a share
    /// in `selected_kxg` when `group_named` (RFC 8446 §4.1.4: the client
    /// sent none), or only for the DTLS cookie (`cookie_required`, RFC 9147
    /// §5.1).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn retry(
        mut self,
        cx: &mut ServerContext<'_>,
        chm: &Message<'_>,
        client_hello: &ClientHelloPayload,
        selected_kxg: &'static dyn SupportedKxGroup,
        group_named: bool,
        early_data_requested: bool,
        cookie_required: bool,
    ) -> NextStateOrError {
        if self.done_retry {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::RefusedToFollowHelloRetryRequest,
            ));
        }
        self.transcript.add_message(chm);
        let client_hello_hash = self.transcript.current_hash();
        self.transcript.rollup_for_hrr();
        let rng = self.config.provider.secure_random;
        let ech = match &cx.data.ech {
            ServerEch::Accepted(_) | ServerEch::Backend => HrrEch::Confirm(client_hello.random.0),
            ServerEch::Rejected => {
                let mut random = [0u8; 8];
                rng.fill(&mut random)?;
                HrrEch::Random(random)
            }
            ServerEch::NotOffered => HrrEch::None,
        };
        // RFC 9846 §4.3.2: with a cookie sealer configured the retry is
        // stateless. Not when 0-RTT data follows the first ClientHello:
        // its records would reach a fresh connection ahead of the second
        // ClientHello, so that handshake stays with this connection. Nor
        // when the client offered ECH (RFC 9849), except for a DTLS
        // cookie after a rejection, which records the HelloRetryRequest's
        // random ECH extension: the HPKE context of an accepted offer
        // cannot be rebuilt from a cookie (§7.1), and a TLS server keeps
        // the connection anyway. Over DTLS the 0-RTT records of a retried
        // ClientHello are never read (no early key is installed), so they
        // do not stand in the way.
        let dtls_retry = cx.common.dtls.as_deref().map(|d| DtlsRetry {
            peer_address: d.peer_address().to_vec(),
            group_named,
            ech_rejected: match ech {
                HrrEch::Random(random) => Some(random),
                _ => None,
            },
        });
        let stateless_ech = match ech {
            HrrEch::None => true,
            HrrEch::Random(_) => dtls_retry.is_some(),
            HrrEch::Confirm(_) => false,
        };
        #[cfg(feature = "quic-extended-key-update")]
        let retry_tls_flags = client_hello
            .extensions
            .tls_flags
            .as_ref()
            .filter(|_| cx.common.is_quic())
            .cloned();
        let cookie = match &self.config.hello_retry_cookies {
            Some(sealer) if (!early_data_requested || dtls_retry.is_some()) && stateless_ech => {
                RetryCookie {
                    issued_at: match self.config.current_time() {
                        Ok(now) => now.as_secs(),
                        Err(err) => {
                            return Err(cx
                                .common
                                .send_fatal_alert(AlertDescription::InternalError, err));
                        }
                    },
                    suite: self.suite.common.suite,
                    group: selected_kxg.name(),
                    client_hello_hash: client_hello_hash.as_ref().to_vec(),
                    session_id: client_hello.session_id,
                    server_name: cx
                        .data
                        .sni
                        .as_ref()
                        .map(|name| name.as_ref().as_bytes().to_vec())
                        .unwrap_or_default(),
                    cert_with_extern_psk: client_hello.extensions.cert_with_extern_psk.is_some(),
                    #[cfg(feature = "quic-extended-key-update")]
                    tls_flags: retry_tls_flags.clone(),
                    dtls: dtls_retry,
                }
                .seal(&**sealer)
            }
            // RFC 9849 §7.1: an accepted offer keeps its HPKE context,
            // so this connection answers the second ClientHello. A DTLS
            // client still has to come back with a cookie (RFC 9147
            // §5.1), which only this connection checks.
            _ if cookie_required && matches!(ech, HrrEch::Confirm(_)) => {
                let mut cookie = vec![0u8; STATEFUL_COOKIE_LEN];
                rng.fill(&mut cookie)?;
                Some(cookie)
            }
            _ => None,
        };
        if cookie_required && cookie.is_none() {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::InternalError,
                Error::General("could not seal a DTLS HelloRetryRequest cookie".into()),
            ));
        }
        emit_hello_retry_request(
            &mut self.transcript,
            hello_retry_request(
                self.suite,
                client_hello.session_id,
                group_named.then(|| selected_kxg.name()),
                cookie.clone(),
                cx.common.is_dtls(),
            ),
            self.suite,
            ech,
            cx.common,
        )?;
        emit_fake_ccs(cx.common);
        cx.common.handshake_kind = Some(HandshakeKind::FullWithHelloRetryRequest);
        let skip_data_left = max_early_data_size(self.config.max_early_data_size);
        let next = Box::new(hs::ExpectClientHello {
            config: self.config,
            transcript: HandshakeHashOrBuffer::Hash(self.transcript),
            session_id: SessionId::empty(),
            done_retry: true,
            retry_cert_with_extern_psk: client_hello.extensions.cert_with_extern_psk.is_some(),
            #[cfg(feature = "quic-extended-key-update")]
            retry_tls_flags,
            retry_choice: Some(hs::RetryChoice {
                suite: self.suite,
                group: selected_kxg,
                group_named,
            }),
            sent_cookie: cookie,
            send_tickets: self.send_tickets,
        });
        // Early data sent behind that first ClientHello is unreadable
        // (no PSK was taken); skip it up to the announced limit. A DTLS
        // record layer drops such records itself.
        Ok(if early_data_requested && !cx.common.is_dtls() {
            Box::new(ExpectAndSkipRejectedEarlyData {
                skip_data_left,
                next,
            })
        } else {
            next
        })
    }
}
