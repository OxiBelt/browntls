//! PSK selection on a TLS 1.3 server (RFC 9846 §4.3.11). It runs on the
//! ClientHello answered with a ServerHello and, without taking anything,
//! on a first ClientHello that a server hiding unknown identities answers
//! with a HelloRetryRequest (see `psk_hiding`).

use alloc::boxed::Box;

use super::super::common::client_revocation_enabled;
use super::super::hs::ServerContext;
use super::{CompleteClientHelloHandling, ticket, tls13_ticket_lifetime};
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::codec::Codec;
use crate::msgs::enums::PskKeyExchangeMode;
use crate::msgs::handshake::ClientHelloPayload;
use crate::msgs::message::Message;
use crate::msgs::persist::ServerSessionValue;
use crate::psk::{ExternalPsk, MAX_PSK_IDENTITIES_CONSIDERED, PskSecret};
use crate::sync::Arc;
use crate::tls13::key_schedule::{BinderLabel, Protocol};

/// What PSK selection chose.
pub(super) enum Selected {
    Nothing,
    /// The external PSK at `pos` in `external_psks`.
    External {
        pos: usize,
        secret: PskSecret,
    },
    /// A resumption ticket, at `index` in the offer.
    Resumption {
        index: usize,
        value: Box<ServerSessionValue>,
        /// The external PSK of the session, which still resolves.
        external: Option<Arc<ExternalPsk>>,
        obfuscated_ticket_age: u32,
        now: browntls_pki::UnixTime,
    },
}

impl CompleteClientHelloHandling {
    /// The first of the first `MAX_PSK_IDENTITIES_CONSIDERED` identities
    /// that names an external PSK or a resumption ticket usable with the
    /// suite we selected; only that PSK's binder is checked. With `peek`, a
    /// ticket in the session cache is looked at, not taken.
    pub(super) fn select_psk(
        &self,
        cx: &mut ServerContext<'_>,
        chm: &Message<'_>,
        client_hello: &ClientHelloPayload,
        peek: bool,
    ) -> Result<Selected, Error> {
        let cert_with_extern_psk_offered = client_hello.extensions.cert_with_extern_psk.is_some();
        if let Some(psk_offer) = &client_hello.extensions.preshared_key {
            let dhe_allowed = client_hello
                .extensions
                .psk_modes
                .as_ref()
                .is_some_and(|modes| modes.contains(&PskKeyExchangeMode::PSK_DHE_KE));
            if psk_offer.binders.len() != psk_offer.identities.len() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::PskExtensionWithMismatchedIdsAndBinders,
                ));
            }
            if dhe_allowed {
                for (i, psk_id) in psk_offer
                    .identities
                    .iter()
                    .enumerate()
                    .take(MAX_PSK_IDENTITIES_CONSIDERED)
                {
                    if let Some(pos) = self.external_psks.iter().position(|c| c.index == i) {
                        let candidate = &self.external_psks[pos];
                        if !candidate.compatible_with(self.suite) {
                            continue;
                        }
                        let Some(secret) = candidate.secret(&self.config.provider.cipher_suites)
                        else {
                            continue;
                        };
                        if !self.check_binder(
                            Protocol::of(cx.common),
                            self.suite,
                            chm,
                            secret.as_ref(),
                            candidate.binder_label(),
                            psk_offer.binders[i].as_ref(),
                        ) {
                            return Err(cx.common.send_fatal_alert(
                                if cert_with_extern_psk_offered {
                                    AlertDescription::IllegalParameter
                                } else {
                                    AlertDescription::DecryptError
                                },
                                PeerMisbehaved::IncorrectBinder,
                            ));
                        }
                        return Ok(Selected::External { pos, secret });
                    }
                    if cert_with_extern_psk_offered {
                        continue;
                    }
                    // External PSKs were considered above. Skip both
                    // ticket lookup and preview before a retry. RFC 9973
                    // ticket rejection is a separate, earlier check.
                    #[cfg(feature = "quic-extended-key-update")]
                    if cx.common.is_quic() && self.config.extended_key_update {
                        continue;
                    }
                    let Some(resume) =
                        self.attempt_tls13_ticket_decryption(&psk_id.identity.0, peek)
                    else {
                        continue;
                    };
                    // A ticket issued over the other protocol (TLS or DTLS)
                    // is not resumed: its binder would take the other label
                    // prefix (RFC 9147 §5.9).
                    let quic_version = cx
                        .common
                        .quic
                        .as_ref()
                        .map(|quic| quic.original_version())
                        .unwrap_or_default();
                    if resume.version != ticket::ticket_version(cx.common)
                        || resume.quic_version != quic_version
                    {
                        continue;
                    }
                    // Even a previous connection without a client
                    // certificate could bypass client authentication now.
                    if client_revocation_enabled(&self.config) && !resume.certificate_free {
                        continue;
                    }
                    let Some(prev_suite) = self
                        .config
                        .find_cipher_suite(resume.cipher_suite)
                        .and_then(|s| s.tls13())
                    else {
                        continue;
                    };
                    if self.suite.can_resume_from(prev_suite).is_none() || resume.sni != cx.data.sni
                    {
                        continue;
                    }
                    // A session established with an external PSK resumes
                    // only while that PSK still resolves, unchanged, and is
                    // usable on this connection (ALPN, server name, suite);
                    // `require_external_psk` passes over other sessions.
                    let resumed_external = match &resume.external_psk {
                        Some(binding) => {
                            let Some(psk) = self
                                .config
                                .external_psks
                                .as_ref()
                                .and_then(|resolver| resolver.resolve(&binding.identity))
                                .filter(|psk| {
                                    binding.matches(
                                        psk,
                                        &self.config.provider.cipher_suites,
                                        &resume.master_secret.0,
                                    ) && psk.usable_by_server(
                                        cx.data.sni.as_ref(),
                                        cx.common.alpn_protocol.as_deref(),
                                    ) && psk
                                        .cipher_suite()
                                        .is_none_or(|cs| cs == self.suite.common.suite)
                                })
                            else {
                                continue;
                            };
                            Some(psk)
                        }
                        None if self.config.require_external_psk => continue,
                        None => None,
                    };
                    // A PSK past the lifetime we announced for it is not
                    // offered resumption (RFC 9846 §4.7.1).
                    let now = self.config.current_time()?;
                    if now.as_secs().saturating_sub(resume.creation_time_sec)
                        > u64::from(tls13_ticket_lifetime(&self.config))
                    {
                        continue;
                    }
                    // Nor one past the deadline of a delegated credential
                    // that authenticated either side (RFC 9345).
                    if [
                        resume.delegated_credential_expiry,
                        resume.client_delegated_credential_expiry,
                    ]
                    .into_iter()
                    .flatten()
                    .any(|expiry| now >= expiry)
                    {
                        continue;
                    }
                    // A session whose client authenticated with a delegated
                    // credential keeps that authentication; only a
                    // configuration that accepts such credentials resumes
                    // it.
                    if resume.client_delegated_credential_expiry.is_some()
                        && !self.config.enable_delegated_credentials
                    {
                        continue;
                    }
                    if !self.check_binder(
                        Protocol::of(cx.common),
                        self.suite,
                        chm,
                        &resume.master_secret.0,
                        BinderLabel::Resumption,
                        psk_offer.binders[i].as_ref(),
                    ) {
                        return Err(cx.common.send_fatal_alert(
                            AlertDescription::DecryptError,
                            PeerMisbehaved::IncorrectBinder,
                        ));
                    }
                    return Ok(Selected::Resumption {
                        index: i,
                        value: Box::new(resume),
                        external: resumed_external,
                        obfuscated_ticket_age: psk_id.obfuscated_ticket_age,
                        now,
                    });
                }
            }
        }
        Ok(Selected::Nothing)
    }

    fn attempt_tls13_ticket_decryption(
        &self,
        ticket: &[u8],
        peek: bool,
    ) -> Option<ServerSessionValue> {
        // RFC 8844 §5: a bound connection resumes no session.
        if self.config.external_binding.is_some() {
            return None;
        }
        let mut plain = if self.config.ticketer.enabled() {
            self.config.ticketer.decrypt(ticket)?
        } else if peek {
            self.config.session_storage.get(ticket)?
        } else {
            self.config.session_storage.take(ticket)?
        };
        let value = ServerSessionValue::read_bytes(&plain).ok();
        crate::crypto::zeroize_vec(&mut plain);
        value
    }
}
