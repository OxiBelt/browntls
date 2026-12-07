//! How a TLS 1.3 server that needs a PSK hides which external PSK
//! identities it knows (see
//! [`ServerConfig::reveal_unknown_psk_identities`]).
//!
//! [`ServerConfig::reveal_unknown_psk_identities`]: crate::ServerConfig::reveal_unknown_psk_identities

use super::super::hs::ServerContext;
use super::CompleteClientHelloHandling;
use super::psk_select::Selected;
use crate::enums::AlertDescription;
use crate::error::{Error, PeerIncompatible};
use crate::msgs::enums::PskKeyExchangeMode;
use crate::msgs::handshake::ClientHelloPayload;
use crate::msgs::message::Message;
use crate::tls13::key_schedule::{BinderLabel, Protocol};

/// The key of the binder computed, and discarded, when no offered PSK is
/// selected (see `no_psk_selected_alert`).
const DECOY_PSK: [u8; 32] = [0; 32];

impl CompleteClientHelloHandling {
    /// The alert for a server that needs a PSK and selected none of those
    /// the client offered: `unknown_psk_identity` if
    /// `ServerConfig::reveal_unknown_psk_identities`, otherwise what a
    /// known identity with a wrong binder gets, `decrypt_error`
    /// (`illegal_parameter` with an RFC 9973 offer; RFC 9846 §6.2 allows
    /// either). The binder of the first identity is computed with a decoy
    /// key and thrown away, so that the work done is similar too (not the
    /// same: a real key may need an import step or another suite's hash).
    /// Without a PSK offer, `otherwise`.
    pub(super) fn no_psk_selected_alert(
        &self,
        cx: &ServerContext<'_>,
        client_hello: &Message<'_>,
        offer: &ClientHelloPayload,
        otherwise: AlertDescription,
    ) -> AlertDescription {
        let dhe_allowed = offer
            .extensions
            .psk_modes
            .as_ref()
            .is_some_and(|modes| modes.contains(&PskKeyExchangeMode::PSK_DHE_KE));
        let Some(psk_offer) = offer
            .extensions
            .preshared_key
            .as_ref()
            .filter(|_| dhe_allowed)
        else {
            return otherwise;
        };
        if self.config.reveal_unknown_psk_identities {
            return AlertDescription::UnknownPSKIdentity;
        }
        // The alert of a wrong binder, which RFC 9973 makes
        // illegal_parameter (see `handle_client_hello`).
        let alert = match offer.extensions.cert_with_extern_psk.is_some() {
            true => AlertDescription::IllegalParameter,
            false => AlertDescription::DecryptError,
        };
        if let Some(binder) = psk_offer.binders.first() {
            core::hint::black_box(self.check_binder(
                Protocol::of(cx.common),
                self.suite,
                client_hello,
                &DECOY_PSK,
                BinderLabel::External,
                binder.as_ref(),
            ));
        }
        alert
    }

    /// Whether this server needs a PSK (no certificate, or one of the
    /// requirements) and hides unknown identities
    /// (`ServerConfig::reveal_unknown_psk_identities` off).
    pub(super) fn hides_psk_identities(&self, has_certificate: bool) -> bool {
        !self.config.reveal_unknown_psk_identities
            && (!has_certificate
                || self.config.require_external_psk
                || self.config.require_cert_with_extern_psk)
    }

    /// Whether the client offered PSKs for `psk_dhe_ke`, the only mode we
    /// select one for.
    pub(super) fn offers_psk_dhe(client_hello: &ClientHelloPayload) -> bool {
        client_hello.extensions.preshared_key.is_some()
            && client_hello
                .extensions
                .psk_modes
                .as_ref()
                .is_some_and(|modes| modes.contains(&PskKeyExchangeMode::PSK_DHE_KE))
    }

    /// The error for a server that needs a PSK and selected none.
    pub(super) fn refuse_without_psk(
        &self,
        cx: &mut ServerContext<'_>,
        has_certificate: bool,
        chm: &Message<'_>,
        client_hello: &ClientHelloPayload,
    ) -> Error {
        let alert =
            self.no_psk_selected_alert(cx, chm, client_hello, AlertDescription::HandshakeFailure);
        cx.common.send_fatal_alert(
            alert,
            match has_certificate {
                false => PeerIncompatible::NoUsablePskForServerWithoutCertificate,
                true if self.config.require_external_psk => PeerIncompatible::ExternalPskRequired,
                true => PeerIncompatible::CertWithExternPskRequired,
            },
        )
    }

    /// On a server that hides unknown identities
    /// ([`Self::hides_psk_identities`]), runs PSK selection on a first
    /// ClientHello before answering it with a HelloRetryRequest, taking
    /// nothing: the suite of that request was narrowed by the first offered
    /// PSK we know (RFC 9846 §4.3.11), so a retry would tell a client
    /// whether we know it. A wrong binder fails now as it would after the
    /// retry, and an offer from which nothing would be selected is refused
    /// now with the same alert; a client that holds a key, or offered no
    /// PSK, gets the retry.
    pub(super) fn check_psk_before_retry(
        &self,
        cx: &mut ServerContext<'_>,
        has_certificate: bool,
        chm: &Message<'_>,
        client_hello: &ClientHelloPayload,
    ) -> Result<(), Error> {
        if self.done_retry
            || !self.hides_psk_identities(has_certificate)
            || !Self::offers_psk_dhe(client_hello)
        {
            return Ok(());
        }
        match self.select_psk(cx, chm, client_hello, true)? {
            Selected::Nothing => {
                Err(self.refuse_without_psk(cx, has_certificate, chm, client_hello))
            }
            _ => Ok(()),
        }
    }
}
