//! What earlier connections left in the session store: a session to offer
//! for resumption, and the key exchange group the server accepted last.

use alloc::boxed::Box;
use alloc::vec::Vec;

use browntls_pki::ServerName;

use super::super::super::{ClientConfig, ClientSessionStore};
use super::super::{ClientContext, ClientSessionValue};
use crate::common_state::KxState;
use crate::crypto::ActiveKeyExchange;
use crate::enums::ProtocolVersion;
use crate::error::Error;
use crate::log::debug;
use crate::msgs::persist::{Retrieved, Tls13ClientSessionValue};
#[cfg(feature = "tls12")]
use crate::suites::SupportedCipherSuite;
use crate::tls13::key_schedule::Protocol;

/// Looks up and validates a session to offer for `server_name`.
pub(super) fn find_session(
    server_name: &ServerName<'static>,
    config: &ClientConfig,
    cx: &mut ClientContext<'_>,
) -> Option<Retrieved<ClientSessionValue>> {
    // draft-ietf-tls-extended-key-update-14 §8: do not even take a
    // ticket from a potentially shared store, including on fallback.
    #[cfg(feature = "quic-extended-key-update")]
    if cx.common.is_quic() && config.extended_key_update {
        return None;
    }
    // RFC 8844 §5: a bound connection uses nothing from another one.
    if config.external_binding.is_some() {
        return None;
    }
    let now = config.current_time().ok()?;
    // RFC 9001 §4.2: QUIC uses TLS 1.3 only, so only its tickets resume;
    // so does DTLS 1.3, with its own tickets.
    let tls13_only = cx.common.is_quic()
        || cx
            .common
            .dtls
            .as_ref()
            .is_some_and(|d| !d.allows(ProtocolVersion::TLSv1_2))
        || super::super::explicit_identity_disallows_tls12_openpgp(
            config,
            cx.data.service_identity.is_some(),
            !cx.common.is_dtls(),
        );
    // RFC 9849 §6.1: an ECH offer is TLS 1.3 only and may not resume a
    // TLS 1.2 session. Such a session is not even looked up: its session
    // ID went out in the clear next to the hidden server name, so any use
    // of it in the outer ClientHello would link the two connections.
    #[cfg(feature = "tls12")]
    let ech_offer = matches!(config.ech_mode, Some(crate::ech::EchMode::Enable(_)));

    // Taking a ticket removes it from the store, which other clients may share.
    let found = (if config.supports_version(ProtocolVersion::TLSv1_3)
        && cx
            .common
            .dtls
            .as_ref()
            .is_none_or(|d| d.allows(ProtocolVersion::TLSv1_3))
    {
        take_tls13_ticket(
            &*config.resumption.store,
            server_name,
            Protocol::of(cx.common),
            cx.common
                .quic
                .as_ref()
                .map(|quic| quic.original_version())
                .unwrap_or_default(),
        )
    } else {
        None
    })
    .filter(|ticket| {
        !config.revocation_enabled()
            || (ticket.server_cert_chain().0.is_empty() && ticket.external_psk().is_some())
    })
    .map(ClientSessionValue::Tls13)
    .or_else(|| {
        #[cfg(feature = "tls12")]
        {
            if tls13_only
                || ech_offer
                || config.revocation_enabled()
                || config.resumption.tls12_resumption
                    == super::super::super::Tls12Resumption::Disabled
            {
                return None;
            }
            let store = &config.resumption.store;
            let (session, version) = if cx.common.is_dtls() {
                (store.dtls12_session(server_name), ProtocolVersion::DTLSv1_2)
            } else {
                (store.tls12_session(server_name), ProtocolVersion::TLSv1_2)
            };
            session
                .filter(|s| s.protocol_version() == version)
                .map(ClientSessionValue::Tls12)
        }
        #[cfg(not(feature = "tls12"))]
        {
            let _ = tls13_only;
            None
        }
    })
    .map(|value| Retrieved::new(value, now))?;

    if found.has_expired() {
        debug!("Not resuming expired session");
        return None;
    }

    let session = match &found.value {
        ClientSessionValue::Tls13(inner) => &inner.common,
        #[cfg(feature = "tls12")]
        ClientSessionValue::Tls12(inner) => &inner.common,
    };
    if !session.compatible_config(&config.session_binding())
        || !session.compatible_server_identity(server_name, cx.data.service_identity.as_deref())
    {
        debug!("Not resuming session: authentication policy differs");
        return None;
    }
    // OpenPGP sessions are not stored. A certificate-bearing TLS 1.2
    // session here was authenticated with X.509 and cannot be offered when
    // this ClientHello requires OpenPGP, even with a shared session store.
    #[cfg(feature = "tls12")]
    if let ClientSessionValue::Tls12(inner) = &found.value
        && crate::client::tls12::openpgp::blocks_x509_resumption(
            config,
            !cx.common.is_dtls(),
            cx.data.service_identity.is_some(),
            inner.suite(),
        )
    {
        debug!("Not resuming X.509 session: OpenPGP-only policy");
        return None;
    }
    // RFC 5054 §2.5.1.1: an SRP session resumes only for the user name it
    // was established with.
    #[cfg(feature = "tls12")]
    if let ClientSessionValue::Tls12(inner) = &found.value
        && inner.suite().kx == crate::crypto::KeyExchangeAlgorithm::SRP
        && inner.srp_username.as_deref() != srp_username(config)
    {
        debug!("Not resuming SRP session: other credentials");
        return None;
    }

    // A session authenticated with a delegated credential (RFC 9345) keeps
    // that authentication; only a configuration that accepts delegated
    // credentials may resume it.
    if matches!(
        &found.value,
        ClientSessionValue::Tls13(inner)
            if inner.delegated_credential_expiry().is_some() && !config.enable_delegated_credentials
    ) {
        debug!("Not resuming delegated-credential session: delegated credentials are disabled");
        return None;
    }

    if matches!(
        &found.value,
        ClientSessionValue::Tls13(inner) if inner.delegated_credential_expired_at(now)
    ) {
        debug!("Not resuming session authenticated by an expired delegated credential");
        return None;
    }

    let usable = match &found.value {
        ClientSessionValue::Tls13(inner) => {
            config.supports_version(ProtocolVersion::TLSv1_3)
                && config
                    .find_cipher_suite(inner.suite().common.suite)
                    .is_some()
        }
        #[cfg(feature = "tls12")]
        ClientSessionValue::Tls12(inner) => {
            config.supports_version(ProtocolVersion::TLSv1_2)
                && config
                    .find_cipher_suite(inner.suite().common.suite)
                    .is_some()
                && (!(config.require_ems || cx.common.is_dtls()) || inner.extended_ms())
                && (!cx.common.is_dtls()
                    || SupportedCipherSuite::from(inner.suite()).usable_for_dtls())
        }
    };
    if !usable {
        debug!("Not resuming session: incompatible with configuration");
        return None;
    }
    Some(found)
}

/// How many tickets of the other protocol [`take_tls13_ticket`] passes
/// over before giving up.
const MAX_SKIPPED_TICKETS: usize = 8;

/// Takes the newest TLS 1.3 ticket for `server_name` that was issued over
/// `protocol`.
///
/// TLS and DTLS connections may share a store, but a ticket is only offered
/// over the protocol it came from: its binder would take the other label
/// prefix (RFC 9147 §5.9) and fail the handshake. Tickets of the other
/// protocol taken on the way, up to [`MAX_SKIPPED_TICKETS`], are put back
/// in their order for later connections of their own.
pub(super) fn take_tls13_ticket(
    store: &dyn ClientSessionStore,
    server_name: &ServerName<'static>,
    protocol: Protocol,
    quic_version: crate::quic::Version,
) -> Option<Tls13ClientSessionValue> {
    let mut skipped = Vec::new();
    let mut found = None;
    while skipped.len() < MAX_SKIPPED_TICKETS {
        let Some(ticket) = store.take_tls13_ticket(server_name) else {
            break;
        };
        if ticket.protocol() == protocol && ticket.quic_version() == quic_version {
            found = Some(ticket);
            break;
        }
        skipped.push(ticket);
    }
    // The newest was taken first, so it goes back last.
    for ticket in skipped.into_iter().rev() {
        store.insert_tls13_ticket(server_name.clone(), ticket);
    }
    found
}

/// Picks the group for the initial key share: the one the server accepted
/// last time, or the provider's first TLS 1.3-capable group.
pub(super) fn initial_key_share(
    config: &ClientConfig,
    server_name: &ServerName<'static>,
    kx_state: &mut KxState,
) -> Result<Box<dyn ActiveKeyExchange>, Error> {
    let group = config
        .resumption
        .store
        .kx_hint(server_name)
        .and_then(|hint| config.find_kx_group(hint, ProtocolVersion::TLSv1_3))
        .or_else(|| {
            config
                .provider
                .kx_groups
                .iter()
                .copied()
                .find(|g| g.usable_for_version(ProtocolVersion::TLSv1_3))
        })
        .ok_or_else(|| Error::general("no key exchange group is usable for TLS 1.3"))?;
    *kx_state = KxState::Started(group);
    group.start()
}

/// The configured SRP user name, if any.
#[cfg(feature = "tls12")]
fn srp_username(config: &ClientConfig) -> Option<&str> {
    #[cfg(feature = "native")]
    {
        config.srp.as_ref().map(|c| c.username())
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = config;
        None
    }
}
