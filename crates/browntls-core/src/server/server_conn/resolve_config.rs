//! A DTLS server connection whose configuration is chosen from its first
//! ClientHello ([`Settings::with_config_resolver`]).
//!
//! [`Settings::with_config_resolver`]: crate::dtls::Settings::with_config_resolver

use alloc::boxed::Box;

use super::{ClientHello, ProducesTickets, ServerConfig, ServerConnectionData, accept};
use crate::common_state::CommonState;
use crate::conn::{ConnectionCore, State};
use crate::dtls::ResolvesServerConfig;
use crate::enums::AlertDescription;
use crate::error::Error;
use crate::log::warning;
use crate::msgs::message::Message;
use crate::server::hs;
use crate::sync::Arc;

/// Waits for the first ClientHello, asks the resolver for a configuration
/// and hands the same message to [`hs::ExpectClientHello`] with it, so that
/// the handshake goes on as one created with that configuration.
///
/// A DTLS 1.2 ClientHello answered with a HelloVerifyRequest is not part of
/// the handshake (RFC 6347 §4.2.1: the transcript leaves both out), and
/// nothing ties the next one to it: that one is a first ClientHello again,
/// and the resolver chooses anew. Keeping the choice would let a client name
/// one server to get its configuration and another for the handshake.
pub(super) struct ResolveConfig {
    resolver: Arc<dyn ResolvesServerConfig>,
    /// The cookie sealer every configuration must share, when the server
    /// requires cookies.
    cookies: Option<Arc<dyn ProducesTickets>>,
}

impl ResolveConfig {
    pub(super) fn new(
        resolver: Arc<dyn ResolvesServerConfig>,
        cookies: Option<Arc<dyn ProducesTickets>>,
    ) -> Self {
        Self { resolver, cookies }
    }

    /// Checks the configuration chosen and applies it to the connection, as
    /// its constructor does with a fixed one.
    fn apply(&self, config: &ServerConfig, common: &mut CommonState) -> Result<(), Error> {
        if let Some(dtls) = &common.dtls {
            ConnectionCore::check_dtls_server_config(config, dtls)?;
        }
        if let Some(cookies) = &self.cookies
            && !config
                .hello_retry_cookies
                .as_ref()
                .is_some_and(|ours| Arc::ptr_eq(ours, cookies))
        {
            return Err(Error::General(
                "a resolved DTLS configuration must share the default one's hello_retry_cookies"
                    .into(),
            ));
        }
        config.apply_to(common)
    }
}

impl State<ServerConnectionData> for ResolveConfig {
    fn handle(
        self: Box<Self>,
        cx: &mut hs::ServerContext<'_>,
        message: Message<'_>,
    ) -> hs::NextStateOrError {
        let config = {
            let (payload, sig_schemes) = accept::check_client_hello(&message, cx)?;
            let hello = ClientHello::new(cx.data.sni.as_ref(), &sig_schemes, payload);
            self.resolver.resolve(hello)
        };
        let Some(config) = config else {
            return Err(cx.common.send_fatal_alert(
                cx.data.unserved_name_alert(),
                Error::general("no server configuration resolved"),
            ));
        };
        if let Err(err) = self.apply(&config, cx.common) {
            // A mistake of the application's, which it may only see as failed
            // handshakes otherwise.
            warning!("DTLS: the resolved server configuration was refused: {err}");
            cx.data.resolved_config_refused = true;
            return Err(cx
                .common
                .send_fatal_alert(AlertDescription::InternalError, err));
        }
        let next = Box::new(hs::ExpectClientHello::new(config)).handle(cx, message)?;
        // The handshake has a version from its first ClientHello on, but not
        // after a HelloVerifyRequest.
        if cx.common.negotiated_version.is_none() {
            cx.data.ech = Default::default();
            cx.common.handshake_kind = None;
            return Ok(self);
        }
        Ok(next)
    }
}
