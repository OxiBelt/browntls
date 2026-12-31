//! Bounds, timeouts and routing keys of the event server that a listener
//! changes. The driver owns the event server, so a change waits in shared
//! memory, one slot per setting, until the driver's next step.

use std::io;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use browntls_core::ServerConfig;
use browntls_core::dtls::{Acceptor, ConnectionIdRoutingKey, Settings};
use tokio::sync::Notify;

use super::super::server::UdpServer;
use super::{Arc, UdpListener};

/// What the listener set and the driver has not applied yet; the latest
/// value of each setting counts.
#[derive(Default)]
struct Changes {
    max_handshakes: Option<usize>,
    max_ech_retries: Option<usize>,
    ech_retry_timeout: Option<Duration>,
    handshake_timeout: Option<Duration>,
    connection_id_routing: Option<ConnectionIdRoutingKey>,
    #[cfg(feature = "ocsp")]
    revocation_fetcher: Option<Arc<crate::revocation::RevocationFetcher>>,
}

/// Shared by a listener and its driver.
pub(super) struct Control {
    changes: Mutex<Changes>,
    /// Apart from the driver's lifecycle wake, which interrupts a command
    /// under way: a change of settings must not.
    changed: Notify,
    /// What a routing key is checked against before it is handed over.
    config: Arc<ServerConfig>,
    settings: Settings,
}

// A listener stays unwind safe with its settings: a panic elsewhere leaves
// each change whole (see `Control::lock`), and nothing alters the rest.
impl UnwindSafe for Control {}
impl RefUnwindSafe for Control {}

impl Control {
    pub(super) fn new(config: Arc<ServerConfig>, settings: Settings) -> Self {
        Self {
            changes: Mutex::default(),
            changed: Notify::new(),
            config,
            settings,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Changes> {
        // Every update is one assignment: a panic elsewhere left it whole.
        self.changes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change(&self, change: impl FnOnce(&mut Changes)) {
        change(&mut self.lock());
        self.changed.notify_one();
    }

    /// Resolves once something changed since the last [`Self::apply`].
    pub(super) async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Hands what changed to the event server.
    pub(super) fn apply(&self, server: &mut UdpServer) {
        let changes = std::mem::take(&mut *self.lock());
        if let Some(timeout) = changes.handshake_timeout {
            server.set_handshake_timeout(timeout);
        }
        if let Some(timeout) = changes.ech_retry_timeout {
            server.set_ech_retry_timeout(timeout);
        }
        if let Some(max) = changes.max_handshakes {
            server.set_max_handshakes(max);
        }
        if let Some(max) = changes.max_ech_retries {
            server.set_max_ech_retries(max);
        }
        if let Some(key) = changes.connection_id_routing {
            // The listener checked it against these same settings; a refusal
            // would leave the key before it in use.
            let refused = server.set_connection_id_routing(key).is_err();
            debug_assert!(!refused, "a checked routing key was refused");
        }
        #[cfg(feature = "ocsp")]
        if let Some(fetcher) = changes.revocation_fetcher {
            server.set_revocation_fetcher(fetcher);
        }
    }
}

/// Settings of the event server that the driver runs.
///
/// Each call returns at once. The driver applies the change before it next
/// admits a client or waits for one, also when the call came before
/// [`SessionDriver::run`](super::SessionDriver::run); after that has ended
/// it has no effect.
impl UdpListener {
    /// Bounds the handshakes in progress (256 by default, at least one), as
    /// [`UdpServer::set_max_handshakes`]: a new one evicts the oldest, and
    /// a limit reduced below the current count evicts the oldest at once.
    /// [`SessionLimits`](super::SessionLimits) bounds the sessions.
    pub fn set_max_handshakes(&self, max: usize) {
        self.control.change(|c| c.max_handshakes = Some(max));
    }

    /// Sets the lifetime of the handshakes admitted from now on (30 seconds
    /// by default), as [`UdpServer::set_handshake_timeout`].
    pub fn set_handshake_timeout(&self, timeout: Duration) {
        self.control.change(|c| c.handshake_timeout = Some(timeout));
    }

    /// Bounds the unverified Encrypted Client Hello retries (16 by default,
    /// at least one), as [`UdpServer::set_max_ech_retries`]; they do not
    /// count against [`Self::set_max_handshakes`].
    pub fn set_max_ech_retries(&self, max: usize) {
        self.control.change(|c| c.max_ech_retries = Some(max));
    }

    /// Sets how long an unverified Encrypted Client Hello retry waits for
    /// the second ClientHello (10 seconds by default, or the handshake
    /// timeout if that is shorter), from the next retry on, as
    /// [`UdpServer::set_ech_retry_timeout`].
    pub fn set_ech_retry_timeout(&self, timeout: Duration) {
        self.control.change(|c| c.ech_retry_timeout = Some(timeout));
    }

    /// Issues the connection IDs of clients accepted from now on under
    /// `key`, for changing routing keys while serving, as
    /// [`UdpServer::set_connection_id_routing`]. Sessions keep issuing under
    /// the key that their handshake began with; see
    /// [`Acceptor::set_connection_id_routing`].
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the settings of this listener have no connection
    /// IDs of [`ConnectionIdRoutingKey::CID_LEN`] bytes; nothing changes
    /// then.
    pub fn set_connection_id_routing(&self, key: ConnectionIdRoutingKey) -> io::Result<()> {
        let settings = self.control.settings.clone();
        Acceptor::new_with_settings(
            self.control.config.clone(),
            settings.with_connection_id_routing(key.clone()),
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        self.control.change(|c| c.connection_id_routing = Some(key));
        Ok(())
    }

    /// Answers the live OCSP queries of the client certificate verifier
    /// with `fetcher`, from the next query on, as
    /// [`UdpServer::set_revocation_fetcher`]. Without one, a handshake that
    /// needs a lookup fails, and a post-handshake client authentication that
    /// needs one ends its session.
    #[cfg(feature = "ocsp")]
    pub fn set_revocation_fetcher(&self, fetcher: Arc<crate::revocation::RevocationFetcher>) {
        self.control
            .change(|c| c.revocation_fetcher = Some(fetcher));
    }
}
