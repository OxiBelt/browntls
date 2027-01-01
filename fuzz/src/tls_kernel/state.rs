//! What a connection handed to the kernel keeps of its handshake, checked
//! against its userspace peer: the exporters, exported authenticators
//! (RFC 9261) and accessors.

use std::sync::OnceLock;

use browntls_core::client::ClientConnectionData;
use browntls_core::ech::EchStatus;
use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::kernel::KernelConnection;
use browntls_core::pki_types::CertificateDer;
use browntls_core::server::ServerConnectionData;
use browntls_core::sign::CertifiedKey;
use browntls_core::{Connection, Error, SideData};

use crate::input::Input;
use crate::tls_conn::setup::{Pki, server_name};

/// `length, label, context flag, context` (short fields): both sides
/// export, and give the same bytes. `healthy`: neither side has failed or
/// is still in its handshake.
pub(super) fn export<D: SideData>(
    conn: &KernelConnection<D>,
    peer: &Connection,
    healthy: bool,
    input: &mut Input<'_>,
) {
    let len = usize::from(input.byte());
    let label = input.short_field();
    let context = input.bool().then(|| input.short_field());
    let ours = conn.export_keying_material(vec![0u8; len], label, context);
    let theirs = peer.export_keying_material(vec![0u8; len], label, context);
    if healthy {
        assert_eq!(ours.is_ok(), theirs.is_ok(), "{ours:?} {theirs:?}");
        assert!(len != 0 || ours.is_err());
    }
    if let (Ok(ours), Ok(theirs)) = (&ours, &theirs) {
        assert_eq!(ours, theirs, "exporters differ");
    }
    let binding = conn.tls_exporter_channel_binding();
    if healthy {
        assert_eq!(binding, peer.tls_exporter_channel_binding());
        assert!(binding.is_ok(), "{binding:?}");
    }
    // Nothing here offers 0-RTT.
    assert!(
        conn.export_early_keying_material([0u8; 32], label, context)
            .is_err()
    );
}

/// The two sides' certified keys: (client, server).
fn keys() -> &'static (CertifiedKey, CertifiedKey) {
    static KEYS: OnceLock<(CertifiedKey, CertifiedKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let pki = Pki::get();
        let provider = crate::native_provider();
        let key = |chain: &[CertificateDer<'static>], key| {
            CertifiedKey::from_der(chain.to_vec(), key, &provider).expect("certified key")
        };
        (
            key(&pki.client_chain, pki.client_key()),
            key(&pki.server_chain, pki.server_key()),
        )
    })
}

/// Validates `answer` damaged at `damage`, which must fail, then intact.
fn check_answer(
    mut validate: impl FnMut(&[u8]) -> Result<Option<Vec<CertificateDer<'static>>>, Error>,
    answer: &[u8],
    damage: (u16, u8),
    chain: &[CertificateDer<'static>],
    healthy: bool,
) {
    let (at, xor) = damage;
    if xor != 0 {
        let mut damaged = answer.to_vec();
        let at = usize::from(at) % damaged.len();
        damaged[at] ^= xor;
        assert!(validate(&damaged).is_err(), "damaged authenticator");
    }
    let result = validate(answer);
    if healthy {
        let got = result.expect("a genuine authenticator");
        assert!(got.is_none_or(|got| got == chain), "another chain");
    }
    assert!(validate(answer).is_err(), "validated twice");
}

/// What `authenticate` reads: `direction, context (short field), damage`.
pub(super) struct Exchange<'a> {
    /// Bit 0: the kernel connection asks (otherwise the peer), bit 1: the
    /// one asked declines, bit 2: a server answers without being asked.
    flags: u8,
    context: &'a [u8],
    damage: (u16, u8),
    healthy: bool,
}

impl<'a> Exchange<'a> {
    pub(super) fn read(input: &mut Input<'a>, healthy: bool) -> Self {
        Self {
            flags: input.byte(),
            context: input.short_field(),
            damage: (input.u16(), input.byte()),
            healthy,
        }
    }

    fn kernel_asks(&self) -> bool {
        self.flags & 1 != 0
    }

    fn key<'k>(&self, key: &'k CertifiedKey) -> Option<&'k CertifiedKey> {
        (self.flags & 2 == 0).then_some(key)
    }

    fn spontaneous(&self) -> bool {
        self.flags & 4 != 0
    }
}

/// One exchange with `$client` and `$server` (either may be the kernel
/// connection): the client asks if `$client_asks`, otherwise the server.
macro_rules! exchange {
    ($client:expr, $server:expr, $client_asks:expr, $exchange:expr) => {{
        let (client, server, exchange) = ($client, $server, $exchange);
        let (client_key, server_key) = keys();
        let pki = Pki::get();
        let extensions = AuthenticatorRequestExtensions::default();
        if exchange.spontaneous() {
            if let Ok(answer) = server.authenticator(None, exchange.key(server_key)) {
                check_answer(
                    |answer| client.validate_authenticator(None, answer),
                    &answer,
                    exchange.damage,
                    &pki.server_chain,
                    exchange.healthy,
                );
            }
        } else if $client_asks {
            // Refused: a context used before.
            let Ok(request) = client.request_authenticator(exchange.context, &extensions) else {
                return;
            };
            if let Ok(answer) = server.authenticator(Some(&request), exchange.key(server_key)) {
                check_answer(
                    |answer| client.validate_authenticator(Some(&request), answer),
                    &answer,
                    exchange.damage,
                    &pki.server_chain,
                    exchange.healthy,
                );
            }
        } else {
            // Refused as well: a server that verifies no client.
            let Ok(request) = server.request_authenticator(exchange.context, &extensions) else {
                return;
            };
            if let Ok(answer) = client.authenticator(&request, exchange.key(client_key)) {
                check_answer(
                    |answer| server.validate_authenticator(&request, answer),
                    &answer,
                    exchange.damage,
                    &pki.client_chain,
                    exchange.healthy,
                );
            }
        }
    }};
}

pub(super) fn client_exchange(
    conn: &mut KernelConnection<ClientConnectionData>,
    peer: &mut Connection,
    exchange: &Exchange<'_>,
) {
    let Connection::Server(server) = peer else {
        unreachable!("a client's peer is a server")
    };
    exchange!(conn, server, exchange.kernel_asks(), exchange);
}

pub(super) fn server_exchange(
    conn: &mut KernelConnection<ServerConnectionData>,
    peer: &mut Connection,
    exchange: &Exchange<'_>,
) {
    let Connection::Client(client) = peer else {
        unreachable!("a server's peer is a client")
    };
    exchange!(client, conn, !exchange.kernel_asks(), exchange);
}

pub(super) fn client_accessors(conn: &KernelConnection<ClientConnectionData>) {
    // The configurations here use none of these features.
    assert_eq!(conn.ech_status(), EchStatus::NotOffered);
    assert!(!conn.is_early_data_accepted());
    assert!(conn.delegated_credential().is_none());
    assert!(conn.peer_transparency_info().is_none());
    assert!(conn.peer_transparency_status().is_none());
    let _ = conn.early_data_alpn();
    assert!(!conn.trusted_ca_keys_acknowledged());
    assert!(!conn.user_mapping_hint_sent());
    assert!(conn.peer_authorization_data().is_empty());
    let _ = conn.post_handshake_auth_responses();
}

pub(super) fn server_accessors(conn: &KernelConnection<ServerConnectionData>) {
    let name = server_name();
    assert_eq!(conn.server_name(), Some(&*name.to_str()));
    assert_eq!(conn.ech_status(), EchStatus::NotOffered);
    // Empty when a session was resumed: nothing here stores any.
    assert!(conn.received_resumption_data().is_none_or(<[u8]>::is_empty));
    assert!(conn.pwd_username().is_none());
    assert!(!conn.is_early_data_accepted());
    assert!(conn.user_mapping_hint().is_none());
    assert!(conn.peer_authorization_data().is_empty());
    if conn.post_handshake_auth_status().is_some() {
        assert!(conn.post_handshake_auth_offered());
    }
}
