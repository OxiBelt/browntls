use std::io;
use std::sync::Arc;

use browntls::crypto::native;
use browntls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use browntls::quic::{Connection, Install, Level, PathMode, Side, Version};
use browntls::{ClientConfig, RootCertStore, ServerConfig, version};

pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// This fixture offers version_information and initial_max_path_id = 1
// (RFC 10069 §2.1). It models two authorized paths with nonempty CIDs.
// RFC 9368 §3 encodes the Chosen Version, then the Available Versions.
// Parameter ID and length fit in one QUIC variable-length integer each.
pub(super) const CLIENT_PARAMS: &[u8] = &[
    0x11, 12, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1, 0x3e, 1, 1,
];
pub(super) const SERVER_PARAMS: &[u8] = &[
    0x11, 12, 0x6b, 0x33, 0x43, 0xcf, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1, 0x3e, 1, 1,
];

pub(super) fn configs() -> Result<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = CertificateDer::from(identity.cert.der().to_vec());
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone())?;
    let provider = Arc::new(native::default_provider());
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    client.alpn_protocols = vec![b"quic-version-demo".to_vec()];
    server.alpn_protocols = client.alpn_protocols.clone();
    server.send_tls13_tickets = 1;
    Ok((Arc::new(client), Arc::new(server)))
}

pub(super) struct CarrierState {
    side: Side,
    pub(super) version: Version,
    pub(super) application: Option<Install>,
}

impl CarrierState {
    pub(super) fn new(side: Side) -> Self {
        Self {
            side,
            version: Version::V1,
            application: None,
        }
    }

    // The tags on the in-memory carrier model the version from the QUIC
    // packet header and the already reassembled CRYPTO encryption level.
    pub(super) fn observe(&mut self, level: Level, version: Version) -> io::Result<()> {
        if self.side == Side::Client && self.version == Version::V1 {
            if level != Level::Initial || version != Version::V2 {
                return Err(invalid("expected the first server Initial at v2"));
            }
            self.version = version;
        }
        if version != self.version {
            return Err(invalid("CRYPTO arrived at an unexpected QUIC version"));
        }
        Ok(())
    }

    // Exact comparison is enough for these two fixed parameter blocks.
    // A network transport needs full RFC 9000 and RFC 9368 validation.
    pub(super) fn validate(&mut self, params: &[u8]) -> bool {
        match self.side {
            Side::Client => self.version == Version::V2 && params == SERVER_PARAMS,
            Side::Server if params == CLIENT_PARAMS => {
                self.version = Version::V2;
                true
            }
            Side::Server => false,
        }
    }
}

pub(super) struct Flight {
    pub(super) level: Level,
    pub(super) version: Version,
    pub(super) bytes: Vec<u8>,
    pub(super) offset: usize,
}

impl Flight {
    pub(super) fn new(level: Level, version: Version, bytes: Vec<u8>) -> Self {
        Self {
            level,
            version,
            bytes,
            offset: 0,
        }
    }
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn ticket_received(connection: &Connection) -> bool {
    matches!(
        connection,
        Connection::Client(client) if client.tls13_tickets_received() > 0
    )
}

pub(super) fn report(
    client: &Connection,
    server: &Connection,
    a: &CarrierState,
    b: &CarrierState,
) -> Result<()> {
    for connection in [client, server] {
        if connection.is_handshaking()
            || connection.selected_suite_supports_multipath() != Some(true)
        {
            return Err(invalid("multipath keys unavailable").into());
        }
        if connection.original_version() != Version::V1 || connection.version() != Version::V2 {
            return Err(invalid("expected a v1 to v2 transition").into());
        }
    }
    if !ticket_received(client) {
        return Err(invalid("client received no post-handshake ticket").into());
    }
    // Both peers validated the exact parameter blocks and completed TLS.
    // Each authorized path starts its own packet number space. A transport
    // must advance each number and aggregate AEAD usage across both paths.
    let send = view(a)?;
    let recv = view(b)?;
    for path in [0, 1] {
        let mut payload = b"example".to_vec();
        let header = [0x40, path as u8 + 1, 0]; // 1-byte CID and packet number
        let tag = send.encrypt_in_place_for_path(path, 0, &header, &mut payload)?;
        payload.extend_from_slice(tag.as_ref());
        let plain = recv.decrypt_in_place_for_path(path, 0, &header, &mut payload)?;
        if plain != b"example" {
            return Err(invalid("unexpected 1-RTT data").into());
        }
    }
    println!("Opened 1-RTT packets on paths 0 and 1");
    println!("Both peers switched from QUIC v1 to v2 and the client received a ticket");
    Ok(())
}

fn view(state: &CarrierState) -> io::Result<browntls::quic::OneRttPacketKeys<'_>> {
    state
        .application
        .as_ref()
        .and_then(|keys| keys.one_rtt_packet_keys(PathMode::Multipath))
        .ok_or_else(|| invalid("missing 1-RTT keys"))
}
