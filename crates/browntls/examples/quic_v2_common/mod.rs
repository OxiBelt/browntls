use std::io;
use std::sync::Arc;

use browntls::crypto::native;
use browntls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use browntls::quic::{Connection, Level, Side, Version};
use browntls::{ClientConfig, RootCertStore, ServerConfig, version};

pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// The only transport parameter in this fixture is version_information.
// RFC 9368 §3 encodes the Chosen Version, then the Available Versions.
// Parameter ID and length fit in one QUIC variable-length integer each.
pub(super) const CLIENT_PARAMS: &[u8] = &[0x11, 12, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1];
pub(super) const SERVER_PARAMS: &[u8] = &[
    0x11, 12, 0x6b, 0x33, 0x43, 0xcf, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1,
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
}

impl CarrierState {
    pub(super) fn new(side: Side) -> Self {
        Self {
            side,
            version: Version::V1,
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

pub(super) fn report(client: &Connection, server: &Connection) -> Result<()> {
    for connection in [client, server] {
        if connection.original_version() != Version::V1 || connection.version() != Version::V2 {
            return Err(invalid("expected a v1 to v2 transition").into());
        }
    }
    if !ticket_received(client) {
        return Err(invalid("client received no post-handshake ticket").into());
    }
    println!("Both peers switched from QUIC v1 to v2 and the client received a ticket");
    Ok(())
}
