//! Shared peer and record setup for kernel-handoff scheduling tests.

use std::sync::Arc;

use browntls_core::crypto::cipher::{OutboundChunks, OutboundPlainMessage, Tls13AeadAlgorithm};
use browntls_core::revocation::{RevocationDigests, RevocationPolicy};
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::{
    ClientConfig, ConnectionTrafficSecrets, ContentType, ExtractedSecrets, ProtocolVersion,
    ServerConfig,
};

use super::common::coop::RawPipe;
use super::common::{Pki, provider};

pub(crate) fn client_config(pki: &Pki) -> ClientConfig {
    let mut config = pki.client_config_with_cert(&browntls_core::version::TLS13);
    config.enable_post_handshake_auth = true;
    config.enable_secret_extraction = true;
    config
}

pub(crate) fn server_config(pki: &Pki) -> ServerConfig {
    #[cfg(feature = "native")]
    let digests = RevocationDigests::native();
    #[cfg(not(feature = "native"))]
    let digests = RevocationDigests::rustcrypto();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
        .with_revocation_policy(RevocationPolicy::new(digests).best_effort())
        .allow_unauthenticated()
        .build()
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&browntls_core::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
    config.request_client_auth_after_handshake = true;
    config.enable_secret_extraction = true;
    config
}

/// Queue authenticated empty records, then signal transport EOF. The peer
/// withholds its certificate response so handoff must read every record.
pub(crate) fn queue_empty_records_and_close(
    io: &RawPipe,
    secrets: ExtractedSecrets,
    algorithm: &'static dyn Tls13AeadAlgorithm,
    records: usize,
) -> usize {
    let (mut sequence, tx) = secrets.tx;
    let (key, iv) = match tx {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
        | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }
        | ConnectionTrafficSecrets::Aes128Ccm { key, iv } => (key, iv),
        _ => panic!("unsupported test cipher suite"),
    };
    let mut encrypter = algorithm.encrypter(key, iv);
    let mut wire = Vec::with_capacity(records * 22);
    for _ in 0..records {
        let message = OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: OutboundChunks::Single(&[]),
        };
        wire.extend(encrypter.encrypt(message, sequence).unwrap().encode());
        sequence += 1;
    }
    let len = wire.len();
    let mut outgoing = io.outgoing.lock().unwrap();
    outgoing.bytes.extend(wire);
    outgoing.closed = true;
    if let Some(waker) = outgoing.reader.take() {
        waker.wake();
    }
    len
}
