//! ML-DSA authentication across the providers on the transports other
//! than the buffered connection: the server's configuration is the
//! RustCrypto provider's with its ML-DSA support
//! (`rustcrypto::KEY_PROVIDER_WITH_ML_DSA` loads its key,
//! `rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13` is its client
//! verifier's table), the client's the native provider's (its key and its
//! server verifier). Each side thus verifies what the other provider
//! signed.

use std::sync::Arc;

use browntls_core::crypto::{CryptoProvider, rustcrypto};
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::{ServerConfig, SignatureScheme};

use crate::common::SchemeRecordingClientVerifier;
use crate::identity::{Identity, Setup, TLS13_ONLY, client_config};
use crate::ml_dsa::Set;
use crate::support::Purpose;

/// The RustCrypto provider with both halves of its ML-DSA support.
pub(crate) fn rustcrypto_opt_in() -> Arc<CryptoProvider> {
    let mut provider = rustcrypto::default_provider();
    provider.signature_verification_algorithms = rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13;
    provider.key_provider = rustcrypto::KEY_PROVIDER_WITH_ML_DSA;
    Arc::new(provider)
}

/// RustCrypto's client verifier for `client`'s root (client
/// authentication mandatory), recording the scheme of every signature.
fn rustcrypto_client_verifier(client: &Identity) -> Arc<SchemeRecordingClientVerifier> {
    let inner =
        WebPkiClientVerifier::builder_with_provider(client.chain.roots(), rustcrypto_opt_in())
            .build()
            .unwrap();
    let offer = rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13.supported_schemes();
    assert_eq!(inner.supported_verify_schemes(), offer);
    for scheme in [
        SignatureScheme::ML_DSA_44,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_87,
    ] {
        assert!(offer.contains(&scheme), "{scheme:?}");
    }
    SchemeRecordingClientVerifier::new(inner, &offer)
}

/// Mutual ML-DSA authentication of `set` with the server's side
/// RustCrypto's and the client's native; the client's certificate is
/// asked for after the handshake only if `after_handshake`. Also returns
/// the client's identity.
pub(crate) fn setup(set: Set, after_handshake: bool) -> (Setup, Identity) {
    let server_id = Identity::new(set, Purpose::Server);
    let client_id = Identity::new(set, Purpose::Client);
    let server_auth = server_id.server_verifier();
    let client_auth = rustcrypto_client_verifier(&client_id);
    let mut client = client_config(&server_auth, Some(&client_id), TLS13_ONLY);
    client.enable_post_handshake_auth = after_handshake;
    let mut server = ServerConfig::builder_with_provider(rustcrypto_opt_in())
        .with_protocol_versions(TLS13_ONLY)
        .unwrap()
        .with_client_cert_verifier(client_auth.clone())
        .with_single_cert(server_id.served(), server_id.private_key())
        .unwrap();
    server.request_client_auth_after_handshake = after_handshake;
    let setup = Setup {
        client: Arc::new(client),
        server: Arc::new(server),
        server_auth,
        client_auth: Some(client_auth),
        server_id,
    };
    (setup, client_id)
}
