//! Legacy client authentication across the providers on the transports
//! other than the buffered connection: the server is the RustCrypto
//! provider's, its client verifier built with RustCrypto's opt-in table
//! (`rustcrypto::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`), and the
//! client's legacy key is the native provider's
//! (`native::sign::any_rsa_pkcs1_legacy_type`): RustCrypto verifies the
//! native RSASSA-PKCS1-v1_5 signature.

use std::sync::Arc;

use browntls_core::crypto::{CryptoProvider, rustcrypto};
use browntls_core::server::danger::ClientCertVerifier as _;

use crate::identity::{
    OPT_IN_ORDER, Setup, TLS13_ONLY, client_config, client_verifier, default_provider,
    server_config, server_verifier,
};

/// The RustCrypto provider with its legacy opt-in table.
fn rustcrypto_opt_in() -> Arc<CryptoProvider> {
    let mut provider = rustcrypto::default_provider();
    provider.signature_verification_algorithms =
        rustcrypto::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY;
    Arc::new(provider)
}

/// Mandatory client authentication by a RustCrypto server with the
/// opt-in, of a native client with the legacy key; asked for after the
/// handshake only if `after_handshake`.
pub(crate) fn setup(after_handshake: bool) -> Setup {
    let server_auth = server_verifier(default_provider());
    let client_auth = client_verifier(rustcrypto_opt_in());
    let offer = client_auth.supported_verify_schemes();
    assert!(OPT_IN_ORDER.iter().all(|s| offer.contains(s)), "{offer:?}");
    let mut client = client_config(default_provider(), &server_auth, TLS13_ONLY);
    client.enable_post_handshake_auth = after_handshake;
    let mut server = server_config(rustcrypto_opt_in(), &client_auth, TLS13_ONLY);
    server.request_client_auth_after_handshake = after_handshake;
    Setup {
        client: Arc::new(client),
        server: Arc::new(server),
        server_auth,
        client_auth,
    }
}
