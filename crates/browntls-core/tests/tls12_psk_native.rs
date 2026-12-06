//! The TLS 1.2 PSK cipher suites (RFC 4279, RFC 5487, RFC 5489, RFC 6655,
//! RFC 7905, RFC 8442) between a browntls client and server.
//!
//! This target runs the cases in `cases/tls12_psk.rs` with the native
//! provider; `tls12_psk.rs` runs them with the RustCrypto provider. The
//! cross-provider case at the end needs both providers.

#![cfg(all(feature = "native", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

include!("cases/tls12_psk.rs");

/// A native client with a RustCrypto server and the reverse, over the PSK
/// suites both providers have.
#[cfg(feature = "rustcrypto")]
#[test]
fn psk_suites_across_providers() {
    use browntls_core::crypto::rustcrypto;
    let chain = server_chain(KeyType::EcdsaP256);
    for suite in rustcrypto::TLS12_PSK_CIPHER_SUITES {
        let native_suite = *prov::TLS12_PSK_CIPHER_SUITES
            .iter()
            .find(|s| s.suite() == suite.suite())
            .unwrap();
        let mut rustcrypto_provider = rustcrypto::default_provider();
        rustcrypto_provider.kx_groups = rustcrypto::COMPAT_KX_GROUPS.to_vec();
        rustcrypto_provider.cipher_suites = vec![*suite];
        let mut native_provider = prov::default_provider();
        native_provider.cipher_suites = vec![native_suite];
        let providers = [Arc::new(native_provider), Arc::new(rustcrypto_provider)];
        for (c, s) in [(0, 1), (1, 0)] {
            let mut client_config = ClientConfig::builder_with_provider(providers[c].clone())
                .with_protocol_versions(&[&version::TLS12])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
                .with_no_client_auth();
            client_config.tls12_psks = vec![key(IDENTITY, &KEY)];
            let server_config = ServerConfig::builder_with_provider(providers[s].clone())
                .with_protocol_versions(&[&version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_tls12_psks_only(Arc::new(vec![key(IDENTITY, &KEY)]));
            let (mut client, mut server) = connect(client_config, server_config);
            do_handshake(&mut client, &mut server).unwrap();
            assert_psk_handshake(&client, &server, suite.suite());
            exchange_data(&mut client, &mut server);
        }
    }
}
