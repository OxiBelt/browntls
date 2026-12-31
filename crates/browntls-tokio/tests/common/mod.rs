//! Shared helpers: run-time generated certificates, configurations for
//! either provider, and transports that misbehave on purpose.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use browntls_core::crypto::CryptoProvider;
use browntls_core::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use browntls_core::{ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion};
use browntls_tokio::{TlsAcceptor, TlsConnector};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

pub mod coop;
pub mod gated;
pub mod server_early;
pub mod status;

/// The provider under test: the native one when built, else RustCrypto,
/// with every certificate suite and `COMPAT_KX_GROUPS` (the opt-in lists of
/// the earlier defaults), so that the cases cover TLS 1.2 and classical
/// peers. The library defaults (TLS 1.3 suites, X25519MLKEM768 alone) are
/// checked in browntls-core's `tests/default_policy.rs`; `hybrid_groups.rs`
/// runs the default suites over Tokio.
pub fn provider() -> Arc<CryptoProvider> {
    #[cfg(feature = "native")]
    use browntls_core::crypto::native as p;
    #[cfg(not(feature = "native"))]
    use browntls_core::crypto::rustcrypto as p;
    Arc::new(CryptoProvider {
        cipher_suites: p::ALL_CIPHER_SUITES.to_vec(),
        kx_groups: p::COMPAT_KX_GROUPS.to_vec(),
        ..p::default_provider()
    })
}

/// The protocol versions to run each case under.
pub fn versions() -> Vec<&'static SupportedProtocolVersion> {
    vec![
        &browntls_core::version::TLS13,
        #[cfg(feature = "tls12")]
        &browntls_core::version::TLS12,
    ]
}

/// A CA and a `localhost` server certificate it issued (ECDSA P-256).
pub struct Pki {
    pub ca: CertificateDer<'static>,
    pub ca_pem: String,
    pub server_chain: Vec<CertificateDer<'static>>,
    pub server_key: Vec<u8>,
    pub client_chain: Vec<CertificateDer<'static>>,
    pub client_key: Vec<u8>,
}

impl Pki {
    pub fn new() -> Self {
        Self::with_client_names(vec!["client.example".to_string()])
    }

    /// Like [`Self::new`], with a client certificate for `client_names`
    /// (many of them make a large certificate).
    pub fn with_client_names(client_names: Vec<String>) -> Self {
        Self::build(client_names, false)
    }

    /// Like [`Self::new`], with the `DelegationUsage` extension on both end
    /// entities, so that each can sign delegated credentials (RFC 9345).
    pub fn with_delegation() -> Self {
        Self::build(vec!["client.example".to_string()], true)
    }

    fn build(client_names: Vec<String>, delegation: bool) -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "browntls-tokio test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let ee_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ee_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        ee_params.is_ca = IsCa::NoCa;
        ee_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        ee_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        ee_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        if delegation {
            ee_params
                .custom_extensions
                .push(delegation_usage_extension());
        }
        let ee_cert = ee_params.signed_by(&ee_key, &issuer).unwrap();

        let client_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut client_params = CertificateParams::new(client_names).unwrap();
        client_params.is_ca = IsCa::NoCa;
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        client_params
            .distinguished_name
            .push(DnType::CommonName, "client.example");
        if delegation {
            client_params
                .custom_extensions
                .push(delegation_usage_extension());
        }
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

        let ca = CertificateDer::from(ca_cert.der().to_vec());
        Self {
            client_chain: vec![CertificateDer::from(client_cert.der().to_vec()), ca.clone()],
            client_key: client_key.serialize_der(),
            ca_pem: ca_cert.pem(),
            server_chain: vec![CertificateDer::from(ee_cert.der().to_vec()), ca.clone()],
            ca,
            server_key: ee_key.serialize_der(),
        }
    }

    pub fn server_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key.clone()))
    }

    pub fn client_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.client_key.clone()))
    }

    /// A server configuration that verifies client certificates from the CA.
    pub fn server_config_with_client_auth(
        &self,
        version: &'static SupportedProtocolVersion,
    ) -> ServerConfig {
        let verifier = browntls_core::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(self.roots()),
            provider(),
        )
        .build()
        .unwrap();
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.server_chain.clone(), self.server_key())
            .unwrap()
    }

    /// A client configuration that presents the client certificate.
    pub fn client_config_with_cert(
        &self,
        version: &'static SupportedProtocolVersion,
    ) -> ClientConfig {
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(self.roots())
            .with_client_auth_cert(self.client_chain.clone(), self.client_key())
            .unwrap()
    }

    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.clone()).unwrap();
        roots
    }

    pub fn server_config(&self, version: &'static SupportedProtocolVersion) -> ServerConfig {
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(self.server_chain.clone(), self.server_key())
            .unwrap()
    }

    pub fn client_config(&self, version: &'static SupportedProtocolVersion) -> ClientConfig {
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(self.roots())
            .with_no_client_auth()
    }

    pub fn acceptor(&self, version: &'static SupportedProtocolVersion) -> TlsAcceptor {
        TlsAcceptor::from(Arc::new(self.server_config(version)))
    }

    pub fn connector(&self, version: &'static SupportedProtocolVersion) -> TlsConnector {
        TlsConnector::from(Arc::new(self.client_config(version)))
    }
}

/// The `DelegationUsage` extension (RFC 9345 §4.2): OID
/// 1.3.6.1.4.1.44363.44 with a `NULL` value, non-critical.
pub fn delegation_usage_extension() -> rcgen::CustomExtension {
    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 44363, 44], vec![0x05, 0x00])
}

pub fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

/// The `browntls_core::Error` inside an `io::Error`, if any.
pub fn tls_error(err: &io::Error) -> Option<&browntls_core::Error> {
    err.get_ref()?.downcast_ref()
}

/// A transport that hands at most `chunk` bytes per call and answers every
/// other call with `Pending` (waking at once), to drive every partial-I/O
/// path in the stream.
pub struct Choppy {
    inner: DuplexStream,
    chunk: usize,
    read_tick: bool,
    write_tick: bool,
}

impl Choppy {
    pub fn new(inner: DuplexStream, chunk: usize) -> Self {
        Self {
            inner,
            chunk,
            read_tick: false,
            write_tick: false,
        }
    }
}

impl AsyncRead for Choppy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.read_tick = !self.read_tick;
        if self.read_tick {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let take = buf.remaining().min(self.chunk);
        let mut small = ReadBuf::new(buf.initialize_unfilled_to(take));
        let result = Pin::new(&mut self.inner).poll_read(cx, &mut small);
        let n = small.filled().len();
        buf.advance(n);
        result
    }
}

impl AsyncWrite for Choppy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_tick = !self.write_tick;
        if self.write_tick {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let take = buf.len().min(self.chunk);
        Pin::new(&mut self.inner).poll_write(cx, &buf[..take])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The read and write halves of a stream, whichever way it was split.
pub type Halves = (
    Pin<Box<dyn AsyncRead + Send>>,
    Pin<Box<dyn AsyncWrite + Send>>,
);

/// Splitting a stream either with its own `into_split` or with
/// `tokio::io::split`, so that a test can run over both kinds of halves.
pub trait SplitEither {
    fn split_either(self, native: bool) -> Halves;
}

macro_rules! impl_split_either {
    ($($stream:ty),*) => {$(
        impl<IO> SplitEither for $stream
        where
            IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        {
            fn split_either(self, native: bool) -> Halves {
                if native {
                    let (read, write) = self.into_split();
                    (Box::pin(read), Box::pin(write))
                } else {
                    let (read, write) = tokio::io::split(self);
                    (Box::pin(read), Box::pin(write))
                }
            }
        }
    )*};
}

impl_split_either!(
    browntls_tokio::client::TlsStream<IO>,
    browntls_tokio::server::TlsStream<IO>
);

/// Deterministic test data.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}
