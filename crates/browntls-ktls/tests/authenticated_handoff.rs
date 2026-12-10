//! Linux kernel TLS handoff after the authentication forms that the other
//! kTLS cases leave out, on the library's default provider (TLS 1.3 with
//! X25519MLKEM768 alone, ML-DSA on): mutual ML-DSA authentication
//! (`draft-ietf-tls-mldsa-06`) in the handshake, an ML-DSA-87 client
//! certificate asked for after the handshake (RFC 8446 §4.6.2), and the
//! RFC 9963 legacy RSASSA-PKCS1-v1_5 client signature in either place.
//! Each case runs through the blocking `KtlsStream` and the Tokio
//! `AsyncKtlsStream` (buffered and `browntls_tokio::unbuffered` streams),
//! checks what the kernel connection keeps of the authentication, and then
//! moves data both ways through the kernel.
//!
//! The identities come from the Tokio crate's test helpers
//! (`browntls-tokio/tests/mldsa/pki.rs` and
//! `browntls-tokio/tests/rsa_pkcs1_legacy/pki.rs`). The cases return early
//! when the kernel has no TLS support, as the other kTLS cases do.

#![cfg(all(target_os = "linux", feature = "native"))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use browntls_core as tls;

mod common;
#[path = "../../browntls-tokio/tests/rsa_pkcs1_legacy/pki.rs"]
mod legacy;
#[path = "../../browntls-tokio/tests/mldsa/pki.rs"]
mod mldsa;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::pki_types::CertificateDer;
use browntls_core::server::PostHandshakeAuthStatus;
use browntls_core::{
    ClientConfig, ClientConnection, CommonState, HandshakeKind, NamedGroup, ProtocolVersion,
    ServerConfig, ServerConnection, SignatureScheme,
};
use browntls_ktls::KtlsStream;
use common::{kernel_tls, localhost, pattern, read_n, tcp_pair};
use mldsa::{Identity, Purpose, SETS, Set};

/// How long a blocking socket waits for its peer before the case fails.
const WAIT: Duration = Duration::from_secs(30);

/// The bytes sent from the client to the server through the kernel: more
/// than a few records.
const REQUEST_LEN: usize = 100_000;

/// The schemes the verifiers recorded: the server's handshake signature
/// (checked by the client) and the client's ones (checked by the server).
type Seen = Box<dyn Fn() -> [Vec<SignatureScheme>; 2] + Send + Sync>;

/// The configurations of one case and what its authentication must show.
struct Case {
    name: &'static str,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    /// The certificates the server must keep for the client.
    client_chain: Vec<CertificateDer<'static>>,
    seen: Seen,
    expected: [Vec<SignatureScheme>; 2],
}

impl Case {
    /// Mutual ML-DSA authentication with keys of `set`, the client's in
    /// the handshake or, if `deferred`, only when asked after it.
    fn ml_dsa(set: Set, deferred: bool) -> Self {
        let server_id = Identity::new(set, Purpose::Server);
        let client_id = Identity::new(set, Purpose::Client);
        let server_auth = server_id.server_verifier();
        let client_auth = client_id.client_verifier();
        let mut client = ClientConfig::builder_with_provider(mldsa::opt_in())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(server_auth.clone())
            .with_client_auth_cert(client_id.chain(), client_id.private_key())
            .unwrap();
        let mut server = ServerConfig::builder_with_provider(mldsa::opt_in())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_auth.clone())
            .with_single_cert(server_id.chain(), server_id.private_key())
            .unwrap();
        client.enable_post_handshake_auth = deferred;
        server.request_client_auth_after_handshake = deferred;
        Self::new(
            match set {
                Set::MlDsa44 => "ML-DSA-44",
                Set::MlDsa65 => "ML-DSA-65",
                Set::MlDsa87 => "ML-DSA-87",
            },
            client,
            server,
            client_id.chain(),
            Box::new(move || [server_auth.seen(), client_auth.seen()]),
            [vec![set.scheme()], vec![set.scheme()]],
        )
    }

    /// An ECDSA P-256 server and an RSA client whose key signs with
    /// RSASSA-PKCS1-v1_5 only, accepted by a server opted in to the RFC
    /// 9963 legacy schemes; the client's certificate in the handshake or,
    /// if `deferred`, only when asked after it.
    fn legacy(deferred: bool) -> Self {
        let pki = legacy::pki();
        let server_auth = pki.server_verifier();
        let client_auth = pki.client_verifier(true);
        let mut client = pki.client_config(&server_auth);
        let mut server = pki.server_config(&client_auth);
        client.enable_post_handshake_auth = deferred;
        server.request_client_auth_after_handshake = deferred;
        Self::new(
            "RFC 9963 legacy RSA",
            client,
            server,
            pki.client_chain.clone(),
            Box::new(move || [server_auth.seen(), client_auth.seen()]),
            [
                vec![SignatureScheme::ECDSA_NISTP256_SHA256],
                vec![SignatureScheme::RSA_PKCS1_SHA512_LEGACY],
            ],
        )
    }

    /// Turns secret extraction on, which a kernel handoff needs.
    fn new(
        name: &'static str,
        mut client: ClientConfig,
        mut server: ServerConfig,
        client_chain: Vec<CertificateDer<'static>>,
        seen: Seen,
        expected: [Vec<SignatureScheme>; 2],
    ) -> Self {
        client.enable_secret_extraction = true;
        server.enable_secret_extraction = true;
        Self {
            name,
            client: Arc::new(client),
            server: Arc::new(server),
            client_chain,
            seen,
            expected,
        }
    }

    /// Each side verified exactly the expected signatures.
    fn assert_signatures(&self) {
        assert_eq!((self.seen)(), self.expected, "{}", self.name);
    }

    /// What a kernel connection keeps of the handshake: TLS 1.3 on the
    /// default hybrid group, a full handshake, and (on the server) the
    /// client's certificates.
    fn assert_kernel_state(&self, state: &CommonState, server: bool) {
        assert_eq!(
            state.protocol_version(),
            Some(ProtocolVersion::TLSv1_3),
            "{}",
            self.name
        );
        assert_eq!(state.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(
            state.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768),
            "{}",
            self.name
        );
        if server {
            assert_eq!(
                state.peer_certificates(),
                Some(&self.client_chain[..]),
                "{}",
                self.name
            );
        }
    }
}

fn blocking_pair() -> (TcpStream, TcpStream) {
    let (client, server) = tcp_pair();
    for tcp in [&client, &server] {
        tcp.set_read_timeout(Some(WAIT)).unwrap();
        tcp.set_write_timeout(Some(WAIT)).unwrap();
    }
    (client, server)
}

/// The server end of the data exchange through the kernel: reads the
/// client's request and answers.
fn serve(mut tls: impl Read + Write, name: &str) {
    let request = read_n(&mut tls, REQUEST_LEN).unwrap();
    assert!(
        request == pattern(REQUEST_LEN, 0x51),
        "{name}: request differs"
    );
    tls.write_all(b"kernel reply").unwrap();
}

/// The client end: sends the request, reads the answer.
fn request(mut tls: impl Read + Write, name: &str) {
    tls.write_all(&pattern(REQUEST_LEN, 0x51)).unwrap();
    let reply = read_n(&mut tls, 12).unwrap();
    assert_eq!(&reply, b"kernel reply", "{name}");
}

/// Both ends hand their connection to the kernel straight away: the
/// handshake, client authentication included, completes inside
/// `KtlsStream::new`.
fn blocking_handoff(case: &Case) {
    let (client_tcp, server_tcp) = blocking_pair();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            let conn = ServerConnection::new(case.server.clone()).unwrap();
            let tls = KtlsStream::new(conn, server_tcp).unwrap();
            case.assert_kernel_state(tls.kernel_connection().common_state(), true);
            serve(tls, case.name);
        });
        let conn = ClientConnection::new(case.client.clone(), localhost()).unwrap();
        let tls = KtlsStream::new(conn, client_tcp).unwrap();
        case.assert_kernel_state(tls.kernel_connection().common_state(), false);
        request(tls, case.name);
        server.join().unwrap();
    });
    case.assert_signatures();
}

/// The handshake runs in user space; then the server asks for the
/// client's certificate, both ends wait until the answer is verified, and
/// only then hand over.
fn blocking_handoff_after_request(case: &Case) {
    let (mut client_tcp, mut server_tcp) = blocking_pair();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            let mut conn = ServerConnection::new(case.server.clone()).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut server_tcp).unwrap();
            }
            assert!(conn.peer_certificates().is_none(), "{}", case.name);
            conn.request_client_auth().unwrap();
            while conn.post_handshake_auth_status() != Some(PostHandshakeAuthStatus::Authenticated)
            {
                while conn.wants_write() {
                    conn.write_tls(&mut server_tcp).unwrap();
                }
                assert_ne!(conn.read_tls(&mut server_tcp).unwrap(), 0, "{}", case.name);
                conn.process_new_packets().unwrap();
            }
            let tls = KtlsStream::new(conn, server_tcp).unwrap();
            case.assert_kernel_state(tls.kernel_connection().common_state(), true);
            serve(tls, case.name);
        });
        let mut conn = ClientConnection::new(case.client.clone(), localhost()).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut client_tcp).unwrap();
        }
        // The answer is queued once the request is processed; the handoff
        // writes it under the current keys.
        while conn.post_handshake_auth_responses() == 0 {
            assert_ne!(conn.read_tls(&mut client_tcp).unwrap(), 0, "{}", case.name);
            conn.process_new_packets().unwrap();
        }
        assert!(conn.wants_write(), "{}", case.name);
        let tls = KtlsStream::new(conn, client_tcp).unwrap();
        case.assert_kernel_state(tls.kernel_connection().common_state(), false);
        request(tls, case.name);
        server.join().unwrap();
    });
    case.assert_signatures();
}

/// Mutual ML-DSA authentication in the handshake, every parameter set,
/// then the blocking kernel streams.
#[test]
fn blocking_handoff_after_ml_dsa_mutual_authentication() {
    if !kernel_tls() {
        return;
    }
    for set in SETS {
        blocking_handoff(&Case::ml_dsa(set, false));
    }
}

/// An ML-DSA-87 client certificate asked for after the handshake, then
/// the blocking kernel streams.
#[test]
fn blocking_handoff_after_ml_dsa_87_post_handshake_authentication() {
    if !kernel_tls() {
        return;
    }
    blocking_handoff_after_request(&Case::ml_dsa(Set::MlDsa87, true));
}

/// RFC 9963 legacy client authentication, in the handshake and after it,
/// then the blocking kernel streams.
#[test]
fn blocking_handoff_after_legacy_rsa_client_authentication() {
    if !kernel_tls() {
        return;
    }
    blocking_handoff(&Case::legacy(false));
    blocking_handoff_after_request(&Case::legacy(true));
}

#[cfg(feature = "tokio")]
mod tokio_tests {
    use std::time::Duration;

    use super::common::{localhost, pattern, tcp_pair};
    use super::{Case, REQUEST_LEN};
    use crate::mldsa::Set;
    use browntls_core::client::ClientConnectionData;
    use browntls_core::server::{PostHandshakeAuthStatus, ServerConnectionData};
    use browntls_ktls::AsyncKtlsStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(60);

    fn tokio_pair() -> (TcpStream, TcpStream) {
        let (client, server) = tcp_pair();
        let to_tokio = |tcp: std::net::TcpStream| {
            tcp.set_nonblocking(true).unwrap();
            TcpStream::from_std(tcp).unwrap()
        };
        (to_tokio(client), to_tokio(server))
    }

    /// The data exchange through both kernel streams.
    async fn exchange(
        case: &Case,
        mut client: AsyncKtlsStream<ClientConnectionData>,
        mut server: AsyncKtlsStream<ServerConnectionData>,
    ) {
        case.assert_kernel_state(client.kernel_connection().common_state(), false);
        case.assert_kernel_state(server.kernel_connection().common_state(), true);
        let data = pattern(REQUEST_LEN, 0x52);
        let run = async {
            let (written, got) = tokio::join!(client.write_all(&data), async {
                let mut got = vec![0; REQUEST_LEN];
                server.read_exact(&mut got).await.map(|_| got)
            });
            written.unwrap();
            assert!(got.unwrap() == data, "{}: request differs", case.name);
            server.write_all(b"kernel reply").await.unwrap();
            let mut reply = [0; 12];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"kernel reply", "{}", case.name);
        };
        timeout(LIMIT, run)
            .await
            .expect("kernel exchange timed out");
        case.assert_signatures();
    }

    /// Hands both buffered streams over at once.
    async fn handoff(
        client: browntls_tokio::client::TlsStream<TcpStream>,
        server: browntls_tokio::server::TlsStream<TcpStream>,
    ) -> (
        AsyncKtlsStream<ClientConnectionData>,
        AsyncKtlsStream<ServerConnectionData>,
    ) {
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(
                AsyncKtlsStream::from_client(client),
                AsyncKtlsStream::from_server(server),
            )
        })
        .await
        .expect("kTLS handoff timed out");
        (client.unwrap(), server.unwrap())
    }

    async fn buffered_streams(
        case: &Case,
    ) -> (
        browntls_tokio::client::TlsStream<TcpStream>,
        browntls_tokio::server::TlsStream<TcpStream>,
    ) {
        let (c, s) = tokio_pair();
        let connector = browntls_tokio::TlsConnector::from(case.client.clone());
        let acceptor = browntls_tokio::TlsAcceptor::from(case.server.clone());
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
        })
        .await
        .expect("handshake timed out");
        (client.unwrap(), server.unwrap())
    }

    /// The server asks for the client's certificate in the middle of an
    /// application exchange, which ends only after the answer: the
    /// client's last message follows its Certificate, CertificateVerify
    /// and Finished.
    async fn post_handshake_auth(
        case: &Case,
        client: &mut browntls_tokio::client::TlsStream<TcpStream>,
        server: &mut browntls_tokio::server::TlsStream<TcpStream>,
    ) {
        let client_side = async {
            client.write_all(b"request\n").await.unwrap();
            client.flush().await.unwrap();
            let mut reply = [0; 6];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply\n");
            client.write_all(b"done").await.unwrap();
            client.flush().await.unwrap();
        };
        let server_side = async {
            let mut got = [0; 8];
            server.read_exact(&mut got).await.unwrap();
            server.get_mut().1.request_client_auth().unwrap();
            server.write_all(b"reply\n").await.unwrap();
            server.flush().await.unwrap();
            let mut done = [0; 4];
            server.read_exact(&mut done).await.unwrap();
            assert_eq!(&done, b"done");
        };
        timeout(LIMIT, async { tokio::join!(client_side, server_side) })
            .await
            .unwrap_or_else(|_| panic!("{}: the client never answered", case.name));
    }

    /// Mutual ML-DSA-87 authentication in the handshake, then the Tokio
    /// kernel streams from buffered streams.
    #[tokio::test]
    async fn tokio_handoff_after_ml_dsa_87_mutual_authentication() {
        if !super::kernel_tls() {
            return;
        }
        let case = Case::ml_dsa(Set::MlDsa87, false);
        let (client, server) = buffered_streams(&case).await;
        let (client, server) = handoff(client, server).await;
        exchange(&case, client, server).await;
    }

    /// The same from the streams of `browntls_tokio::unbuffered`.
    #[tokio::test]
    async fn tokio_unbuffered_handoff_after_ml_dsa_87_mutual_authentication() {
        if !super::kernel_tls() {
            return;
        }
        let case = Case::ml_dsa(Set::MlDsa87, false);
        let (c, s) = tokio_pair();
        let connector = browntls_tokio::unbuffered::TlsConnector::from(case.client.clone());
        let acceptor = browntls_tokio::unbuffered::TlsAcceptor::from(case.server.clone());
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
        })
        .await
        .expect("handshake timed out");
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(
                AsyncKtlsStream::from_unbuffered_client(client.unwrap()),
                AsyncKtlsStream::from_unbuffered_server(server.unwrap()),
            )
        })
        .await
        .expect("kTLS handoff timed out");
        exchange(&case, client.unwrap(), server.unwrap()).await;
    }

    /// A client certificate asked for after the handshake (ML-DSA-87, and
    /// the RFC 9963 legacy RSA key), verified before the Tokio kernel
    /// streams take over.
    #[tokio::test]
    async fn tokio_handoff_after_post_handshake_authentication() {
        if !super::kernel_tls() {
            return;
        }
        for case in [Case::ml_dsa(Set::MlDsa87, true), Case::legacy(true)] {
            let (mut client, mut server) = buffered_streams(&case).await;
            assert!(server.get_ref().1.peer_certificates().is_none());
            post_handshake_auth(&case, &mut client, &mut server).await;
            assert_eq!(
                server.get_ref().1.post_handshake_auth_status(),
                Some(PostHandshakeAuthStatus::Authenticated),
                "{}",
                case.name
            );
            assert_eq!(client.get_ref().1.post_handshake_auth_responses(), 1);
            let (client, server) = handoff(client, server).await;
            exchange(&case, client, server).await;
        }
    }

    /// RFC 9963 legacy client authentication in the handshake, then the
    /// Tokio kernel streams.
    #[tokio::test]
    async fn tokio_handoff_after_legacy_rsa_client_authentication() {
        if !super::kernel_tls() {
            return;
        }
        let case = Case::legacy(false);
        let (client, server) = buffered_streams(&case).await;
        let (client, server) = handoff(client, server).await;
        exchange(&case, client, server).await;
    }
}
