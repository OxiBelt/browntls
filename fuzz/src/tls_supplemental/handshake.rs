//! TLS 1.2 handshakes that negotiate supplemental data.

use super::*;

/// A CA, a `localhost` server certificate and a client certificate, made
/// once per process.
pub(super) struct Pki {
    roots: Arc<RootCertStore>,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: Vec<u8>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: Vec<u8>,
}

fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("CA key");
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf = |name: &str, purpose| {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
            let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).expect("params");
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![purpose];
            let cert = params.signed_by(&key, &issuer).expect("certificate");
            (
                vec![CertificateDer::from(cert.der().to_vec())],
                key.serialize_der(),
            )
        };
        let (server_chain, server_key) =
            leaf("localhost", rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let (client_chain, client_key) =
            leaf("client.example", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_cert.der().to_vec()))
            .expect("root");
        Pki {
            roots: Arc::new(roots),
            server_chain,
            server_key,
            client_chain,
            client_key,
        }
    })
}

fn key(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
}

/// The hints a client draws from.
fn hint(selector: u8) -> Option<UpnDomainHint> {
    let (upn, domain) = match selector % 4 {
        0 => return None,
        1 => (Some("alice@corp.example"), None),
        2 => (None, Some("corp.example")),
        _ => (Some("bob@eu.corp.example"), Some("eu.corp.example")),
    };
    Some(UpnDomainHint::new(upn, domain).expect("a valid hint"))
}

/// What one handshake is made of.
#[derive(Clone, Copy, Debug)]
struct Case {
    /// The client's hint, by selector.
    hint: u8,
    /// The client has a certificate.
    client_cert: bool,
    /// The server accepts hints.
    accept: bool,
    /// The server asks for a certificate (0: no, 1: optional, 2:
    /// mandatory).
    client_auth: u8,
    unbuffered: bool,
    /// RFC 5878: the client's provided (low four bits) and accepted (high
    /// four bits) formats, then the server's.
    authz: [u8; 2],
}

impl Case {
    fn read(input: &mut Input) -> Self {
        let flags = input.byte();
        Self {
            hint: flags & 3,
            client_cert: flags & 4 != 0,
            accept: flags & 8 != 0,
            client_auth: (flags >> 4) % 3,
            unbuffered: flags & 0x40 != 0,
            authz: [0; 2],
        }
    }

    /// Whether the model says the hint reaches the server.
    fn hint_sent(&self) -> bool {
        hint(self.hint).is_some() && self.client_cert && self.accept && self.client_auth != 0
    }

    /// The formats the client sends and those the server sends: what one
    /// provides and the other accepts.
    fn authz_sent(&self) -> (u8, u8) {
        let [client, server] = self.authz;
        (client & (server >> 4) & 0x0f, server & (client >> 4) & 0x0f)
    }

    /// The data each side should report: (client's, server's).
    fn authz_expected(&self) -> (Vec<AuthorizationData>, Vec<AuthorizationData>) {
        let (from_client, from_server) = self.authz_sent();
        let samples = |mask, side| -> Vec<AuthorizationData> {
            authz::formats(mask)
                .into_iter()
                .map(|f| authz::sample(f, side))
                .collect()
        };
        (samples(from_server, 1), samples(from_client, 0))
    }

    /// Whether the session carried supplemental data, so is not resumed.
    fn negotiated(&self) -> bool {
        self.hint_sent() || self.authz_sent() != (0, 0)
    }

    /// Whether the handshake completes undisturbed.
    fn completes(&self) -> bool {
        self.client_auth != 2 || self.client_cert
    }

    fn client(&self) -> ClientConfig {
        let pki = pki();
        let builder = ClientConfig::builder_with_protocol_versions(&[&version::TLS12])
            .with_root_certificates(pki.roots.clone());
        let mut config = match self.client_cert {
            true => builder
                .with_client_auth_cert(pki.client_chain.clone(), key(&pki.client_key))
                .expect("client certificate"),
            false => builder.with_no_client_auth(),
        };
        config.user_mapping_hint = hint(self.hint);
        config.authz = authz::config(self.authz[0], self.authz[0] >> 4, 0);
        config
    }

    fn server(&self) -> ServerConfig {
        let pki = pki();
        let builder = ServerConfig::builder_with_protocol_versions(&[&version::TLS12]);
        let builder = match self.client_auth {
            0 => builder.with_no_client_auth(),
            n => {
                let verifier = WebPkiClientVerifier::builder(pki.roots.clone());
                let verifier = match n {
                    1 => verifier.allow_unauthenticated(),
                    _ => verifier,
                };
                builder.with_client_cert_verifier(verifier.build().expect("verifier"))
            }
        };
        let mut config = builder
            .with_single_cert(pki.server_chain.clone(), key(&pki.server_key))
            .expect("server certificate");
        config.accept_user_mapping = self.accept;
        config.authz = authz::config(self.authz[1], self.authz[1] >> 4, 1);
        config
    }
}

/// The SupplementalData handshake message type (RFC 4680 §2).
const SUPPLEMENTAL_DATA: u8 = 23;

/// Splits `buf` into whole records.
fn records(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 5 <= buf.len() {
        let len = usize::from(u16::from_be_bytes([buf[at + 3], buf[at + 4]]));
        let end = (at + 5 + len).min(buf.len());
        out.push(buf[at..end].to_vec());
        at = end;
    }
    out
}

/// Replaces the body of the SupplementalData record at the start of
/// `flight`, if there is one, with `body`; whether it changed anything.
fn replace_supplemental_data(flight: &mut Vec<u8>, body: &[u8]) -> bool {
    let mut parts = records(flight);
    let Some(first) = parts.first_mut() else {
        return false;
    };
    if first.len() < 9 || first[0] != 22 || first[5] != SUPPLEMENTAL_DATA {
        return false;
    }
    let body = &body[..body.len().min(0x3f00)];
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    record.push(SUPPLEMENTAL_DATA);
    record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    record.extend_from_slice(body);
    let changed = *first != record;
    *first = record;
    *flight = parts.concat();
    changed
}

fn send<A: browntls_core::SideData, B: browntls_core::SideData>(
    from: &mut browntls_core::ConnectionCommon<A>,
    to: &mut browntls_core::ConnectionCommon<B>,
    tamper: Option<&[u8]>,
) -> bool {
    let mut buf = Vec::new();
    while from.wants_write() {
        if from.write_tls(&mut buf).is_err() {
            break;
        }
    }
    let changed = tamper.is_some_and(|body| replace_supplemental_data(&mut buf, body));
    let mut rest = &buf[..];
    while !rest.is_empty() {
        match to.read_tls(&mut rest) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    changed
}

/// Runs a buffered handshake; whether both sides completed, and whether
/// the client's SupplementalData was replaced.
fn buffered(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    tamper: Option<&[u8]>,
) -> (bool, bool) {
    let mut tampered = false;
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return (true, tampered);
        }
        tampered |= send(client, server, tamper);
        if server.process_new_packets().is_err() {
            return (false, tampered);
        }
        send(server, client, None);
        if client.process_new_packets().is_err() {
            return (false, tampered);
        }
    }
    (
        !client.is_handshaking() && !server.is_handshaking(),
        tampered,
    )
}

/// Drives an unbuffered connection until it waits; appends what it sends
/// to `out`. `None` on an error.
fn pump<D: browntls_core::SideData>(
    conn: &mut browntls_core::unbuffered::UnbufferedConnectionCommon<D>,
    incoming: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<bool> {
    use browntls_core::unbuffered::ConnectionState;
    for _ in 0..64 {
        let status = conn.process_tls_records(incoming);
        let discard = status.discard;
        let mut done = None;
        match status.state.ok()? {
            ConnectionState::EncodeTlsData(mut e) => {
                let mut buf = vec![0u8; 0x1_0000];
                let n = e.encode(&mut buf).ok()?;
                out.extend_from_slice(&buf[..n]);
            }
            ConnectionState::TransmitTlsData(t) => t.done(),
            ConnectionState::BlockedHandshake => done = Some(false),
            ConnectionState::WriteTraffic(_) => done = Some(true),
            _ => return None,
        }
        incoming.drain(..discard);
        if done.is_some() {
            return done;
        }
    }
    None
}

/// Runs an unbuffered handshake; whether both sides completed.
fn unbuffered(
    client: &mut UnbufferedClientConnection,
    server: &mut UnbufferedServerConnection,
) -> bool {
    let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
    for _ in 0..8 {
        let Some(client_done) = pump(client, &mut to_client, &mut to_server) else {
            return false;
        };
        let Some(server_done) = pump(server, &mut to_server, &mut to_client) else {
            return false;
        };
        if client_done && server_done && to_server.is_empty() && to_client.is_empty() {
            return true;
        }
    }
    false
}

fn name() -> ServerName<'static> {
    ServerName::try_from("localhost").expect("name")
}

/// One handshake: a flags byte (see [`Case::read`]), a tamper flag and,
/// when set, the SupplementalData body to put in place of the client's
/// (16-bit-prefixed field), then the client's and the server's RFC 5878
/// format masks (see [`Case::authz`]).
pub(super) fn handshake(input: &mut Input) {
    let mut case = Case::read(input);
    let tamper = input.bool().then(|| input.field());
    case.authz = input.array();
    let client_config = Arc::new(case.client());
    let server_config = Arc::new(case.server());

    if case.unbuffered {
        let mut client = UnbufferedClientConnection::new(client_config, name()).expect("client");
        let mut server = UnbufferedServerConnection::new(server_config).expect("server");
        let ok = unbuffered(&mut client, &mut server);
        assert_eq!(ok, case.completes(), "{case:?}");
        if ok {
            assert_eq!(
                client.user_mapping_hint_sent(),
                case.hint_sent(),
                "{case:?}"
            );
            assert_eq!(
                server.user_mapping_hint(),
                hint(case.hint).filter(|_| case.hint_sent()).as_ref()
            );
            let (client_data, server_data) = case.authz_expected();
            assert_eq!(client.peer_authorization_data(), client_data, "{case:?}");
            assert_eq!(server.peer_authorization_data(), server_data, "{case:?}");
        }
        return;
    }

    for round in 0..2 {
        let mut client = ClientConnection::new(client_config.clone(), name()).expect("client");
        let mut server = ServerConnection::new(server_config.clone()).expect("server");
        let (ok, tampered) = buffered(&mut client, &mut server, tamper.filter(|_| round == 0));
        if tampered {
            // The transcripts differ, so the Finished messages (or the
            // CertificateVerify) cannot verify.
            assert!(!ok, "{case:?}");
            return;
        }
        assert_eq!(ok, case.completes(), "{case:?}");
        if !ok {
            return;
        }
        assert_eq!(
            client.user_mapping_hint_sent(),
            case.hint_sent(),
            "{case:?}"
        );
        assert_eq!(
            server.user_mapping_hint(),
            hint(case.hint).filter(|_| case.hint_sent()).as_ref()
        );
        let (client_data, server_data) = match client.handshake_kind() {
            // Nothing was agreed, or the session would not have been kept.
            Some(HandshakeKind::Resumed) => Default::default(),
            _ => case.authz_expected(),
        };
        assert_eq!(client.peer_authorization_data(), client_data, "{case:?}");
        assert_eq!(server.peer_authorization_data(), server_data, "{case:?}");
        // A session with supplemental data is not resumed.
        if round == 1 && case.negotiated() {
            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        }
    }
}

/// Handshake seeds across the negotiation matrix, buffered and
/// unbuffered, and with a replaced SupplementalData message.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for flags in [
        0x2f_u8, 0x1f, 0x27, 0x0f, 0x2d, 0x2b, 0x07, 0x6f, 0x5f, 0x4b, 0x23, 0x2c,
    ] {
        seeds.push(vec![1, flags, 0]);
    }
    // RFC 5878: each direction, both, and offers left unanswered.
    for (client, server) in [
        (0x21_u8, 0x42_u8),
        (0x0f, 0xf0),
        (0xf0, 0x0f),
        (0x35, 0x9a),
        (0x10, 0x01),
    ] {
        seeds.push(vec![1, 0x0c, 0, client, server]);
        seeds.push(vec![1, 0x4c, 0, client, server]);
    }
    let mut tampered = vec![1, 0x2f, 1];
    let body = [0u8, 0, 8, 0, 0, 0, 4, 0, 2, 0x40, 0];
    tampered.extend_from_slice(&(body.len() as u16).to_be_bytes());
    tampered.extend_from_slice(&body);
    seeds.push(tampered);
    seeds.push(vec![1, 0x2f, 1, 0, 0]);
    seeds
}
