//! Bounded event sequences with caller-controlled progress and admission.
use super::{
    Arc, ClientConfig, Input, PrivateKeyDer, PrivatePkcs8KeyDer, ServerConfig, ServerName, pki,
    version,
};
use browntls_core::quic::{
    Acceptor, ClientConnection, Driver, Event, Level, ServerConnection, Version,
};
use browntls_core::revocation::RevocationResponse;

pub(super) fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = pki();
    let provider = Arc::new(crate::native_provider());
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(pki.roots.clone())
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            pki.chain.clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key.clone())),
        )
        .unwrap();
    assert!(client.supports_quic_multipath() && server.supports_quic_multipath());
    assert!(client.crypto_provider().supports_quic_multipath());
    (Arc::new(client), Arc::new(server))
}

pub(super) fn run(input: &mut Input) {
    let flags = input.byte();
    let (client, server) = configs();
    let v = if flags & 1 == 0 {
        Version::V1
    } else {
        Version::V2
    };
    let selected = if flags & 2 == 0 {
        Version::V2
    } else {
        Version::V1
    };
    let params = input.short_field();
    let mut c = Driver::client(
        ClientConnection::new(
            client,
            v,
            ServerName::try_from("localhost").unwrap(),
            params.to_vec(),
        )
        .unwrap(),
    )
    .unwrap();
    let Event::Write {
        level: Level::Initial,
        bytes,
    } = c.next_event().unwrap()
    else {
        panic!("ClientHello")
    };
    let mut s = if flags & 1 == 0 {
        let mut d = Driver::server(ServerConnection::new(server, v, vec![]).unwrap()).unwrap();
        assert!(matches!(d.next_event(), Ok(Event::Read(Level::Initial))));
        assert_eq!(d.read(Level::Initial, &bytes).unwrap(), bytes.len());
        d.set_version(selected).unwrap();
        d
    } else {
        let hello = Acceptor::new(v).read_hs(&bytes).unwrap().unwrap();
        Driver::accepted(hello, server, selected, vec![]).unwrap()
    };
    assert_eq!(c.selected_suite_supports_multipath(), None);
    assert_eq!(
        s.connection().fresh_quic_transport_parameters(),
        Some(params)
    );
    s.set_resumption_data(input.short_field()).unwrap();
    assert_eq!(s.connection().original_version(), v);
    assert_eq!(s.connection().version(), selected);
    assert!(matches!(s.next_event(),Ok(Event::ValidateParameters(p)) if p == params));
    if flags & 4 != 0 {
        assert!(s.validate_parameters(false).is_err());
        assert!(s.next_event().is_err());
        return;
    }
    s.validate_parameters(true).unwrap();
    c.set_version(selected).unwrap();
    assert!(
        c.resolve_peer_revocation(0, RevocationResponse::Unavailable)
            .is_err()
    );
    for _ in 0..8 {
        if !transfer(&mut c, &mut s, input) {
            return;
        }
        if !transfer(&mut s, &mut c, input) {
            return;
        }
    }
    for d in [&mut c, &mut s] {
        assert!(d.confirm_handshake().is_err());
        assert!(d.start_extended_key_update().is_err());
        assert!(d.confirm_extended_key_update(1).is_err());
        assert!(!d.discard_exporter(0));
    }
}

fn transfer(from: &mut Driver, to: &mut Driver, input: &mut Input) -> bool {
    for _ in 0..12 {
        match from.next_event().unwrap() {
            Event::Read(_) => return true,
            Event::Keys(_) | Event::HandshakeComplete => (),
            Event::ValidateParameters(_) => from.validate_parameters(true).unwrap(),
            Event::Revocation(_) => return false,
            Event::Write { level, bytes } => {
                let mut remaining = bytes.as_slice();
                for _ in 0..16 {
                    if remaining.is_empty() {
                        break;
                    }
                    match to.next_event().unwrap() {
                        Event::Read(l) => {
                            assert_eq!(level, l);
                            let size = match input.byte() {
                                0 => remaining.len(),
                                n => remaining.len().min(usize::from(n)),
                            };
                            let n = to.read(l, &remaining[..size]).unwrap();
                            assert!(n > 0 && n <= size);
                            remaining = &remaining[n..];
                        }
                        Event::ValidateParameters(_) => to.validate_parameters(true).unwrap(),
                        Event::Keys(_) | Event::HandshakeComplete => (),
                        _ => return false,
                    }
                }
                if !remaining.is_empty() {
                    return false;
                }
            }
        }
    }
    false
}
