// RFC 8844 `external_id_hash` and `external_session_id` over DTLS 1.3 and
// DTLS 1.2: the WebRTC binding of a DTLS association to the identity
// assertion and `tls-id` of its signaling. In DTLS 1.3 the server answers
// in EncryptedExtensions (§3.2, §4.3), in DTLS 1.2 in the ServerHello. A
// bound connection keeps no session for later (browntls's reading of §5,
// as over TLS).

use browntls_core::external_binding::{ExternalBinding, ExternalIdHash, ExternalSessionId};
use browntls_core::{AlertDescription, PeerIncompatible, PeerMisbehaved};

use super::*;

const EXT_EXTERNAL_ID_HASH: u16 = 0x0037;
const EXT_EXTERNAL_SESSION_ID: u16 = 0x0038;
/// `session_ticket` (RFC 5077), the DTLS 1.2 ticket offer.
const EXT_SESSION_TICKET: u16 = 0x0023;

/// A `tls-id`-like session identifier: `tag` padded to 24 bytes.
fn tls_id(tag: &str) -> ExternalSessionId {
    ExternalSessionId::new(format!("{tag:-<24}").as_bytes()).unwrap()
}

fn hash(byte: u8) -> ExternalIdHash {
    ExternalIdHash::from_sha256([byte; 32])
}

/// The bindings of the two ends of one signaled session.
fn bindings() -> (ExternalBinding, ExternalBinding) {
    let client = ExternalBinding {
        id_hash: Some(hash(1)),
        peer_id_hash: Some(hash(2)),
        session_id: Some(tls_id("client")),
        peer_session_id: Some(tls_id("server")),
        require_peer_support: false,
    };
    let server = ExternalBinding {
        id_hash: client.peer_id_hash,
        peer_id_hash: client.id_hash,
        session_id: client.peer_session_id.clone(),
        peer_session_id: client.session_id.clone(),
        require_peer_support: false,
    };
    (client, server)
}

fn configs(
    chain: &Chain,
    client: Option<ExternalBinding>,
    server: Option<ExternalBinding>,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut cc = client_config(chain);
    cc.external_binding = client;
    let mut sc = dtls_server_config(chain);
    sc.external_binding = server;
    (Arc::new(cc), Arc::new(sc))
}

/// The versions under test, with the version each negotiates.
fn versions() -> Vec<(dtls::Versions, ProtocolVersion)> {
    let mut out = vec![(dtls::Versions::V1_3, ProtocolVersion::DTLSv1_3)];
    if cfg!(feature = "tls12") {
        out.push((dtls::Versions::V1_2, ProtocolVersion::DTLSv1_2));
    }
    out
}

#[test]
fn matching_bindings_complete_and_are_reported() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (c, s) = bindings();
    let (cc, sc) = configs(&chain, Some(c), Some(s));
    for (versions, version) in versions() {
        let wire = Wire::default();
        let mut sim = wire.sim();
        let mut pair = pair_with(&cc, &sc, versions);
        pair.handshake(&mut sim).unwrap();
        assert_eq!(negotiated(&pair), version);
        let hello = wire.client_hello();
        assert_eq!(
            find(&hello, EXT_EXTERNAL_ID_HASH),
            Some(&hash(1).to_extension_data()[..])
        );
        assert_eq!(
            find(&hello, EXT_EXTERNAL_SESSION_ID),
            Some(&tls_id("client").to_extension_data()[..])
        );
        let server_hello = wire.server_hello();
        if version == ProtocolVersion::DTLSv1_3 {
            // RFC 8844 §3.2, §4.3: EncryptedExtensions, never the
            // ServerHello.
            assert!(find(&server_hello, EXT_EXTERNAL_ID_HASH).is_none());
            assert!(find(&server_hello, EXT_EXTERNAL_SESSION_ID).is_none());
        } else {
            assert_eq!(
                find(&server_hello, EXT_EXTERNAL_ID_HASH),
                Some(&hash(2).to_extension_data()[..])
            );
            assert_eq!(
                find(&server_hello, EXT_EXTERNAL_SESSION_ID),
                Some(&tls_id("server").to_extension_data()[..])
            );
        }
        assert_eq!(pair.client.peer_external_id_hash(), Some(&hash(2)));
        assert_eq!(
            pair.client.peer_external_session_id(),
            Some(&tls_id("server"))
        );
        assert_eq!(pair.server.peer_external_id_hash(), Some(&hash(1)));
        assert_eq!(
            pair.server.peer_external_session_id(),
            Some(&tls_id("client"))
        );
        pair.exchange(&mut sim, &format!("{version:?}"));
    }
}

#[test]
fn mismatches_fail_with_illegal_parameter() {
    let chain = server_chain(KeyType::EcdsaP256);
    let id_mismatch = Error::PeerMisbehaved(PeerMisbehaved::ExternalIdHashMismatch);
    let session_mismatch = Error::PeerMisbehaved(PeerMisbehaved::ExternalSessionIdMismatch);
    let (c, s) = bindings();
    // Which side detects what, and the binding that makes it so.
    let mut cases = Vec::new();
    let mut other = s.clone();
    other.peer_id_hash = Some(hash(9));
    cases.push((c.clone(), other, true, id_mismatch.clone()));
    let mut other = c.clone();
    other.session_id = Some(tls_id("someone else"));
    cases.push((other, s.clone(), true, session_mismatch.clone()));
    let mut other = s.clone();
    other.id_hash = Some(hash(9));
    cases.push((c.clone(), other, false, id_mismatch));
    let mut other = s.clone();
    other.session_id = Some(tls_id("someone else"));
    cases.push((c.clone(), other, false, session_mismatch));

    for (versions, version) in versions() {
        for (client, server, server_detects, error) in &cases {
            let (cc, sc) = configs(&chain, Some(client.clone()), Some(server.clone()));
            let mut pair = pair_with(&cc, &sc, versions);
            let (detected, alerted) = failed_handshake(&mut pair, *server_detects);
            assert_eq!(&detected, error, "{version:?}");
            // The other side learns why from the alert.
            assert_eq!(
                alerted,
                Err(Error::AlertReceived(AlertDescription::IllegalParameter)),
                "{version:?}"
            );
        }
    }
}

#[test]
fn a_silent_peer_is_accepted_unless_support_is_required() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (c, _) = bindings();
    for (versions, version) in versions() {
        // A server without a binding answers nothing; by default the client
        // goes on, and reports nothing.
        let (cc, sc) = configs(&chain, Some(c.clone()), None);
        let wire = Wire::default();
        let mut sim = wire.sim();
        let mut pair = pair_with(&cc, &sc, versions);
        pair.handshake(&mut sim).unwrap();
        assert!(find(&wire.server_hello(), EXT_EXTERNAL_ID_HASH).is_none());
        assert_eq!(pair.client.peer_external_id_hash(), None);
        assert_eq!(pair.client.peer_external_session_id(), None);
        pair.exchange(&mut sim, &format!("{version:?}"));

        // Required support refuses it.
        let mut strict = c.clone();
        strict.require_peer_support = true;
        let (cc, sc) = configs(&chain, Some(strict), None);
        let mut pair = pair_with(&cc, &sc, versions);
        match pair.handshake(&mut Sim::perfect()) {
            Err(Failure::Client(Error::PeerIncompatible(
                PeerIncompatible::ExternalIdHashExtensionRequired
                | PeerIncompatible::ExternalSessionIdExtensionRequired,
            ))) => {}
            other => panic!("{version:?}: {other:?}"),
        }
    }
}

#[test]
fn a_bound_connection_keeps_no_session() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (c, s) = bindings();
    let (cc, sc) = configs(&chain, Some(c), Some(s));
    for (versions, version) in versions() {
        for round in 0..2 {
            let wire = Wire::default();
            let mut sim = wire.sim();
            let mut pair = pair_with(&cc, &sc, versions);
            pair.handshake(&mut sim).unwrap();
            // Nothing to resume from, nothing offered (RFC 8844 §5 as
            // browntls reads it).
            assert_eq!(
                pair.client.handshake_kind(),
                Some(match version {
                    ProtocolVersion::DTLSv1_3 => HandshakeKind::FullWithHelloRetryRequest,
                    _ => HandshakeKind::Full,
                }),
                "{version:?} round {round}"
            );
            assert_eq!(pair.client.tls13_tickets_received(), 0);
            let hello = wire.client_hello();
            assert!(find(&hello, EXT_SESSION_TICKET).is_none());
            assert!(find(&hello, 0x0029).is_none(), "no pre_shared_key");
            pair.exchange(&mut sim, &format!("{version:?} round {round}"));
        }
    }
}
