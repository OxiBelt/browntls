//! Encrypted Client Hello (RFC 9849) over DTLS 1.3 (RFC 9147) with an
//! ML-DSA-87 server under the library's post-quantum defaults (see
//! `ech.rs`). The X25519MLKEM768 share does not fit the first datagram
//! with the ECH payload, so the client sends its first ClientHello without
//! one and the server asks for it with a HelloRetryRequest (RFC 9849
//! §6.1.5); the backend's ML-DSA Certificate and CertificateVerify then
//! cross the network in many fragments.

use std::cell::Cell;
use std::rc::Rc;

use browntls_core::ech::EchStatus;
use browntls_core::{HandshakeKind, NamedGroup};

use super::*;
use crate::ech::{CLASSICAL_NAME, EchSetup, ML_DSA_NAME, ech_keys};

#[test]
fn dtls13_ech_with_mutual_ml_dsa_87_authentication_and_a_lost_fragment() {
    let setup = EchSetup::new(Set::MlDsa87);
    let client_id = Identity::new(Set::MlDsa87, Purpose::Client);
    let client_auth = client_id.client_verifier();
    let keys = ech_keys(5, CLASSICAL_NAME);
    let client = Arc::new(setup.client(keys.ech_config_list(), Some(&client_id)));
    let server = Arc::new(setup.server(&keys, Some(client_auth.clone())));
    let mut pair = Pair::new(&client, &server);
    pair.set_mtu(512);
    // The sixth datagram of the server's handshake-epoch flight is lost:
    // the handshake completes only if its records are sent again.
    let seen = Rc::new(Cell::new(0));
    let counter = seen.clone();
    let mut net = Net::new(
        Link::perfect(),
        Link::new(move |_, datagram| {
            if handshake_epoch(datagram) {
                counter.set(counter.get() + 1);
            }
            counter.get() != 6 || !handshake_epoch(datagram)
        }),
    );
    pair.run(&mut net).unwrap();
    pair.assert_version(ProtocolVersion::DTLSv1_3);
    assert!(seen.get() > 6, "{}", seen.get());
    assert_eq!(pair.client.ech_status(), EchStatus::Accepted);
    assert_eq!(pair.server.ech_status(), EchStatus::Accepted);
    assert_eq!(pair.server.server_name(), Some(ML_DSA_NAME));
    assert_eq!(
        pair.client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        pair.client
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(setup.server_auth.seen(), [SignatureScheme::ML_DSA_87]);
    assert_eq!(client_auth.seen(), [SignatureScheme::ML_DSA_87]);
    assert_eq!(
        pair.client.peer_certificates().unwrap(),
        setup.ml_dsa.served()
    );
    assert_eq!(pair.server.peer_certificates().unwrap(), client_id.served());
    assert!(net.to_client.largest <= 512);
    pair.exchange(&mut net);
}

/// A stale configuration over DTLS: the client checks the ML-DSA-87
/// signature of the public name before it reports the retry
/// configurations.
#[test]
fn dtls13_ech_rejection_is_authenticated_with_the_public_names_ml_dsa_key() {
    let setup = EchSetup::new(Set::MlDsa87);
    let keys = ech_keys(6, ML_DSA_NAME);
    let stale = ech_keys(7, ML_DSA_NAME);
    let client = Arc::new(setup.client(stale.ech_config_list(), None));
    let server = Arc::new(setup.server(&keys, None));
    let mut pair = Pair::new(&client, &server);
    pair.client = dtls::ClientConnection::new(
        client,
        browntls_core::pki_types::ServerName::try_from(CLASSICAL_NAME).unwrap(),
    )
    .unwrap();
    let Err(Failure::Client(Error::RejectedEch(rejected))) = pair.run(&mut Net::perfect()) else {
        panic!("expected an authenticated rejection");
    };
    assert_eq!(pair.server.ech_status(), EchStatus::Rejected);
    assert_eq!(pair.server.server_name(), Some(ML_DSA_NAME));
    assert_eq!(setup.server_auth.seen(), [SignatureScheme::ML_DSA_87]);
    assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));
}
