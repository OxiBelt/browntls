//! The blocking DTLS adapters (`dtls::UdpServer`, `dtls::UdpClient`) over
//! loopback with mutual ML-DSA-87 authentication. The client's final
//! flight (its two-certificate chain, a 4627-byte signature and its
//! Finished) takes more than the ten records one transmission carries
//! (RFC 9147 §5.8.3): the rest leaves as the server acknowledges the
//! first part. A client that only sends after its handshake used to leave
//! that rest unsent, and the server's handshake never completed.

use std::net::UdpSocket;
use std::thread;

use browntls_core::dtls::{ServerEvent, UdpClient, UdpServer};

use super::*;

const DEADLINE: Duration = Duration::from_secs(20);

#[test]
fn a_send_only_ml_dsa_87_client_completes_the_servers_handshake() {
    let setup = Setup::new(Set::MlDsa87, true);
    let mut server_config = (*setup.server).clone();
    server_config.hello_retry_cookies = Some(crate::prov::Ticketer::new().unwrap());
    let mut server = UdpServer::new(
        Arc::new(server_config),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    )
    .unwrap();
    server.set_read_timeout(Some(DEADLINE));
    let address = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let ServerEvent::Connected(peer) = server.next_event().unwrap() else {
            panic!("expected a handshake");
        };
        let event = server.next_event().unwrap();
        assert!(
            matches!(event, ServerEvent::Received(from, ref data) if from == peer && data == b"one way"),
            "{event:?}"
        );
        server
            .connection(peer)
            .unwrap()
            .peer_certificates()
            .unwrap()
            .to_vec()
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(address).unwrap();
    socket.set_read_timeout(Some(DEADLINE)).unwrap();
    let mut client = UdpClient::connect(setup.client.clone(), server_name(), socket).unwrap();
    assert!(!client.connection().final_flight_unsent());
    assert_eq!(
        client.connection().protocol_version(),
        Some(ProtocolVersion::DTLSv1_3)
    );
    // The client never reads again.
    client.send(b"one way").unwrap();
    let client_chain = task.join().unwrap();
    assert_eq!(
        client_chain,
        Identity::new(Set::MlDsa87, Purpose::Client).served()
    );
    setup.assert_schemes(Set::MlDsa87);
}

/// The state the adapters wait on, at a fixed time: once the client read
/// the server's flight its handshake is complete, but ten records of its
/// final flight left and the rest waits for the server's ACK.
#[test]
fn an_ml_dsa_87_client_flight_leaves_in_parts() {
    let setup = Setup::new(Set::MlDsa87, true);
    let mut pair = Pair::new(&setup.client, &setup.server);
    let now = Duration::from_secs(1000);
    let mut sent = 0;
    while pair.client.is_handshaking() {
        let mut out = Vec::new();
        let mut to_server = Vec::new();
        while pair.client.write_datagram(&mut out, now).unwrap() {
            to_server.push(std::mem::take(&mut out));
        }
        for mut datagram in to_server {
            pair.server.read_datagram(&mut datagram, now).unwrap();
        }
        while pair.server.write_datagram(&mut out, now).unwrap() {
            let mut datagram = std::mem::take(&mut out);
            pair.client.read_datagram(&mut datagram, now).unwrap();
        }
    }
    assert!(pair.client.final_flight_unsent());
    let mut out = Vec::new();
    while pair.client.write_datagram(&mut out, now).unwrap() {
        sent += 1;
        out.clear();
    }
    // Ten datagrams of one record each at the default MTU.
    assert_eq!(sent, 10, "one transmission");
    assert!(pair.client.final_flight_unsent());
    assert!(pair.server.is_handshaking());
    assert!(!pair.server.final_flight_unsent(), "never a server's");

    // The server's ACK is lost: the timer releases the rest of the flight,
    // which then has all gone out once.
    let mut now = pair.client.next_timeout().expect("a retransmission timer");
    pair.client.handle_timeout(now).unwrap();
    while pair.client.write_datagram(&mut out, now).unwrap() {
        out.clear();
    }
    assert!(!pair.client.final_flight_unsent());
    // The next expiry retransmits it, which does not count as unsent.
    now = pair.client.next_timeout().expect("a retransmission timer");
    pair.client.handle_timeout(now).unwrap();
    assert!(pair.client.wants_write(now), "a retransmission is due");
    assert!(!pair.client.final_flight_unsent());
}
