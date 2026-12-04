//! Blocking loopback migration with one bounded server thread: header bit
//! 2 first restarts the client on its address (RFC 9147 §5.11), bit 3 asks
//! for spare CIDs that the socket replacement then uses (RFC 9147 §9).

use std::time::{Duration, Instant};

use browntls_core::dtls::{self, ServerEvent, UdpClient, UdpServer, rrc::Selection};

use super::{BUDGET, configs, loopback};

pub(super) fn exercise(header: u8) {
    let configs = configs(header, true, false);
    let settings = |len| {
        dtls::Settings::default()
            .with_return_routability_checks(dtls::ConnectionIdPolicy::new(len, true).unwrap())
    };
    let mut server =
        UdpServer::new_with_settings(configs.server.unwrap(), loopback(), settings(8)).unwrap();
    server.set_path_selection(if header & 1 == 0 {
        Selection::Basic
    } else {
        Selection::Enhanced
    });
    server.set_read_timeout(Some(Duration::from_millis(10)));
    server.set_handshake_timeout(BUDGET);
    let remote = server.socket().local_addr().unwrap();
    let socket = loopback();
    socket.connect(remote).unwrap();
    socket.set_read_timeout(Some(BUDGET)).unwrap();
    let original = socket.local_addr().unwrap();
    let restart = header & 4 != 0;
    let spares = header & 8 != 0;
    let replacement = loopback();
    replacement.connect(remote).unwrap();
    let migrated = replacement.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        let deadline = Instant::now() + BUDGET;
        let mut announced = false;
        let mut replaced = false;
        loop {
            assert!(Instant::now() < deadline, "migration server deadline");
            match server.next_event() {
                Ok(ServerEvent::Connected(peer)) => assert_eq!(peer, original),
                Ok(ServerEvent::Failed(peer, err)) => {
                    assert!(restart && !replaced && peer == original, "{err}");
                    replaced = true;
                }
                Ok(ServerEvent::Received(peer, data)) => {
                    assert_eq!(peer, original);
                    server.send_to(&data, peer).unwrap();
                }
                Ok(ServerEvent::Closed(peer)) => {
                    assert_eq!(peer, original);
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {}
                other => panic!("unexpected server event: {other:?}"),
            }
            if !announced && server.peer_addr(original) == Some(migrated) {
                server.send_to(b"validated", original).unwrap();
                announced = true;
            }
        }
        assert!(announced);
        assert_eq!(replaced, restart);
    });
    let config = configs.client.unwrap();
    let start = |socket| {
        let connection = dtls::ClientConnection::new_with_settings(
            config.clone(),
            super::setup::localhost(),
            settings(if header & 2 == 0 { 0 } else { 8 }),
        )
        .unwrap();
        let mut client = UdpClient::from_connection(connection, socket);
        client.set_read_timeout(Some(BUDGET));
        client.complete_handshake().unwrap();
        client.send(b"before").unwrap();
        let mut buffer = [0; 32];
        let len = client.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"before");
        client
    };
    let mut client = start(socket);
    if restart {
        // A new client on the same socket, without a close: its handshake
        // replaces the association once it completes.
        let (_, socket) = client.into_parts();
        client = start(socket);
        super::reached("restart");
    }
    let mut buffer = [0; 32];
    if spares {
        client.connection_mut().request_connection_ids(2).unwrap();
        while client.connection().spare_outbound_connection_ids() == 0 {
            client.send(b"spares").unwrap();
            let len = client.recv(&mut buffer).unwrap();
            assert_eq!(&buffer[..len], b"spares");
        }
    }
    let used = client
        .connection()
        .outbound_connection_id()
        .unwrap()
        .to_vec();
    drop(client.replace_socket(replacement).unwrap());
    // A spare, if there is one, replaces the ID that the old path used.
    let fresh = client.connection().outbound_connection_id().unwrap();
    assert_eq!(fresh != used, spares);
    if spares {
        super::reached("rotated");
    }
    client.send(b"candidate").unwrap();
    let len = client.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..len], b"validated");
    client.send(b"after").unwrap();
    let len = client.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..len], b"after");
    client.close().unwrap();
    thread.join().unwrap();
    super::reached("migration");
}
