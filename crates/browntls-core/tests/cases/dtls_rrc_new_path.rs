// What a server sends to a client's new path carries a CID that the client
// gave for it, never the one of the old path (RFC 9147 §9, RFC 9853 §9).

/// The server's records on the old path carry the ID used there, its
/// probes to the new one a spare the client issued; the spare is the ID in
/// use once the new path is adopted, and one taken for a path given up is
/// not used again.
#[cfg(feature = "std")]
#[test]
fn a_new_client_path_gets_a_fresh_client_cid() {
    use dtls::rrc::{Message, MessageType, Selection};
    use dtls::{ConnectionIdUsage, UdpPathValidation};
    use std::net::SocketAddr;

    let old = SocketAddr::from(([127, 0, 0, 1], 42000));
    let new = SocketAddr::from(([127, 0, 0, 1], 42001));
    let third = SocketAddr::from(([127, 0, 0, 1], 42002));
    for selection in [Selection::Basic, Selection::Enhanced] {
        let mut pair = cid_pair(rrc_settings(8, true), rrc_settings(8, true));
        let mut sim = Sim::perfect();
        pair.handshake(&mut sim).unwrap();
        pair.client
            .issue_connection_ids(2, ConnectionIdUsage::Spare)
            .unwrap();
        pair.run(&mut sim, settled).unwrap();
        assert_eq!(pair.server.spare_outbound_connection_ids(), 2);
        let first = pair.server.outbound_connection_id().unwrap().to_vec();
        let mut paths = UdpPathValidation::new(&pair.server, old, selection).unwrap();
        let mut now = sim.now;

        // The client's records from `source`, fed to the server's paths;
        // returns what the server sent, by destination.
        let feed = |pair: &mut Pair,
                    paths: &mut UdpPathValidation,
                    mut datagram: Vec<u8>,
                    source: SocketAddr,
                    now: Duration| {
            let received = pair.server.read_datagram(&mut datagram, now).unwrap();
            let mut sent = Vec::new();
            paths
                .input(
                    &mut pair.server,
                    &received,
                    &datagram,
                    source,
                    now,
                    &mut |data, peer| sent.push((peer, data.to_vec())),
                )
                .unwrap();
            sent
        };
        // The client's view of a server RRC datagram: its CID (right after
        // the unified header's first byte) and its message.
        let open = |pair: &mut Pair, mut data: Vec<u8>, now: Duration| {
            let cid = data[1..9].to_vec();
            let received = pair.client.read_datagram(&mut data, now).unwrap();
            let range = received.authenticated_records()[0]
                .rrc_payload_range()
                .unwrap();
            let message = Message::decode(&data[range]).unwrap().unwrap();
            assert_eq!(message.kind, MessageType::Challenge);
            (cid, message)
        };
        let poll = |pair: &mut Pair, paths: &mut UdpPathValidation, now: Duration| {
            let mut sent = Vec::new();
            paths
                .poll(&mut pair.server, now, &mut |data, peer| {
                    sent.push((peer, data.to_vec()));
                })
                .unwrap();
            sent
        };

        let mut data = Vec::new();
        pair.client.send(b"from the new path", &mut data).unwrap();
        assert!(feed(&mut pair, &mut paths, data, new, now).is_empty());
        assert_eq!(paths.pending(), Some(new));
        let mut sent = poll(&mut pair, &mut paths, now);
        if selection == Selection::Enhanced {
            // The old path's probe: under the old path's ID.
            let (peer, data) = sent.pop().unwrap();
            assert_eq!(peer, old);
            let (cid, challenge) = open(&mut pair, data, now);
            assert_eq!(cid, first);
            let mut drop = Vec::new();
            pair.client
                .send_rrc(
                    &Message {
                        kind: MessageType::Drop,
                        ..challenge
                    },
                    &mut drop,
                )
                .unwrap();
            assert!(feed(&mut pair, &mut paths, drop, old, now).is_empty());
            now = paths.next_timeout().unwrap();
            sent = poll(&mut pair, &mut paths, now);
        }
        let (peer, data) = sent.pop().unwrap();
        assert!(sent.is_empty());
        assert_eq!(peer, new);
        let (spare, challenge) = open(&mut pair, data, now);
        assert_ne!(spare, first, "{selection:?}");
        // Meanwhile ordinary traffic stays on the old path, under its ID.
        let mut ordinary = Vec::new();
        pair.server
            .send(b"still the old path", &mut ordinary)
            .unwrap();
        assert_eq!(&ordinary[1..9], &first[..]);
        assert_eq!(pair.server.outbound_connection_id(), Some(&first[..]));
        // A backup probe there carries the same spare.
        now = paths.next_timeout().unwrap();
        let (peer, data) = poll(&mut pair, &mut paths, now).pop().unwrap();
        assert_eq!(peer, new);
        assert_eq!(open(&mut pair, data, now).0, spare);

        let mut response = Vec::new();
        pair.client
            .send_rrc(
                &Message {
                    kind: MessageType::Response,
                    ..challenge
                },
                &mut response,
            )
            .unwrap();
        assert!(feed(&mut pair, &mut paths, response, new, now).is_empty());
        assert_eq!(paths.active(), new);
        assert_eq!(paths.take_left_path(), Some(old));
        assert_eq!(paths.take_left_path(), None);
        assert_eq!(pair.server.outbound_connection_id(), Some(&spare[..]));
        let mut data = Vec::new();
        pair.server.send(b"the new path", &mut data).unwrap();
        assert_eq!(&data[1..9], &spare[..]);
        assert_eq!(pair.server.spare_outbound_connection_ids(), 1);

        // A third path that is given up takes the last spare with it.
        let mut data = Vec::new();
        pair.client.send(b"from a third path", &mut data).unwrap();
        assert!(feed(&mut pair, &mut paths, data, third, now).is_empty());
        let mut given_up = None;
        for _ in 0..16 {
            let Some(due) = paths.next_timeout() else {
                break;
            };
            now = due;
            for (peer, data) in poll(&mut pair, &mut paths, now) {
                let (cid, _) = open(&mut pair, data, now);
                if peer == third {
                    assert!(cid != first && cid != spare);
                    assert!(given_up.replace(cid.clone()).is_none_or(|id| id == cid));
                } else {
                    assert_eq!((peer, cid), (new, spare.clone()));
                }
            }
        }
        assert!(given_up.is_some());
        assert_eq!(paths.active(), new);
        assert_eq!(paths.pending(), None);
        assert_eq!(paths.take_left_path(), None);
        assert_eq!(pair.server.outbound_connection_id(), Some(&spare[..]));
        assert_eq!(pair.server.spare_outbound_connection_ids(), 0);
        assert!(!pair.server.rotate_outbound_connection_id().unwrap());

        // Without a spare the new path gets the ID in use, as the client
        // gave nothing else.
        let mut data = Vec::new();
        pair.client.send(b"once more", &mut data).unwrap();
        assert!(feed(&mut pair, &mut paths, data, third, now).is_empty());
        let mut sent = Vec::new();
        while sent.iter().all(|(peer, _)| *peer != third) {
            now = paths.next_timeout().unwrap();
            sent = poll(&mut pair, &mut paths, now);
        }
        let (_, data) = sent.into_iter().find(|(peer, _)| *peer == third).unwrap();
        assert_eq!(open(&mut pair, data, now).0, spare);
    }
}
