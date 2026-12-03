// Normal API use with a deterministic clock and delivery schedule. Path
// labels are opaque validator identities; these cases never open a socket.

fn rrc_settings(len: u8, sending: bool) -> dtls::Settings {
    dtls::Settings::default()
        .with_return_routability_checks(dtls::ConnectionIdPolicy::new(len, sending).unwrap())
}

#[test]
fn rrc_negotiates_only_with_mutual_opt_in_and_cid() {
    for (client, server, expected) in [
        (rrc_settings(8, true), rrc_settings(16, true), true),
        (rrc_settings(0, true), rrc_settings(16, false), true),
        (rrc_settings(8, false), rrc_settings(0, true), true),
        (rrc_settings(0, false), rrc_settings(0, false), true),
        (rrc_settings(8, true), cid_settings(16, true), false),
        (cid_settings(8, true), rrc_settings(16, true), false),
        (rrc_settings(8, true), dtls::Settings::default(), false),
        (dtls::Settings::default(), rrc_settings(16, true), false),
        (rrc_settings(8, true), rrc_settings(16, false), false),
    ] {
        let mut pair = cid_pair(client, server);
        assert!(!pair.client.return_routability_checks_negotiated());
        assert!(pair.client.rrc_record_len().is_err());
        let message = dtls::rrc::Message {
            kind: dtls::rrc::MessageType::Challenge,
            cookie: [7; 8],
        };
        let mut early = Vec::new();
        assert_eq!(
            pair.client.send_rrc(&message, &mut early),
            Err(Error::HandshakeNotComplete)
        );
        assert!(early.is_empty());
        let mut sim = Sim::perfect();
        pair.handshake(&mut sim).unwrap();
        assert_eq!(pair.client.return_routability_checks_negotiated(), expected);
        assert_eq!(pair.server.return_routability_checks_negotiated(), expected);
        assert_eq!(pair.client.rrc_record_len().is_ok(), expected);
        assert_eq!(
            pair.client
                .new_path_validation(
                    "bound",
                    dtls::rrc::Selection::Basic,
                    dtls::rrc::DEFAULT_TIMEOUT,
                )
                .is_ok(),
            expected
        );
        pair.exchange(&mut sim, "ordinary data after RRC negotiation");
        if !expected {
            let message = dtls::rrc::Message {
                kind: dtls::rrc::MessageType::Challenge,
                cookie: [7; 8],
            };
            let mut out = Vec::new();
            assert!(pair.client.send_rrc(&message, &mut out).is_err());
            assert!(out.is_empty());
        }
    }
}

#[test]
fn rrc_protected_round_trip_drives_only_caller_owned_validation() {
    protected_path_validation(dtls::Versions::V1_3);
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_rrc_protected_control_and_path_validation() {
    protected_path_validation(dtls::Versions::V1_2);
}

fn protected_path_validation(versions: dtls::Versions) {
    let mut pair = cid_pair(
        rrc_settings(8, true).with_versions(versions),
        rrc_settings(16, true).with_versions(versions),
    );
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    let (_, message) = validate_candidate(&mut pair, sim.now);
    pair.exchange(&mut sim, "application data after protected RRC");
    pair.client.send_close_notify();
    let mut closed = Vec::new();
    assert!(pair.client.send_rrc(&message, &mut closed).is_err());
    assert!(closed.is_empty());
}

#[test]
fn delayed_key_update_ack_settles_after_retry_and_path_migration() {
    let settings = || rrc_settings(8, true).with_versions(dtls::Versions::V1_3);
    let mut pair = cid_pair(settings(), settings());
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    pair.server.refresh_traffic_keys().unwrap();
    flush_to(&mut pair.server, &mut pair.client, sim.now);
    let delayed = client_datagrams(&mut pair.client, sim.now);
    assert!(!delayed.is_empty());

    // The client's path changes while its ACK to the server is in transit.
    let due = pair.server.next_timeout().unwrap();
    assert!(due > sim.now);
    let (mut validation, _) = validate_candidate(&mut pair, sim.now);
    assert_eq!(pair.server.next_timeout(), Some(due));
    pair.server.handle_timeout(due).unwrap();
    let mut retry = Vec::new();
    assert!(pair.server.write_datagram(&mut retry, due).unwrap());
    let received = pair.client.read_datagram(&mut retry, due).unwrap();
    assert!(received.app_data().is_empty());
    assert_eq!(received.authenticated_records().len(), 1);
    assert_eq!(received.authenticated_records()[0].epoch(), 3);

    for mut original in delayed {
        pair.server.read_datagram(&mut original, due).unwrap();
    }
    let mut out = Vec::new();
    pair.server.send(b"updated", &mut out).unwrap();
    let received = pair.client.read_datagram(&mut out, due).unwrap();
    assert_eq!(received.authenticated_records()[0].epoch(), 4);
    assert_eq!(&out[received.app_data()[0].clone()], b"updated");

    // The delayed response can also contain the reciprocal KeyUpdate.
    flush_to(&mut pair.server, &mut pair.client, due);
    flush_to(&mut pair.client, &mut pair.server, due);
    assert_eq!(pair.server.next_timeout(), None);
    assert_eq!(pair.client.next_timeout(), None);
    out.clear();
    pair.client.send(b"migrated", &mut out).unwrap();
    let mut duplicate = out.clone();
    let received = pair.server.read_datagram(&mut out, due).unwrap();
    assert_eq!(
        pair.server
            .handle_path_record(
                &mut validation,
                &received.authenticated_records()[0],
                &out,
                "candidate",
                true,
                due,
            )
            .unwrap(),
        dtls::rrc::Action::None
    );
    assert_eq!(validation.bound_path(), &"candidate");
    assert_eq!(received.app_data().len(), 1);
    assert_eq!(&out[received.app_data()[0].clone()], b"migrated");
    let received = pair.server.read_datagram(&mut duplicate, due).unwrap();
    assert!(received.app_data().is_empty());
}

fn validate_candidate(
    pair: &mut Pair,
    now: Duration,
) -> (dtls::rrc::Validation<&'static str>, dtls::rrc::Message) {
    use dtls::rrc::{Action, DEFAULT_TIMEOUT, Selection};
    let ids: Vec<Vec<u8>> = pair
        .server
        .local_connection_ids()
        .map(<[u8]>::to_vec)
        .collect();
    let mut server_validation = pair
        .server
        .new_path_validation("old", Selection::Basic, DEFAULT_TIMEOUT)
        .unwrap();
    let mut client_validation = pair
        .client
        .new_path_validation("server", Selection::Basic, DEFAULT_TIMEOUT)
        .unwrap();

    let mut reordered = Vec::new();
    pair.client
        .send(b"valid reordered datagram", &mut reordered)
        .unwrap();
    let mut latest = Vec::new();
    pair.client
        .send(b"most recent datagram", &mut latest)
        .unwrap();
    pair.server.read_datagram(&mut latest, now).unwrap();
    let old = pair.server.read_datagram(&mut reordered, now).unwrap();
    assert_eq!(old.app_data().len(), 1);
    assert_eq!(
        pair.server
            .handle_path_record(
                &mut server_validation,
                &old.authenticated_records()[0],
                &reordered,
                "candidate",
                true,
                now,
            )
            .unwrap(),
        Action::None
    );
    assert_eq!(server_validation.pending_path(), None);

    let mut app = Vec::new();
    pair.client
        .send(b"transparent application datagram", &mut app)
        .unwrap();
    let received = pair.server.read_datagram(&mut app, now).unwrap();
    assert_eq!(received.app_data().len(), 1);
    assert_eq!(
        &app[received.app_data()[0].clone()],
        b"transparent application datagram"
    );
    let record = &received.authenticated_records()[0];
    assert!(record.rrc_payload_range().is_none());
    // Reading alone did not change validator state or any lookup identifier.
    assert_eq!(server_validation.pending_path(), None);
    assert_eq!(
        pair.server
            .handle_path_record(&mut server_validation, record, &app, "candidate", true, now)
            .unwrap(),
        Action::None
    );
    assert_eq!(server_validation.bound_path(), &"old");
    let Action::Send { path, message } = pair
        .server
        .poll_path_validation(&mut server_validation, now)
        .unwrap()
    else {
        panic!("challenge expected")
    };
    assert_eq!(path, "candidate");
    let mut challenge = Vec::new();
    pair.server.send_rrc(&message, &mut challenge).unwrap();
    assert_eq!(challenge.len(), pair.server.rrc_record_len().unwrap());
    let received = pair.client.read_datagram(&mut challenge, now).unwrap();
    assert!(received.app_data().is_empty());
    assert_eq!(received.authenticated_records().len(), 1);
    let record = &received.authenticated_records()[0];
    assert!(record.rrc_payload_range().is_some());
    let Action::Send { path, message } = pair
        .client
        .handle_path_record(
            &mut client_validation,
            record,
            &challenge,
            "server",
            true,
            now,
        )
        .unwrap()
    else {
        panic!("response expected")
    };
    assert_eq!(path, "server");
    let mut response = Vec::new();
    pair.client.send_rrc(&message, &mut response).unwrap();
    assert_eq!(response.len(), pair.client.rrc_record_len().unwrap());
    let received = pair.server.read_datagram(&mut response, now).unwrap();
    assert!(received.app_data().is_empty());
    assert_eq!(server_validation.bound_path(), &"old");
    assert_eq!(
        pair.server
            .handle_path_record(
                &mut server_validation,
                &received.authenticated_records()[0],
                &response,
                "candidate",
                true,
                now,
            )
            .unwrap(),
        Action::Adopt { path: "candidate" }
    );
    assert_eq!(server_validation.bound_path(), &"candidate");
    assert_eq!(
        pair.server.local_connection_ids().collect::<Vec<_>>(),
        ids.iter().map(Vec::as_slice).collect::<Vec<_>>()
    );
    (server_validation, message)
}

#[cfg(feature = "std")]
#[test]
fn rrc_candidate_never_delivers_application_data_before_validation() {
    socket_path_validation(dtls::Versions::V1_3);
    #[cfg(feature = "tls12")]
    socket_path_validation(dtls::Versions::V1_2);
}

#[cfg(feature = "std")]
fn socket_path_validation(versions: dtls::Versions) {
    use dtls::rrc::{DEFAULT_TIMEOUT, Message, MessageType, Selection};
    use dtls::{ServerConnection, UdpPathValidation};
    use std::net::SocketAddr;

    fn input(
        server: &mut ServerConnection,
        paths: &mut UdpPathValidation,
        mut datagram: Vec<u8>,
        source: SocketAddr,
        now: Duration,
        output: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> Vec<Vec<u8>> {
        let received = server.read_datagram(&mut datagram, now).unwrap();
        paths
            .input(
                server,
                &received,
                &datagram,
                source,
                now,
                &mut |data, peer| {
                    output.push((peer, data.to_vec()));
                },
            )
            .unwrap()
            .into_iter()
            .map(|range| datagram[range].to_vec())
            .collect()
    }

    fn decode_rrc(pair: &mut Pair, data: &mut [u8], now: Duration) -> Message {
        let received = pair.client.read_datagram(data, now).unwrap();
        let payload = received.authenticated_records()[0]
            .rrc_payload_range()
            .unwrap();
        Message::decode(&data[payload]).unwrap().unwrap()
    }

    fn probe(
        pair: &mut Pair,
        paths: &mut UdpPathValidation,
        now: Duration,
    ) -> (SocketAddr, Message) {
        let mut output = None;
        paths
            .poll(&mut pair.server, now, &mut |data, peer| {
                assert!(output.replace((peer, data.to_vec())).is_none());
            })
            .unwrap();
        let (path, mut data) = output.unwrap();
        let message = decode_rrc(pair, &mut data, now);
        assert_eq!(message.kind, MessageType::Challenge);
        (path, message)
    }

    let old = SocketAddr::from(([127, 0, 0, 1], 41000));
    let candidate = SocketAddr::from(([127, 0, 0, 1], 41001));
    let settings = || rrc_settings(8, true).with_versions(versions);
    for selection in [Selection::Basic, Selection::Enhanced] {
        let mut pair = cid_pair(settings(), settings());
        let mut sim = Sim::perfect();
        pair.handshake(&mut sim).unwrap();
        let mut paths = UdpPathValidation::new(&pair.server, old, selection).unwrap();
        let mut output = Vec::new();
        let mut trigger = Vec::new();
        pair.client
            .send_rrc(
                &Message {
                    kind: MessageType::Challenge,
                    cookie: [7; 8],
                },
                &mut trigger,
            )
            .unwrap();
        let credited = trigger.len();
        assert!(
            input(
                &mut pair.server,
                &mut paths,
                trigger,
                candidate,
                sim.now,
                &mut output
            )
            .is_empty()
        );
        assert_eq!(paths.active(), old);
        assert_eq!(paths.pending(), Some(candidate));
        let (reply_path, mut reply) = output.pop().unwrap();
        assert_eq!(reply_path, candidate);
        assert_eq!(reply.len(), credited);
        assert_eq!(
            decode_rrc(&mut pair, &mut reply, sim.now),
            Message {
                kind: MessageType::Response,
                cookie: [7; 8]
            }
        );

        let mut candidate_bytes = reply.len();
        let mut last_probe = None;
        let mut now = sim.now;
        for _ in 0..16 {
            let Some(due) = paths.next_timeout() else {
                break;
            };
            assert!(due >= now && due <= sim.now + DEFAULT_TIMEOUT * 3);
            now = due;
            paths
                .poll(&mut pair.server, now, &mut |data, peer| {
                    output.push((peer, data.to_vec()))
                })
                .unwrap();
            for (peer, mut data) in output.drain(..) {
                assert!(peer == candidate || (peer == old && selection == Selection::Enhanced));
                if peer == candidate {
                    candidate_bytes += data.len();
                }
                let probe = decode_rrc(&mut pair, &mut data, now);
                assert_eq!(probe.kind, MessageType::Challenge);
                if peer == candidate {
                    last_probe = Some(probe);
                }
            }
            assert_eq!(paths.active(), old);
        }
        assert_eq!(candidate_bytes, 3 * credited, "{versions:?} {selection:?}");
        assert_eq!(paths.pending(), None);
        assert_eq!(paths.next_timeout(), None);

        // A genuine but late reply cannot revive the expired validation.
        let mut late = Vec::new();
        pair.client
            .send_rrc(
                &Message {
                    kind: MessageType::Response,
                    ..last_probe.unwrap()
                },
                &mut late,
            )
            .unwrap();
        assert!(
            input(
                &mut pair.server,
                &mut paths,
                late,
                candidate,
                now,
                &mut output
            )
            .is_empty()
        );
        assert_eq!(paths.active(), old);
        assert_eq!(paths.next_timeout(), None);
        assert!(output.is_empty());

        let mut active_data = Vec::new();
        pair.client
            .send(b"old path after expiry", &mut active_data)
            .unwrap();
        assert_eq!(
            input(
                &mut pair.server,
                &mut paths,
                active_data,
                old,
                now,
                &mut output
            ),
            [b"old path after expiry".to_vec()]
        );

        // A new observation can succeed. Only data following the matching
        // response in wire order is released, even in the same datagram.
        let mut trigger = Vec::new();
        pair.client
            .send(b"start a fresh validation", &mut trigger)
            .unwrap();
        assert!(
            input(
                &mut pair.server,
                &mut paths,
                trigger,
                candidate,
                now,
                &mut output
            )
            .is_empty()
        );
        let (mut path, mut challenge) = probe(&mut pair, &mut paths, now);
        if selection == Selection::Enhanced {
            assert_eq!(path, old);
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
            assert!(input(&mut pair.server, &mut paths, drop, old, now, &mut output).is_empty());
            now = paths.next_timeout().unwrap();
            (path, challenge) = probe(&mut pair, &mut paths, now);
        }
        assert_eq!(path, candidate);
        let response = Message {
            kind: MessageType::Response,
            ..challenge
        };
        let mut wrong_path = Vec::new();
        pair.client.send_rrc(&response, &mut wrong_path).unwrap();
        assert!(
            input(
                &mut pair.server,
                &mut paths,
                wrong_path,
                old,
                now,
                &mut output
            )
            .is_empty()
        );
        assert_eq!(paths.active(), old);
        assert_eq!(paths.pending(), Some(candidate));

        let mut coalesced = Vec::new();
        pair.client
            .send(b"before response", &mut coalesced)
            .unwrap();
        pair.client.send_rrc(&response, &mut coalesced).unwrap();
        pair.client.send(b"after response", &mut coalesced).unwrap();
        assert_eq!(
            input(
                &mut pair.server,
                &mut paths,
                coalesced,
                candidate,
                now,
                &mut output
            ),
            [b"after response".to_vec()]
        );
        assert_eq!(paths.active(), candidate);
        assert_eq!(paths.next_timeout(), None);
        assert!(output.is_empty());
    }
}

/// What a client sends on a path it left: always under the peer CID that
/// path used, whatever rotations followed (RFC 9853 §9), and nothing once
/// the server asked for an immediate change.
#[cfg(feature = "std")]
#[test]
fn an_old_path_challenge_is_answered_under_that_paths_cid() {
    use dtls::rrc::{Message, MessageType, Selection};
    use dtls::{ConnectionIdUsage, UdpPathValidation};
    use std::net::SocketAddr;

    let server_addr = SocketAddr::from(([127, 0, 0, 1], 4433));
    let mut pair = cid_pair(rrc_settings(8, true), rrc_settings(8, true));
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim).unwrap();
    pair.server
        .issue_connection_ids(2, ConnectionIdUsage::Spare)
        .unwrap();
    pair.run(&mut sim, settled).unwrap();
    let mut paths = UdpPathValidation::new(&pair.client, server_addr, Selection::Basic).unwrap();
    // Answers a challenge on the path that used `old` (`None`: the
    // preferred one): the CID of the answer and its kind, if any.
    let now = sim.now;
    let mut answer = |pair: &mut Pair, old: Option<&[u8]>| {
        let mut challenge = Vec::new();
        pair.server
            .send_rrc(
                &Message {
                    kind: MessageType::Challenge,
                    cookie: [9; 8],
                },
                &mut challenge,
            )
            .unwrap();
        let received = pair.client.read_datagram(&mut challenge, now).unwrap();
        let mut replies = Vec::new();
        let mut send = |data: &[u8], _| replies.push(data.to_vec());
        match old {
            Some(id) => paths.input_on_old_path(
                &mut pair.client,
                &received,
                &challenge,
                server_addr,
                id,
                now,
                &mut send,
            ),
            None => paths.input(
                &mut pair.client,
                &received,
                &challenge,
                server_addr,
                now,
                &mut send,
            ),
        }
        .unwrap();
        assert!(replies.len() <= 1);
        let mut reply = replies.pop()?;
        let received = pair.server.read_datagram(&mut reply, now).unwrap();
        let record = &received.authenticated_records()[0];
        let cid = record.connection_id().unwrap().to_vec();
        // The unified header puts the CID right after its first byte.
        assert_eq!(&reply[1..1 + cid.len()], &cid[..]);
        let message = Message::decode(&reply[record.rrc_payload_range().unwrap()])
            .unwrap()
            .unwrap();
        Some((cid, message.kind))
    };
    let first = pair.client.outbound_connection_id().unwrap().to_vec();
    assert!(pair.client.rotate_outbound_connection_id().unwrap());
    let second = pair.client.outbound_connection_id().unwrap().to_vec();
    // A path left after the rotation used the second ID, which the last
    // rotation did not retire: its answer carries that one.
    assert_eq!(
        answer(&mut pair, Some(&second)),
        Some((second.clone(), MessageType::Drop))
    );
    assert_eq!(
        answer(&mut pair, Some(&first)),
        Some((first.clone(), MessageType::Drop))
    );
    // Another rotation changes nothing for those paths.
    assert!(pair.client.rotate_outbound_connection_id().unwrap());
    let third = pair.client.outbound_connection_id().unwrap().to_vec();
    assert_eq!(
        answer(&mut pair, Some(&second)),
        Some((second.clone(), MessageType::Drop))
    );
    assert_eq!(
        answer(&mut pair, None),
        Some((third.clone(), MessageType::Response))
    );
    // A socket replaced without a spare: both paths use the current ID.
    assert_eq!(
        answer(&mut pair, Some(&third)),
        Some((third.clone(), MessageType::Drop))
    );
    // An ID the server never gave is not used.
    assert_eq!(answer(&mut pair, Some(&[0xaa; 8])), None);

    // The server asks for an immediate change: the IDs used so far are
    // over, and a path that used one gets no answer rather than the new ID.
    pair.server
        .issue_connection_ids(1, ConnectionIdUsage::Immediate)
        .unwrap();
    pair.run(&mut sim, settled).unwrap();
    let fourth = pair.client.outbound_connection_id().unwrap().to_vec();
    assert!(![&first, &second, &third].contains(&&fourth));
    assert_eq!(answer(&mut pair, Some(&second)), None);
    assert_eq!(answer(&mut pair, Some(&third)), None);
    assert_eq!(
        answer(&mut pair, None),
        Some((fourth.clone(), MessageType::Response))
    );
    let mut data = Vec::new();
    pair.client.send(b"new path", &mut data).unwrap();
    assert_eq!(&data[1..9], &fourth[..]);
}
