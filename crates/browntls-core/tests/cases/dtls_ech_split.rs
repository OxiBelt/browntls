// Cases for the native provider (HPKE), included by `tests/dtls_native.rs`
// after `cases/dtls.rs` and `cases/dtls_ech.rs`, whose simulation and
// helpers they use.
//
// Encrypted Client Hello in split mode over DTLS 1.3 (RFC 9849 §3.1, §7;
// RFC 9147): a client, the sans-I/O client-facing server
// (`ech::split::DtlsClientFacing`) and a back-end server
// (`ServerConfig::ech_backend`) on a simulated network of four lossy
// links, with the back-end server's stateful HelloRetryRequest whose cookie
// validates the client's address.

use std::ops::Range;

use browntls_core::ech::split::dtls::{
    BackendTunnel, BackendTunnelAccepted, BackendTunnelAcceptor, BackendTunnelClientConfig,
    BackendTunnelServerConfig,
};
use browntls_core::ech::split::{DtlsAccepted, DtlsClientFacing, DtlsClientFacingAcceptor};
use browntls_core::pki_types::DnsName;

/// The outer or inner ECH extension (RFC 9849 §5).
const ECH_EXTENSION: u16 = 0xfe0d;

include!("dtls_ech_split/sim.rs");

// ------------------------------------------------------------------ cases

/// The handshake through the client-facing server: the back-end server's
/// stateful HelloRetryRequest carries its cookie, which validates the
/// client's address; the outer hellos never reach the back-end server.
#[test]
fn dtls_split_forwards_inner_hellos_and_validates_with_the_backend_cookie() {
    let (certs, keys) = split_keys(40);
    let mut client = split_client(&certs, &keys);
    let mut backend = SplitBackend::accepting(split_backend_config(&certs, &keys));
    let mut sim = SplitSim::perfect(DtlsClientFacingAcceptor::new(keys.clone()));
    sim.handshake(&mut client, &mut backend).unwrap();
    assert_split_accepted(&client, &mut backend);
    assert_eq!(
        backend.conn().handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    let forward = sim.forward();
    assert_eq!(forward.server_name(), Some(ECH_SECRET));
    assert_eq!(forward.ech_status(), EchStatus::Accepted);
    assert!(forward.is_address_validated() && forward.is_inner_relaying());
    assert!(!forward.is_failed());
    assert!(sim.front_error.is_none());

    // Both outer hellos carry an `outer` extension; what the back-end
    // server got are inner hellos only, and none of the encrypted
    // payloads.
    for seq in [0, 1] {
        let outer = reassembled(&sim.from_client, seq).expect("an outer hello");
        let range = hello_extension(&outer, ECH_EXTENSION).unwrap();
        assert_eq!(outer[range.start], 0, "an outer extension");
        let payload = &outer[range.end - 16..range.end];
        for datagram in &backend.inner_received {
            assert!(!datagram.windows(16).any(|w| w == payload));
        }
        let inner = reassembled(&backend.inner_received, seq).expect("an inner hello");
        let range = hello_extension(&inner, ECH_EXTENSION).unwrap();
        assert_eq!(inner[range], [1], "an inner extension");
        let name = hello_extension(&inner, 0).unwrap();
        assert!(
            inner[name].ends_with(ECH_SECRET.as_bytes()),
            "the inner name"
        );
    }
    sim.exchange(&mut client, &mut backend);
}

#[test]
fn dtls_split_survives_every_single_datagram_loss() {
    let (certs, keys) = split_keys(41);
    let config = split_backend_config(&certs, &keys);
    for link in 0..4 {
        for lost in 0..6 {
            let mut client = split_client(&certs, &keys);
            let mut backend = SplitBackend::accepting(config.clone());
            let mut links = [(); 4].map(|()| Link::perfect());
            links[link] = Link::new(move |n, _| match n == lost {
                true => Fate::Drop,
                false => Fate::Deliver,
            });
            let mut sim = SplitSim::new(DtlsClientFacingAcceptor::new(keys.clone()), links);
            sim.handshake(&mut client, &mut backend)
                .unwrap_or_else(|e| panic!("link {link}, datagram {lost}: {e:?}"));
            assert_split_accepted(&client, &mut backend);
            assert!(
                sim.forward().is_inner_relaying(),
                "link {link}, datagram {lost}"
            );
            assert!(sim.front_error.is_none());
            sim.exchange(&mut client, &mut backend);
        }
    }
}

#[test]
fn dtls_split_survives_duplicates_and_reordering() {
    let (certs, keys) = split_keys(42);
    let mut client = split_client(&certs, &keys);
    let mut backend = SplitBackend::accepting(split_backend_config(&certs, &keys));
    let mut sim = SplitSim::new(
        DtlsClientFacingAcceptor::new(keys.clone()),
        [
            Link::new(|n, _| [Fate::Duplicate, Fate::Hold, Fate::Deliver][n % 3]),
            Link::new(|n, _| [Fate::Hold, Fate::Duplicate][n % 2]),
            Link::new(|n, _| [Fate::Duplicate, Fate::Hold][n % 2]),
            Link::new(|n, _| [Fate::Deliver, Fate::Duplicate, Fate::Hold][n % 3]),
        ],
    );
    sim.handshake(&mut client, &mut backend).unwrap();
    assert_split_accepted(&client, &mut backend);
    assert!(sim.forward().is_inner_relaying());
    assert!(sim.front_error.is_none());
    // A duplicated first ClientHello is no new forward.
    assert_eq!(sim.locals, 0);
}

/// A second ClientHello in fragments of 256-byte datagrams, in another
/// order, is reassembled before it is decrypted.
#[test]
fn dtls_split_reassembles_a_fragmented_second_hello_out_of_order() {
    let (certs, keys) = split_keys(43);
    let mut client = split_client(&certs, &keys);
    let now = Duration::from_secs(1000);
    let first = client_datagrams(&mut client, now);
    client.set_mtu(256).unwrap();
    let mut backend = SplitBackend::accepting(split_backend_config(&certs, &keys));
    let mut sim = SplitSim::new(
        DtlsClientFacingAcceptor::new(keys.clone()),
        [
            Link::new(|n, _| [Fate::Hold, Fate::Deliver][n % 2]),
            Link::perfect(),
            Link::perfect(),
            Link::perfect(),
        ],
    );
    sim.c2f.inbox.extend(first);
    sim.handshake(&mut client, &mut backend).unwrap();
    assert_split_accepted(&client, &mut backend);
    let second: Vec<_> = sim
        .from_client
        .iter()
        .filter(|d| d[0] == 22 && d[13] == 1 && d[18] == 1)
        .collect();
    assert!(second.len() > 2, "{} fragments", second.len());
    assert!(second.iter().all(|d| d.len() <= 256));
    assert!(sim.forward().is_inner_relaying());
}

/// Inner hellos are fragmented to the back-end MTU, which a back-end
/// server reassembles; the first one takes a datagram as large as the
/// client's, as a back-end server behind a `dtls::Acceptor` needs it whole
/// in one datagram.
#[test]
fn dtls_split_fragments_inner_hellos_to_the_backend_mtu() {
    let (certs, keys) = split_keys(44);
    let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
    assert!(acceptor.config().ech_config_list() == keys.ech_config_list());
    for mtu in [255, 65_508] {
        let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
        assert!(acceptor.with_backend_mtu(mtu).is_err());
    }
    // A hybrid key share does not fit the client's first datagram: the
    // second hello carries it, fragmented. An X25519 one does, and with a
    // long ALPN list the first inner hello is over the back-end MTU, yet
    // whole.
    for x25519 in [false, true] {
        let mut client = match x25519 {
            true => {
                let mut config = certs.client_config(ech_enable(&keys), x25519_provider(), None);
                config.alpn_protocols.push(vec![b'x'; 100]);
                ech_client(Arc::new(config))
            }
            false => split_client(&certs, &keys),
        };
        let acceptor = DtlsClientFacingAcceptor::new(keys.clone())
            .with_backend_mtu(256)
            .unwrap();
        let mut backend = SplitBackend::accepting(split_backend_config(&certs, &keys));
        let mut sim = SplitSim::new(
            acceptor,
            [
                Link::perfect(),
                Link::perfect(),
                Link::new(|n, _| [Fate::Hold, Fate::Deliver, Fate::Drop][n % 3]),
                Link::perfect(),
            ],
        );
        sim.handshake(&mut client, &mut backend).unwrap();
        assert_split_accepted(&client, &mut backend);
        let hellos = |seq: u8| -> Vec<&Vec<u8>> {
            backend
                .inner_received
                .iter()
                .filter(|d| d[0] == 22 && d[13] == 1 && d[17..19] == [0, seq])
                .collect()
        };
        let (first, second) = (hellos(0), hellos(1));
        // Whole: the fragment length is the message length.
        assert!(!first.is_empty() && first.iter().all(|d| d[14..17] == d[22..25]));
        if x25519 {
            assert!(first.iter().all(|d| d.len() > 256), "{}", first[0].len());
        } else {
            assert!(second.len() > 4, "{} fragments", second.len());
        }
        assert!(second.iter().all(|d| d.len() <= 256));
        assert!(sim.forward().is_inner_relaying());
    }
}

/// GREASE, a stale configuration and no ECH at all keep nothing and go to
/// a shared-mode server, which sends the retry configurations; nor do
/// datagrams without a whole first ClientHello start a forward.
#[test]
fn dtls_split_leaves_grease_stale_and_plain_hellos_local() {
    let (certs, keys) = split_keys(45);
    let stale = ech_keys(46);
    let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
    let now = Duration::from_secs(5);
    let local = |datagram: &[u8]| matches!(acceptor.accept(datagram), Ok(DtlsAccepted::Local));
    for mode in [ech_grease(), ech_enable(&stale), None] {
        let mut client = ech_client(certs.client(mode));
        let first = client_datagrams(&mut client, now);
        assert!(local(&first[0]));
    }
    for junk in [
        &[][..],
        &[0x2f, 1, 2, 3],
        &[22; 40],
        &[23, 0xfe, 0xfd, 0, 1],
    ] {
        assert!(local(junk));
    }

    // The stale offer, then the shared-mode acceptor with the same keys.
    let mut client = split_client(&certs, &stale);
    let mut first = client_datagrams(&mut client, now);
    assert!(local(&first[0]));
    // Half a first ClientHello, or a fragment of it alone.
    let cut = &first[0][..first[0].len() / 2];
    assert!(local(cut));
    let shared = dtls::Acceptor::new(certs.server(&keys)).unwrap();
    let mut retry = Vec::new();
    match shared.accept(&mut first[0], PEER, &mut retry, now).unwrap() {
        dtls::Accepted::Retry => {}
        other => panic!("{other:?}"),
    }
    client.read_datagram(&mut retry, now).unwrap();
    let mut second = client_datagrams(&mut client, now).into_iter();
    let mut head = second.next().unwrap();
    // A second ClientHello from an unknown address is the acceptor's.
    assert!(local(&head));
    let server = match shared
        .accept(&mut head, PEER, &mut Vec::new(), now)
        .unwrap()
    {
        dtls::Accepted::Connection(conn) => *conn,
        other => panic!("{other:?}"),
    };
    let mut pair = Pair { client, server };
    for mut datagram in second {
        pair.server.read_datagram(&mut datagram, now).unwrap();
    }
    let mut sim = Sim::perfect();
    sim.now = now;
    match pair.handshake(&mut sim) {
        Err(Failure::Client(Error::RejectedEch(rejected))) => {
            assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));
        }
        other => panic!("{other:?}"),
    }
}

/// A second ClientHello that fails is reported to both sides, and the
/// back-end server releases the connection it kept.
#[test]
fn dtls_split_second_hello_failure_alerts_both_sides() {
    let (certs, keys) = split_keys(47);
    let backend_acceptor = dtls::Acceptor::new(split_backend_config(&certs, &keys)).unwrap();
    let now = Duration::from_secs(5);
    let alert = browntls_core::AlertDescription::DecryptError;
    {
        let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
        // One key share in the first ClientHello: the HelloRetryRequest
        // only asks for the cookie, and the second fits one datagram.
        let config = certs.client_config(ech_enable(&keys), x25519_provider(), None);
        let mut client = ech_client(Arc::new(config));
        let first = client_datagrams(&mut client, now);
        let mut front = forwarded(acceptor.accept(&first[0]));
        let mut inner = for_backend(&mut front);
        assert_eq!(inner.len(), 1);
        let mut retry = Vec::new();
        let mut backend = match backend_acceptor
            .accept(&mut inner[0], PEER, &mut retry, now)
            .unwrap()
        {
            dtls::Accepted::EchRetry(conn) => *conn,
            other => panic!("{other:?}"),
        };
        front.read_backend(&retry).unwrap();
        for mut datagram in for_client(&mut front) {
            client.read_datagram(&mut datagram, now).unwrap();
        }
        let mut second = client_datagrams(&mut client, now);
        assert_eq!(second.len(), 1);
        let range = hello_extension(&second[0], ECH_EXTENSION).unwrap();
        second[0][range.end - 1] ^= 1;
        let err = front.front.read_client(&second[0]).unwrap_err();
        let expected =
            Error::PeerMisbehaved(browntls_core::PeerMisbehaved::EchDecryptionFailedOnRetry);
        assert_eq!(err, expected);
        assert!(front.front.is_failed() && !front.front.is_inner_relaying());
        assert_eq!(front.front.read_client(&second[0]), Err(err.clone()));
        assert_eq!(front.read_backend(&retry), Err(err));
        let mut to_client = for_client(&mut front);
        let mut to_backend = for_backend(&mut front);
        assert_eq!((to_client.len(), to_backend.len()), (1, 1));
        let sent = alert_of(&to_client[0]);
        assert_eq!(sent, alert_of(&to_backend[0]));
        assert_eq!(sent, alert);
        assert_eq!(
            backend.read_datagram(&mut to_backend[0], now),
            Err(Error::AlertReceived(sent))
        );
        assert_eq!(
            client.read_datagram(&mut to_client[0], now),
            Err(Error::AlertReceived(sent))
        );
    }
}

/// The client-facing server refuses an `inner` extension from the
/// network (RFC 9849 §7), without an answer to the unverified address.
#[test]
fn dtls_split_refuses_an_inner_extension_from_the_client() {
    let (certs, keys) = split_keys(48);
    let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
    let mut client = split_client(&certs, &keys);
    let first = client_datagrams(&mut client, Duration::from_secs(5));
    let edited = edit_hello(&first[0], |extensions| {
        for (typ, body) in extensions.iter_mut() {
            if *typ == ECH_EXTENSION {
                *body = vec![1];
            }
        }
    });
    assert_eq!(
        acceptor.accept(&edited).unwrap_err(),
        Error::PeerMisbehaved(browntls_core::PeerMisbehaved::IllegalEchClientHelloType)
    );
    // The edit itself keeps a well-formed hello.
    let same = edit_hello(&first[0], |_| {});
    assert_eq!(same, first[0]);
    assert!(matches!(
        acceptor.accept(&same),
        Ok(DtlsAccepted::Forward(_))
    ));
}

/// Split mode over DTLS requires the back-end server's cookie exchange: a
/// back-end server that answers the first ClientHello with its
/// ServerHello, or with a HelloRetryRequest without a cookie, would leave
/// the client's address unvalidated, and the client limited, for the
/// whole connection. The forward ends instead, with an alert to both sides
/// and nothing of the back-end server's answer relayed.
#[test]
fn dtls_split_requires_the_backend_cookie_exchange() {
    let (certs, keys) = split_keys(49);
    // One key share: a ServerHello at once. A key share the client could
    // not fit: a HelloRetryRequest for the group, without a cookie.
    for x25519 in [true, false] {
        let mut client = match x25519 {
            true => ech_client(Arc::new(certs.client_config(
                ech_enable(&keys),
                x25519_provider(),
                None,
            ))),
            false => split_client(&certs, &keys),
        };
        let conn = dtls::ServerConnection::new_without_cookie_exchange(
            split_backend_config(&certs, &keys),
            PEER,
        )
        .unwrap();
        let mut backend = SplitBackend::connected(conn);
        let mut sim = SplitSim::perfect(DtlsClientFacingAcceptor::new(keys.clone()));
        let internal = browntls_core::AlertDescription::InternalError;
        match sim.handshake(&mut client, &mut backend) {
            Err(Failure::Server(Error::AlertReceived(alert))) => assert_eq!(alert, internal),
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(sim.front_error, Some(Error::General(_))),
            "{:?}",
            sim.front_error
        );
        let forward = sim.forward();
        assert!(forward.is_failed() && !forward.is_address_validated());
        assert!(!forward.is_inner_relaying());
        let debug = format!("{forward:?}");
        assert!(!debug.contains(ECH_SECRET), "{debug}");
        // Only the alert went to the client.
        assert_eq!(sim.sent_to_client, 15);
        let mut alert = sim.f2c.inbox.pop_front().unwrap();
        assert_eq!(alert_of(&alert), internal);
        assert_eq!(
            client.read_datagram(&mut alert, sim.now),
            Err(Error::AlertReceived(internal))
        );
        assert!(client.is_handshaking());
    }
}

/// The cookie in one complete back-end HelloRetryRequest.
fn split_hrr_cookie(datagram: &[u8]) -> Vec<u8> {
    assert_eq!(datagram[13], 2);
    let body = &datagram[25..];
    let mut at = 34;
    at += 1 + usize::from(body[at]);
    at += 3;
    let extensions_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 2;
    let end = at + extensions_len;
    while at < end {
        let typ = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        if typ == 44 {
            let cookie_len = usize::from(u16::from_be_bytes([body[at + 4], body[at + 5]]));
            assert_eq!(len, cookie_len + 2);
            return body[at + 6..at + 6 + cookie_len].to_vec();
        }
        at += 4 + len;
    }
    panic!("back-end retry has no cookie")
}

/// Two genuine back-end HRRs for the same first inner ClientHello have
/// different cookies. The front sees A, while an ECH client receives B and
/// sends a cryptographically valid second ClientHello carrying B.
#[test]
fn dtls_split_does_not_validate_a_forged_retry_cookie() {
    let (certs, keys) = split_keys(54);
    let now = Duration::from_secs(5);
    let mut client = ech_client(Arc::new(certs.client_config(
        ech_enable(&keys),
        x25519_provider(),
        None,
    )));
    let first = client_datagrams(&mut client, now);
    assert_eq!(first.len(), 1);

    let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
    let mut front = forwarded(acceptor.accept(&first[0]));
    let first_inner = for_backend(&mut front);
    assert_eq!(first_inner.len(), 1);

    // A real back-end cookie HRR is forwarded to the front through the
    // authenticated outer tunnel, then shown to the client.
    let config = split_backend_config(&certs, &keys);
    let mut retry_a = Vec::new();
    let mut retry_b = Vec::new();
    for retry in [&mut retry_a, &mut retry_b] {
        let acceptor = dtls::Acceptor::new(config.clone()).unwrap();
        assert!(matches!(
            acceptor
                .accept(&mut first_inner[0].clone(), PEER, retry, now)
                .unwrap(),
            dtls::Accepted::EchRetry(_)
        ));
    }
    assert_ne!(split_hrr_cookie(&retry_a), split_hrr_cookie(&retry_b));
    front.read_backend(&retry_a).unwrap();
    let hrr_to_client = for_client(&mut front);
    assert!(!hrr_to_client.is_empty());
    let mut received = first[0].len();
    let mut sent = hrr_to_client.iter().map(Vec::len).sum::<usize>();
    assert!(hrr_to_client.iter().any(|datagram| datagram == &retry_a));
    client.read_datagram(&mut retry_b, now).unwrap();
    assert!(!front.front.is_address_validated());

    // The client returns B through a valid HPKE retry context. The front
    // must reject it before it reaches the real back-end connection.
    let second = client_datagrams(&mut client, now);
    assert_eq!(second.len(), 1);
    received += second[0].len();
    let error = front.front.read_client(&second[0]).unwrap_err();
    assert_eq!(
        error,
        Error::PeerMisbehaved(browntls_core::PeerMisbehaved::InvalidHelloRetryRequestCookie)
    );
    assert!(!front.front.is_address_validated());
    assert!(!front.front.is_inner_relaying());
    let rejected = for_client(&mut front);
    sent += rejected.iter().map(Vec::len).sum::<usize>();
    assert!(sent <= 3 * received, "sent {sent} bytes for {received}");
    assert!(front.front.is_failed());

    // The back-end gets the protected fatal alert, never B as an inner
    // ClientHello.
    let backend_input = for_backend(&mut front);
    assert!(backend_input.iter().all(|datagram| datagram[0] != 22));
}

/// A short, offset-zero ServerHello fragment cannot validate an address or
/// lift the amplification limit, even when it arrived through the tunnel.
#[test]
fn dtls_split_incomplete_backend_hello_keeps_amplification_limit() {
    let (certs, keys) = split_keys(55);
    let now = Duration::from_secs(5);
    let mut client = ech_client(Arc::new(certs.client_config(
        ech_enable(&keys),
        x25519_provider(),
        None,
    )));
    let first = client_datagrams(&mut client, now);
    assert_eq!(first.len(), 1);
    let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
    let mut front = forwarded(acceptor.accept(&first[0]));
    let first_inner = for_backend(&mut front);
    assert_eq!(first_inner.len(), 1);

    let backend = dtls::Acceptor::new(split_backend_config(&certs, &keys)).unwrap();
    let mut retry = Vec::new();
    assert!(matches!(
        backend
            .accept(&mut first_inner[0].clone(), PEER, &mut retry, now)
            .unwrap(),
        dtls::Accepted::EchRetry(_)
    ));
    front.read_backend(&retry).unwrap();
    let mut sent = 0usize;
    for mut datagram in for_client(&mut front) {
        sent += datagram.len();
        client.read_datagram(&mut datagram, now).unwrap();
    }
    let second = client_datagrams(&mut client, now);
    assert_eq!(second.len(), 1);
    front.front.read_client(&second[0]).unwrap();
    assert!(!for_backend(&mut front).is_empty());
    let received = first[0].len() + second[0].len();

    let mut short = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 2, 0, 46];
    short.extend_from_slice(&[2, 0, 0x0f, 0xa0, 0, 1, 0, 0, 0, 0, 0, 34]);
    short.extend_from_slice(&[0xfe, 0xfd]);
    short.extend_from_slice(&[0x11; 32]);
    assert_eq!(short.len(), 59);
    front.read_backend(&short).unwrap();
    sent += for_client(&mut front).iter().map(Vec::len).sum::<usize>();
    assert!(!front.front.is_address_validated());

    let mut fragment = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 3, 0x04, 0xa3];
    fragment.extend_from_slice(&[2, 0, 0x0f, 0xa0, 0, 1, 0, 0, 0, 0, 0x04, 0x97]);
    fragment.extend_from_slice(&[0xfe, 0xfd]);
    fragment.extend_from_slice(&[0x11; 32]);
    fragment.extend_from_slice(&[0x33; 1175 - 34]);
    assert_eq!(fragment.len(), 1200);
    for record_seq in 3..23 {
        fragment[10] = record_seq;
        front.read_backend(&fragment).unwrap();
        sent += for_client(&mut front).iter().map(Vec::len).sum::<usize>();
        assert!(!front.front.is_address_validated());
        assert!(sent <= 3 * received, "sent {sent} for {received}");
    }
    assert!(sent < 20 * fragment.len(), "the cap did not limit output");
}

/// Anyone can forge a fragment of the second ClientHello: one larger than
/// the bound, or a second ClientHello over it, is dropped rather than
/// ending the forward, and the real one still completes. A client
/// datagram whose epoch-0 handshake record cannot be delimited passes
/// nothing after it to the back-end server.
#[test]
fn dtls_split_drops_forged_second_hello_fragments() {
    let (certs, keys) = split_keys(53);
    let backend_acceptor = dtls::Acceptor::new(split_backend_config(&certs, &keys)).unwrap();
    let now = Duration::from_secs(5);
    for bound in [None, Some(64)] {
        let mut acceptor = DtlsClientFacingAcceptor::new(keys.clone());
        if let Some(bound) = bound {
            acceptor = acceptor.with_max_second_hello(bound);
        }
        let config = certs.client_config(ech_enable(&keys), x25519_provider(), None);
        let mut client = ech_client(Arc::new(config));
        let first = client_datagrams(&mut client, now);
        let mut front = forwarded(acceptor.accept(&first[0]));
        let mut inner = for_backend(&mut front);
        let mut retry = Vec::new();
        let mut backend = match backend_acceptor
            .accept(&mut inner[0], PEER, &mut retry, now)
            .unwrap()
        {
            dtls::Accepted::EchRetry(conn) => *conn,
            other => panic!("{other:?}"),
        };
        front.read_backend(&retry).unwrap();
        for mut datagram in for_client(&mut front) {
            client.read_datagram(&mut datagram, now).unwrap();
        }
        let second = client_datagrams(&mut client, now);
        assert_eq!(second.len(), 1);

        // A record whose fragments cannot be delimited, then an ACK.
        let mut ack = vec![26, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 0, 0];
        let mut broken = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 8, 0, 3, 1, 0, 0];
        broken.extend_from_slice(&ack);
        front.front.read_client(&broken).unwrap();
        assert_eq!(for_backend(&mut front), Vec::<Vec<u8>>::new());
        // An empty handshake record does not stop the walk.
        let mut empty = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0];
        empty.extend_from_slice(&ack);
        front.front.read_client(&empty).unwrap();
        assert_eq!(for_backend(&mut front), vec![std::mem::take(&mut ack)]);

        // The real fragment with a length over 16 KiB.
        let mut forged = second[0].clone();
        forged[14..17].copy_from_slice(&[0, 0x40, 0x01]);
        front.front.read_client(&forged).unwrap();
        assert!(!front.front.is_failed());
        assert_eq!(for_backend(&mut front), Vec::<Vec<u8>>::new());
        assert_eq!(for_client(&mut front), Vec::<Vec<u8>>::new());

        front.front.read_client(&second[0]).unwrap();
        assert!(!front.front.is_failed());
        let forwarded = for_backend(&mut front);
        if bound.is_some() {
            // Over the bound: dropped, the forward waits.
            assert_eq!(forwarded, Vec::<Vec<u8>>::new());
            continue;
        }
        assert!(!forwarded.is_empty());
        for mut datagram in forwarded {
            backend.read_datagram(&mut datagram, now).unwrap();
        }
        let mut flight = Vec::new();
        while backend.write_datagram(&mut flight, now).unwrap() {
            front.read_backend(&flight).unwrap();
            flight.clear();
        }
        assert!(front.front.is_address_validated() && !front.front.is_failed());
    }
}

/// The back-end role over DTLS: an inner first ClientHello keeps its
/// connection behind the acceptor; an outer one, an inner one that offers
/// DTLS 1.2 and a second ClientHello with an inner extension and a
/// stateless cookie are refused.
#[test]
fn dtls_split_backend_checks() {
    let (certs, keys) = split_keys(50);
    let config = split_backend_config(&certs, &keys);
    let now = Duration::from_secs(5);
    let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
    let mut client = split_client(&certs, &keys);
    let outer = client_datagrams(&mut client, now).remove(0);
    let inner = for_backend(&mut forwarded(acceptor.accept(&outer))).remove(0);

    let backend = dtls::Acceptor::new(config.clone()).unwrap();
    match backend
        .accept(&mut inner.clone(), PEER, &mut Vec::new(), now)
        .unwrap()
    {
        dtls::Accepted::EchRetry(conn) => assert_eq!(conn.ech_status(), EchStatus::Accepted),
        other => panic!("{other:?}"),
    }

    let refused = |mut datagram: Vec<u8>, why: browntls_core::PeerMisbehaved| {
        let mut conn = dtls::ServerConnection::new(config.clone(), PEER).unwrap();
        assert_eq!(
            conn.read_datagram(&mut datagram, now).unwrap_err(),
            Error::PeerMisbehaved(why)
        );
    };
    refused(
        outer,
        browntls_core::PeerMisbehaved::IllegalEchClientHelloType,
    );
    let dtls12 = edit_hello(&inner, |extensions| {
        for (typ, body) in extensions.iter_mut() {
            if *typ == 43 {
                *body = vec![4, 0xfe, 0xfc, 0xfe, 0xfd];
            }
        }
    });
    refused(
        dtls12,
        browntls_core::PeerMisbehaved::IllegalEchInnerClientHello,
    );

    // A stateless cookie for a hello without ECH, then a second hello
    // with an inner extension: the acceptor refuses it.
    let config = certs.client_config(None, x25519_provider(), None);
    let mut plain = public_client(Arc::new(config));
    let mut first = client_datagrams(&mut plain, now);
    let mut retry = Vec::new();
    match backend
        .accept(&mut first[0], PEER, &mut retry, now)
        .unwrap()
    {
        dtls::Accepted::Retry => {}
        other => panic!("{other:?}"),
    }
    plain.read_datagram(&mut retry, now).unwrap();
    let second = client_datagrams(&mut plain, now);
    let mut spliced = edit_hello(&second[0], |extensions| {
        extensions.insert(0, (ECH_EXTENSION, vec![1]));
    });
    let mut out = Vec::new();
    match backend.accept(&mut spliced, PEER, &mut out, now).unwrap() {
        dtls::Accepted::Rejected => assert_eq!(
            alert_of(&out),
            browntls_core::AlertDescription::IllegalParameter
        ),
        other => panic!("{other:?}"),
    }
    // The same hello without the extension continues.
    match backend
        .accept(&mut second[0].clone(), PEER, &mut Vec::new(), now)
        .unwrap()
    {
        dtls::Accepted::Connection(_) => {}
        other => panic!("{other:?}"),
    }
}

/// The ECH records of the key log are written once per accepted first
/// ClientHello, not for its retransmissions, a second ClientHello or local
/// offers.
#[test]
fn dtls_split_logs_ech_records_once_per_accepted_hello() {
    #[derive(Debug, Default)]
    struct Count(std::sync::Mutex<Vec<String>>);
    impl browntls_core::KeyLog for Count {
        fn log(&self, label: &str, _: &[u8], _: &[u8]) {
            self.0.lock().unwrap().push(label.to_string());
        }
    }
    let (certs, keys) = split_keys(51);
    let log = Arc::new(Count::default());
    let acceptor = DtlsClientFacingAcceptor::new(keys.clone()).with_key_log(log.clone());
    let mut client = split_client(&certs, &keys);
    let mut backend = SplitBackend::accepting(split_backend_config(&certs, &keys));
    // The first ClientHello twice, and the HelloRetryRequest lost once, so
    // that the client retransmits.
    let mut sim = SplitSim::new(
        acceptor,
        [
            Link::new(|n, _| [Fate::Deliver, Fate::Duplicate][usize::from(n == 0)]),
            Link::new(|n, _| [Fate::Deliver, Fate::Drop][usize::from(n == 0)]),
            Link::perfect(),
            Link::perfect(),
        ],
    );
    sim.handshake(&mut client, &mut backend).unwrap();
    assert_split_accepted(&client, &mut backend);
    let mut grease = ech_client(certs.client(ech_grease()));
    let first = client_datagrams(&mut grease, sim.now);
    let local = DtlsClientFacingAcceptor::new(keys.clone()).with_key_log(log.clone());
    assert!(matches!(local.accept(&first[0]), Ok(DtlsAccepted::Local)));
    let labels = log.0.lock().unwrap().clone();
    let expected = match cfg!(feature = "key-log") {
        true => vec!["ECH_SECRET".to_string(), "ECH_CONFIG".to_string()],
        false => Vec::new(),
    };
    assert_eq!(labels, expected);
}

/// Records with connection IDs pass unmodified both ways; from a new
/// address they start no forward.
#[test]
fn dtls_split_passes_connection_ids_through() {
    let (certs, keys) = split_keys(52);
    let mut client = dtls::ClientConnection::new_with_settings(
        certs.client(ech_enable(&keys)),
        ServerName::try_from(ECH_SECRET).unwrap(),
        cid_settings(8, true),
    )
    .unwrap();
    let conn = dtls::ServerConnection::new_with_settings(
        split_backend_config(&certs, &keys),
        PEER,
        cid_settings(16, true),
    )
    .unwrap();
    let mut backend = SplitBackend::connected(conn);
    let mut sim = SplitSim::perfect(DtlsClientFacingAcceptor::new(keys.clone()));
    sim.handshake(&mut client, &mut backend).unwrap();
    assert_split_accepted(&client, &mut backend);
    assert!(sim.forward().is_inner_relaying());
    sim.exchange(&mut client, &mut backend);
    assert!(
        backend
            .inner_received
            .iter()
            .any(|datagram| datagram[0] & 0x10 != 0)
    );
    assert!(
        backend
            .inner_sent
            .iter()
            .any(|datagram| datagram[0] & 0x10 != 0)
    );
    // From an address there is no forward for: the shared-mode acceptor
    // drops it.
    let acceptor = DtlsClientFacingAcceptor::new(keys.clone());
    let mut again = Vec::new();
    client.send(b"migrated", &mut again).unwrap();
    assert!(matches!(acceptor.accept(&again), Ok(DtlsAccepted::Local)));
}
