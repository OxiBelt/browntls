// Cases for the native provider (HPKE), included by `tests/dtls_native.rs`
// after `cases/dtls_ech.rs` and with `cases/dtls_config_resolver.rs`, whose
// helpers they use.
//
// A configuration resolver and Encrypted Client Hello: the choice is made on
// the outer ClientHello, and the inner one is decrypted with the keys of the
// configuration chosen.

#[test]
fn ech_is_decrypted_with_the_keys_of_the_configuration_chosen() {
    let certs = EchCerts::new();
    let keys = ech_keys(31);
    let chosen = certs.server(&keys);
    let mut base = unserved_default();
    base.hello_retry_cookies = chosen.hello_retry_cookies.clone();
    let resolver = Choosing::always(&chosen);
    let acceptor = dtls::Acceptor::new_with_settings(Arc::new(base), resolver.settings()).unwrap();
    let now = Duration::from_secs(5);
    let mut client = ech_client(certs.client(ech_enable(&keys)));
    let mut first = client_datagrams(&mut client, now).remove(0);
    let mut retry = Vec::new();
    let accepted = acceptor.accept(&mut first, PEER, &mut retry, now).unwrap();
    let dtls::Accepted::EchRetry(mut server) = accepted else {
        panic!("{accepted:?}");
    };
    client.read_datagram(&mut retry, now).unwrap();
    for mut datagram in client_datagrams(&mut client, now) {
        server.read_datagram(&mut datagram, now).unwrap();
    }
    let mut pair = Pair {
        client,
        server: *server,
    };
    let mut sim = Sim::perfect();
    sim.now = now;
    pair.handshake(&mut sim).unwrap();
    assert_ech_accepted(&pair);
    // Asked once, for the outer ClientHello, with the public name: the
    // connection that keeps the HPKE context keeps the configuration too.
    let names: Vec<_> = resolver.seen().into_iter().map(|h| h.name).collect();
    assert_eq!(names, [Some(ECH_PUBLIC.to_owned())]);
}

#[test]
fn a_rejected_ech_offer_gets_the_retry_configs_of_the_configuration_chosen() {
    let certs = EchCerts::new();
    let keys = ech_keys(32);
    let chosen = certs.server(&keys);
    let mut base = unserved_default();
    base.hello_retry_cookies = chosen.hello_retry_cookies.clone();
    let resolver = Choosing::always(&chosen);
    let acceptor = dtls::Acceptor::new_with_settings(Arc::new(base), resolver.settings()).unwrap();
    let client = ech_client(certs.client(ech_enable(&ech_keys(33))));
    let mut pair = ech_stateless_retry(&acceptor, client);
    let mut sim = Sim::perfect();
    sim.now = Duration::from_secs(5);
    match pair.handshake(&mut sim) {
        Err(Failure::Client(Error::RejectedEch(rejected))) => {
            assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(resolver.seen().len(), 2);
}
