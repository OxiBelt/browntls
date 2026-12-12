// Included by `cases/dtls_ech_split.rs`: the three-party simulation of
// ECH split mode over DTLS 1.3 and helpers that read and edit
// ClientHellos in datagrams.

/// A back-end server's configuration: the certificates of `certs`, no ECH
/// keys, the back-end role.
fn split_backend_config(certs: &EchCerts, keys: &Arc<EchServerConfig>) -> Arc<ServerConfig> {
    let mut config = certs.server_config(keys, None);
    config.ech = None;
    config.ech_backend = true;
    config.ticketer = prov::Ticketer::new().unwrap();
    Arc::new(config)
}

const TUNNEL_PEER: &[u8] = b"127.0.0.1:8443";
const TUNNEL_ID: &[u8] = b"ech-split-test";
const TUNNEL_PSK: &[u8] = b"0123456789abcdef0123456789abcdef";

fn split_tunnel_configs() -> (BackendTunnelClientConfig, BackendTunnelServerConfig) {
    let provider = || Arc::new(prov::default_provider());
    let name = || DnsName::try_from("relay.example").unwrap().to_owned();
    let client = BackendTunnelClientConfig::with_psk(
        provider(),
        name(),
        TUNNEL_ID.to_vec(),
        TUNNEL_PSK.to_vec(),
    )
    .unwrap();
    let server = BackendTunnelServerConfig::with_psks(
        provider(),
        name(),
        vec![(TUNNEL_ID.to_vec(), TUNNEL_PSK.to_vec())],
        prov::Ticketer::new().unwrap(),
    )
    .unwrap();
    (client, server)
}

/// A back-end server as the simulation drives it: a `dtls::Acceptor` until
/// it keeps a connection (`EchRetry`), or a connection from the start.
struct SplitBackend {
    acceptor: Option<dtls::Acceptor>,
    conn: Option<dtls::ServerConnection>,
    tunnel_acceptor: BackendTunnelAcceptor,
    tunnel: Option<BackendTunnel>,
    replies: VecDeque<Vec<u8>>,
    inner_replies: VecDeque<Vec<u8>>,
    inner_received: Vec<Vec<u8>>,
    inner_sent: Vec<Vec<u8>>,
}

impl SplitBackend {
    fn accepting(config: Arc<ServerConfig>) -> Self {
        let (_, tunnel_config) = split_tunnel_configs();
        Self {
            acceptor: Some(dtls::Acceptor::new(config).unwrap()),
            conn: None,
            tunnel_acceptor: tunnel_config.acceptor().unwrap(),
            tunnel: None,
            replies: VecDeque::new(),
            inner_replies: VecDeque::new(),
            inner_received: Vec::new(),
            inner_sent: Vec::new(),
        }
    }

    fn connected(conn: dtls::ServerConnection) -> Self {
        let (_, tunnel_config) = split_tunnel_configs();
        Self {
            acceptor: None,
            conn: Some(conn),
            tunnel_acceptor: tunnel_config.acceptor().unwrap(),
            tunnel: None,
            replies: VecDeque::new(),
            inner_replies: VecDeque::new(),
            inner_received: Vec::new(),
            inner_sent: Vec::new(),
        }
    }

    fn conn(&mut self) -> &mut dtls::ServerConnection {
        self.conn.as_mut().expect("a back-end connection")
    }
}

impl Endpoint for SplitBackend {
    fn write(&mut self, out: &mut Vec<u8>, now: Duration) -> bool {
        if let Some(reply) = self.replies.pop_front() {
            out.extend_from_slice(&reply);
            return true;
        }
        let Some(tunnel) = &mut self.tunnel else {
            return false;
        };
        if let Some(datagram) = tunnel.take_outer_datagram(now).unwrap() {
            out.extend_from_slice(&datagram);
            return true;
        }
        let mut inner = Vec::new();
        if let Some(reply) = self.inner_replies.pop_front() {
            inner = reply;
        } else {
            let Some(conn) = &mut self.conn else {
                return false;
            };
            if !conn.write_datagram(&mut inner, now).unwrap() {
                return false;
            }
        }
        self.inner_sent.push(inner.clone());
        tunnel.send_inner_datagram(&inner).unwrap();
        if let Some(datagram) = tunnel.take_outer_datagram(now).unwrap() {
            out.extend_from_slice(&datagram);
            true
        } else {
            false
        }
    }

    fn read(&mut self, datagram: &mut [u8], now: Duration) -> Result<Vec<Vec<u8>>, Error> {
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.read_outer_datagram(datagram, now)?;
        } else {
            let mut out = Vec::new();
            match self
                .tunnel_acceptor
                .accept(datagram, TUNNEL_PEER, &mut out, now)?
            {
                BackendTunnelAccepted::Retry => self.replies.push_back(out),
                BackendTunnelAccepted::Connection(tunnel) => {
                    self.tunnel = Some(*tunnel);
                    if !out.is_empty() {
                        self.replies.push_back(out);
                    }
                }
                BackendTunnelAccepted::Ignored | BackendTunnelAccepted::Rejected => {}
                _ => {}
            }
        }
        let mut data = Vec::new();
        if let Some(tunnel) = &mut self.tunnel {
            while let Some(mut inner) = tunnel.take_inner_datagram() {
                self.inner_received.push(inner.clone());
                if let Some(conn) = &mut self.conn {
                    data.extend(Endpoint::read(&mut **conn, &mut inner, now)?);
                } else {
                    let acceptor = self.acceptor.as_ref().expect("an acceptor");
                    let mut out = Vec::new();
                    match acceptor.accept(&mut inner, PEER, &mut out, now)? {
                        dtls::Accepted::EchRetry(conn) => self.conn = Some(*conn),
                        dtls::Accepted::Connection(conn) => self.conn = Some(*conn),
                        _ => {}
                    }
                    if !out.is_empty() {
                        self.inner_replies.push_back(out);
                    }
                }
            }
        }
        Ok(data)
    }

    fn timeout(&self) -> Option<Duration> {
        self.conn
            .as_ref()
            .and_then(|conn| conn.next_timeout())
            .into_iter()
            .chain(self.tunnel.as_ref().and_then(BackendTunnel::next_timeout))
            .min()
    }

    fn on_timeout(&mut self, now: Duration) -> Result<(), Error> {
        if let Some(conn) = &mut self.conn {
            conn.handle_timeout(now)?;
        }
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.handle_timeout(now)?;
        }
        Ok(())
    }

    fn handshaking(&self) -> bool {
        self.tunnel
            .as_ref()
            .is_none_or(|tunnel| !tunnel.is_authenticated())
            || self.conn.as_ref().is_none_or(|conn| conn.is_handshaking())
    }
}

/// The client-facing server as the simulation drives it.
enum Front {
    Accepting(DtlsClientFacingAcceptor),
    Forward(Box<DtlsClientFacing>),
}

/// The network between a client, the client-facing server and a back-end
/// server, and the virtual clock.
struct SplitSim {
    now: Duration,
    c2f: Link,
    f2c: Link,
    f2b: Link,
    b2f: Link,
    front: Front,
    /// The first error of the client-facing server.
    front_error: Option<Error>,
    /// First datagrams classified as local.
    locals: usize,
    /// Every datagram the client and the client-facing server sent to
    /// the next hop.
    from_client: Vec<Vec<u8>>,
    to_backend: Vec<Vec<u8>>,
    /// UDP payload bytes from and to the client.
    client_bytes: usize,
    sent_to_client: usize,
    client_received: Vec<Vec<u8>>,
    backend_received: Vec<Vec<u8>>,
}

impl SplitSim {
    fn new(acceptor: DtlsClientFacingAcceptor, links: [Link; 4]) -> Self {
        let [c2f, f2c, f2b, b2f] = links;
        Self {
            now: Duration::from_secs(1000),
            c2f,
            f2c,
            f2b,
            b2f,
            front: Front::Accepting(acceptor),
            front_error: None,
            locals: 0,
            from_client: Vec::new(),
            to_backend: Vec::new(),
            client_bytes: 0,
            sent_to_client: 0,
            client_received: Vec::new(),
            backend_received: Vec::new(),
        }
    }

    fn perfect(acceptor: DtlsClientFacingAcceptor) -> Self {
        Self::new(acceptor, [(); 4].map(|()| Link::perfect()))
    }

    fn forward(&self) -> &DtlsClientFacing {
        match &self.front {
            Front::Forward(forward) => forward,
            Front::Accepting(_) => panic!("nothing was forwarded"),
        }
    }

    fn client_sent(&mut self, datagram: &[u8]) {
        self.from_client.push(datagram.to_vec());
        self.client_bytes += datagram.len();
        let result = match &mut self.front {
            Front::Accepting(acceptor) => match acceptor.accept(datagram) {
                Ok(DtlsAccepted::Forward(unrouted)) => {
                    let (client_config, _) = split_tunnel_configs();
                    match unrouted.connect_backend(&client_config) {
                        Ok(forward) => {
                            self.front = Front::Forward(forward);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                }
                Ok(_) => {
                    self.locals += 1;
                    Ok(())
                }
                Err(err) => Err(err),
            },
            Front::Forward(forward) => forward.read_client(datagram),
        };
        if let Err(err) = result {
            self.front_error.get_or_insert(err);
        }
    }

    fn backend_sent(&mut self, datagram: &[u8]) {
        if let Front::Forward(forward) = &mut self.front
            && let Err(err) = forward.read_backend_tunnel(datagram, self.now)
        {
            self.front_error.get_or_insert(err);
        }
    }

    /// Sends what the client-facing server queued, checking the limit of
    /// RFC 9147 §5.1 until the address is validated.
    fn drain_front(&mut self) -> bool {
        let Front::Forward(forward) = &mut self.front else {
            return false;
        };
        let mut moved = false;
        loop {
            match forward.take_for_backend_tunnel(self.now) {
                Ok(Some(datagram)) => {
                    self.to_backend.push(datagram.clone());
                    self.f2b.send(datagram);
                    moved = true;
                }
                Ok(None) => break,
                Err(error) => {
                    self.front_error.get_or_insert(error);
                    break;
                }
            }
        }
        while let Some(datagram) = forward.take_for_client() {
            self.sent_to_client += datagram.len();
            if !forward.is_address_validated() {
                assert!(
                    self.sent_to_client <= 3 * self.client_bytes,
                    "{} bytes sent for {} received",
                    self.sent_to_client,
                    self.client_bytes
                );
            }
            self.f2c.send(datagram);
            moved = true;
        }
        moved
    }

    fn run(
        &mut self,
        client: &mut dyn Endpoint,
        backend: &mut dyn Endpoint,
        until: impl Fn(&dyn Endpoint, &dyn Endpoint) -> bool,
    ) -> Result<(), Failure> {
        for _ in 0..100_000 {
            let mut moved = false;
            let mut out = Vec::new();
            while client.write(&mut out, self.now) {
                self.c2f.send(std::mem::take(&mut out));
                moved = true;
            }
            while backend.write(&mut out, self.now) {
                self.b2f.send(std::mem::take(&mut out));
                moved = true;
            }
            while let Some(datagram) = self.c2f.inbox.pop_front() {
                self.client_sent(&datagram);
                moved = true;
            }
            while let Some(datagram) = self.b2f.inbox.pop_front() {
                self.backend_sent(&datagram);
                moved = true;
            }
            moved |= self.drain_front();
            while let Some(mut datagram) = self.f2b.inbox.pop_front() {
                let data = backend
                    .read(&mut datagram, self.now)
                    .map_err(Failure::Server)?;
                self.backend_received.extend(data);
                moved = true;
            }
            while let Some(mut datagram) = self.f2c.inbox.pop_front() {
                let data = client
                    .read(&mut datagram, self.now)
                    .map_err(Failure::Client)?;
                self.client_received.extend(data);
                moved = true;
            }
            if moved {
                continue;
            }
            let links = [&mut self.c2f, &mut self.f2c, &mut self.f2b, &mut self.b2f];
            if links.iter().any(|link| link.held.is_some()) {
                links.into_iter().for_each(Link::release);
                continue;
            }
            if until(client, backend) {
                return Ok(());
            }
            let front_timeout = match &self.front {
                Front::Forward(forward) => forward.next_backend_timeout(),
                Front::Accepting(_) => None,
            };
            let next = [client.timeout(), backend.timeout(), front_timeout]
                .into_iter()
                .flatten()
                .min()
                .ok_or(Failure::Stalled)?;
            self.now = self.now.max(next);
            client.on_timeout(self.now).map_err(Failure::Client)?;
            backend.on_timeout(self.now).map_err(Failure::Server)?;
            if let Front::Forward(forward) = &mut self.front {
                forward
                    .handle_backend_timeout(self.now)
                    .map_err(Failure::Server)?;
            }
        }
        panic!("the simulation did not settle");
    }

    fn handshake(
        &mut self,
        client: &mut dtls::ClientConnection,
        backend: &mut SplitBackend,
    ) -> Result<(), Failure> {
        self.run(&mut **client, backend, settled)
    }

    /// One datagram of application data each way, through the
    /// client-facing server.
    fn exchange(&mut self, client: &mut dtls::ClientConnection, backend: &mut SplitBackend) {
        // Application data is not retransmitted: no more losses.
        for link in [&mut self.c2f, &mut self.f2c, &mut self.f2b, &mut self.b2f] {
            link.policy = Box::new(|_, _| Fate::Deliver);
        }
        let mut out = Vec::new();
        client.send(b"to the back-end", &mut out).unwrap();
        self.c2f.inbox.push_back(std::mem::take(&mut out));
        backend.conn().send(b"to the client", &mut out).unwrap();
        backend.inner_sent.push(out.clone());
        backend
            .tunnel
            .as_mut()
            .expect("an authenticated back-end tunnel")
            .send_inner_datagram(&out)
            .unwrap();
        self.run(&mut **client, backend, settled).unwrap();
        assert!(self.backend_received.contains(&b"to the back-end".to_vec()));
        assert!(self.client_received.contains(&b"to the client".to_vec()));
    }
}

fn split_keys(id: u8) -> (EchCerts, Arc<EchServerConfig>) {
    (EchCerts::new(), ech_keys(id))
}

fn split_client(certs: &EchCerts, keys: &EchServerConfig) -> dtls::ClientConnection {
    ech_client(certs.client(ech_enable(keys)))
}

/// Both ends agree on an accepted offer made through the client-facing
/// server, and the back-end server saw the inner hello.
fn assert_split_accepted(client: &dtls::ClientConnection, backend: &mut SplitBackend) {
    let backend = backend.conn();
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert_eq!(backend.ech_status(), EchStatus::Accepted);
    assert_eq!(backend.server_name(), Some(ECH_SECRET));
    assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));
    assert!(!client.is_handshaking() && !backend.is_handshaking());
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::DTLSv1_3));
}

/// Where the parts of the ClientHello that `datagram`'s first record holds
/// whole lie: the body's start and the extensions' block (with its length
/// prefix). `None` for anything else.
fn hello_layout(datagram: &[u8]) -> Option<(usize, Range<usize>)> {
    let u24 = |at: usize| usize::from(datagram[at]) << 16 | usize::from(datagram[at + 1]) << 8;
    let u24 = |at: usize| u24(at) | usize::from(datagram[at + 2]);
    let u16_at = |at: usize| usize::from(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
    if datagram.len() < 25 || datagram[0] != 22 || datagram[13] != 1 {
        return None;
    }
    if u24(19) != 0 || u24(22) != u24(14) {
        return None;
    }
    let mut at = 25 + 34;
    at += 1 + usize::from(datagram[at]);
    at += 1 + usize::from(datagram[at]);
    at += 2 + u16_at(at);
    at += 1 + usize::from(datagram[at]);
    Some((25, at..at + 2 + u16_at(at)))
}

/// The extensions of the whole ClientHello in `datagram`.
fn hello_extensions(datagram: &[u8]) -> Vec<(u16, Range<usize>)> {
    let Some((_, block)) = hello_layout(datagram) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut at = block.start + 2;
    while at + 4 <= block.end {
        let typ = u16::from_be_bytes([datagram[at], datagram[at + 1]]);
        let len = usize::from(u16::from_be_bytes([datagram[at + 2], datagram[at + 3]]));
        out.push((typ, at + 4..at + 4 + len));
        at += 4 + len;
    }
    out
}

/// The body of extension `typ` of the whole ClientHello in `datagram`.
fn hello_extension(datagram: &[u8], typ: u16) -> Option<Range<usize>> {
    hello_extensions(datagram)
        .into_iter()
        .find_map(|(t, range)| (t == typ).then_some(range))
}

/// The ClientHello with `message_seq` that `datagrams` carry in epoch-0
/// fragments, as one record holding it whole, if they hold all of it.
fn reassembled(datagrams: &[Vec<u8>], message_seq: u16) -> Option<Vec<u8>> {
    let u24 = |b: &[u8]| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]);
    let mut header = None;
    let mut body: Vec<Option<u8>> = Vec::new();
    for datagram in datagrams {
        let mut at = 0;
        while at + 13 <= datagram.len() && datagram[at] == 22 && datagram[at + 3..at + 5] == [0, 0]
        {
            let len = usize::from(u16::from_be_bytes([datagram[at + 11], datagram[at + 12]]));
            let mut fragments = &datagram[at + 13..at + 13 + len];
            while fragments.len() >= 12 {
                let (h, rest) = fragments.split_at(12);
                let (offset, length) = (u24(&h[6..9]), u24(&h[9..12]));
                if h[0] == 1 && u16::from_be_bytes([h[4], h[5]]) == message_seq {
                    header.get_or_insert_with(|| datagram[at..at + 11].to_vec());
                    body.resize(u24(&h[1..4]), None);
                    for (i, b) in rest[..length].iter().enumerate() {
                        body[offset + i] = Some(*b);
                    }
                }
                fragments = &rest[length..];
            }
            at += 13 + len;
        }
    }
    let body: Vec<u8> = body.into_iter().collect::<Option<_>>()?;
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = header?;
    out.extend_from_slice(&u16::try_from(12 + body.len()).unwrap().to_be_bytes());
    out.push(1);
    out.extend_from_slice(&len[1..]);
    out.extend_from_slice(&message_seq.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&len[1..]);
    out.extend_from_slice(&body);
    Some(out)
}

/// `datagram`, one record holding a whole ClientHello, with its extensions
/// changed by `edit` and every length adjusted.
fn edit_hello(datagram: &[u8], edit: impl FnOnce(&mut Vec<(u16, Vec<u8>)>)) -> Vec<u8> {
    let (body_start, block) = hello_layout(datagram).expect("a whole ClientHello");
    let mut extensions: Vec<(u16, Vec<u8>)> = hello_extensions(datagram)
        .into_iter()
        .map(|(typ, range)| (typ, datagram[range].to_vec()))
        .collect();
    edit(&mut extensions);
    let mut list = Vec::new();
    for (typ, body) in &extensions {
        list.extend_from_slice(&typ.to_be_bytes());
        list.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        list.extend_from_slice(body);
    }
    let mut body = datagram[body_start..block.start].to_vec();
    body.extend_from_slice(&u16::try_from(list.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&list);
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = datagram[..11].to_vec();
    out.extend_from_slice(&u16::try_from(12 + body.len()).unwrap().to_be_bytes());
    out.push(1);
    out.extend_from_slice(&len[1..]);
    out.extend_from_slice(&datagram[17..19]);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&len[1..]);
    out.extend_from_slice(&body);
    out
}

/// One routed forward and its back-end tunnel endpoint for tests that
/// exercise individual handshake datagrams outside `SplitSim`.
struct ProtectedForward {
    front: Box<DtlsClientFacing>,
    backend: Option<BackendTunnel>,
    acceptor: BackendTunnelAcceptor,
    now: Duration,
}

fn forwarded(accepted: Result<DtlsAccepted, Error>) -> ProtectedForward {
    let unrouted = match accepted {
        Ok(DtlsAccepted::Forward(unrouted)) => unrouted,
        other => panic!("{other:?}"),
    };
    let (client_config, server_config) = split_tunnel_configs();
    let front = unrouted.connect_backend(&client_config).unwrap();
    ProtectedForward {
        front,
        backend: None,
        acceptor: server_config.acceptor().unwrap(),
        now: Duration::from_secs(1000),
    }
}

impl ProtectedForward {
    /// Completes cookie admission and the protected tunnel handshake before
    /// exposing any inner datagrams to the test back-end.
    fn authenticate(&mut self) {
        for _ in 0..256 {
            while let Some(datagram) = self.front.take_for_backend_tunnel(self.now).unwrap() {
                if let Some(backend) = &mut self.backend {
                    backend.read_outer_datagram(&datagram, self.now).unwrap();
                } else {
                    let mut datagram = datagram;
                    let mut out = Vec::new();
                    match self
                        .acceptor
                        .accept(&mut datagram, TUNNEL_PEER, &mut out, self.now)
                        .unwrap()
                    {
                        BackendTunnelAccepted::Retry => {
                            self.front.read_backend_tunnel(&out, self.now).unwrap();
                        }
                        BackendTunnelAccepted::Connection(backend) => {
                            self.backend = Some(*backend);
                            if !out.is_empty() {
                                self.front.read_backend_tunnel(&out, self.now).unwrap();
                            }
                        }
                        other => panic!("unexpected tunnel admission: {other:?}"),
                    }
                }
            }
            let mut progressed = false;
            if let Some(backend) = &mut self.backend {
                while let Some(datagram) = backend.take_outer_datagram(self.now).unwrap() {
                    if !self.front.is_failed() {
                        self.front.read_backend_tunnel(&datagram, self.now).unwrap();
                    }
                    progressed = true;
                }
                if backend.is_authenticated() {
                    return;
                }
            }
            if !progressed {
                self.now += Duration::from_millis(1);
            }
        }
        panic!("protected tunnel handshake did not settle")
    }

    fn take_for_backend(&mut self) -> Vec<Vec<u8>> {
        self.authenticate();
        let backend = self.backend.as_mut().unwrap();
        let mut out = Vec::new();
        while let Some(datagram) = backend.take_inner_datagram() {
            out.push(datagram);
        }
        out
    }

    fn read_backend(&mut self, datagram: &[u8]) -> Result<(), Error> {
        self.authenticate();
        let backend = self.backend.as_mut().unwrap();
        backend.send_inner_datagram(datagram).unwrap();
        while let Some(outer) = backend.take_outer_datagram(self.now).unwrap() {
            self.front.read_backend_tunnel(&outer, self.now)?;
        }
        Ok(())
    }

    fn take_for_client(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.front.take_for_client()).collect()
    }
}

/// The datagrams released by the authenticated tunnel to the back-end.
fn for_backend(forward: &mut ProtectedForward) -> Vec<Vec<u8>> {
    forward.take_for_backend()
}

fn for_client(forward: &mut ProtectedForward) -> Vec<Vec<u8>> {
    forward.take_for_client()
}

/// An unprotected fatal alert record: its description.
fn alert_of(datagram: &[u8]) -> browntls_core::AlertDescription {
    assert_eq!((datagram[0], datagram.len(), datagram[13]), (21, 15, 2));
    browntls_core::AlertDescription::from(datagram[14])
}
