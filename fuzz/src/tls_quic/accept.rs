//! The `tls_quic` server that reads the first ClientHello with a
//! `quic::Acceptor` before taking its configuration, and the per-round
//! server options shared with `quic::ServerConnection::new`.

use std::sync::{Arc, Mutex};

use browntls_core::quic;
use browntls_core::{AlertDescription, Error, ServerConfig};

use super::{Delivery, End, Setup, ZeroRttSeen};

/// What a server connection of one round is set up with: resumption data
/// on the first, the 0-RTT options on the resumed one.
pub(super) struct ServerOptions<'a> {
    pub(super) round: usize,
    pub(super) setup: &'a Setup,
    pub(super) seen: &'a Arc<Mutex<Vec<ZeroRttSeen>>>,
}

/// The 0-RTT options a server takes before the ClientHello is processed,
/// on a `quic::ServerConnection` or a `quic::Accepted`.
trait ZeroRttOptions {
    fn reject_early_data(&mut self);
    fn set_zero_rtt_check(
        &mut self,
        check: Box<dyn FnOnce(&quic::ZeroRttAttempt<'_>) -> bool + Send + Sync>,
    );
}

impl ZeroRttOptions for quic::ServerConnection {
    fn reject_early_data(&mut self) {
        quic::ServerConnection::reject_early_data(self);
    }
    fn set_zero_rtt_check(
        &mut self,
        check: Box<dyn FnOnce(&quic::ZeroRttAttempt<'_>) -> bool + Send + Sync>,
    ) {
        quic::ServerConnection::set_zero_rtt_check(self, check);
    }
}

impl ZeroRttOptions for quic::Accepted {
    fn reject_early_data(&mut self) {
        quic::Accepted::reject_early_data(self);
    }
    fn set_zero_rtt_check(
        &mut self,
        check: Box<dyn FnOnce(&quic::ZeroRttAttempt<'_>) -> bool + Send + Sync>,
    ) {
        quic::Accepted::set_zero_rtt_check(self, check);
    }
}

impl ServerOptions<'_> {
    /// The 0-RTT options of a resumed round.
    fn zero_rtt(&self, server: &mut impl ZeroRttOptions) {
        if self.round == 0 {
            return;
        }
        if self.setup.reject_early_data {
            server.reject_early_data();
        }
        if let Some(answer) = self.setup.zero_rtt_check {
            let seen = self.seen.clone();
            server.set_zero_rtt_check(Box::new(move |attempt| {
                seen.lock().unwrap().push(ZeroRttSeen {
                    resumption_data: attempt.resumption_data().to_vec(),
                    transport_parameters: attempt.transport_parameters().to_vec(),
                    alpn_protocol: attempt.alpn_protocol().map(<[u8]>::to_vec),
                    server_name: attempt.server_name().map(str::to_string),
                });
                answer
            }));
        }
    }

    /// The resumption data of the first round.
    fn resumption(&self, server: &mut quic::ServerConnection) {
        if self.round == 0 {
            server.set_resumption_data(&self.setup.resumption_data);
        }
    }

    pub(super) fn apply(&self, server: &mut quic::ServerConnection) {
        self.resumption(server);
        self.zero_rtt(server);
    }
}

/// How the server's `quic::Acceptor` ended.
pub(super) enum Accept {
    Server(Box<quic::ServerConnection>),
    /// `into_connection` failed: the configuration itself, or the handshake.
    Refused(Error, Option<AlertDescription>),
    /// The ClientHello was refused (damage) or never completed, or a piece
    /// after it failed the connection.
    Failed,
}

/// Delivers the client's first flight to a `quic::Acceptor` in fuzz-chosen
/// pieces, checks what the accepted ClientHello shows, and makes the server
/// connection with `config`, which reads the pieces that came after the
/// ClientHello.
pub(super) fn accept(
    client: &mut End,
    config: &Arc<ServerConfig>,
    options: &ServerOptions<'_>,
    delivery: &mut Delivery,
) -> Accept {
    let mut hello = Vec::new();
    assert!(
        client.conn.write_hs(&mut hello).is_none(),
        "keys before the ClientHello"
    );
    client.initial_flights += 1;
    let mut acceptor = quic::Acceptor::new(options.setup.original);
    let mut accepted = None;
    let mut later = Vec::new();
    let mut read = Vec::new();
    for piece in delivery.pieces(hello) {
        if accepted.is_some() {
            later.push(piece);
            continue;
        }
        read.extend_from_slice(&piece);
        match acceptor.read_hs(&piece) {
            Ok(Some(hello)) => accepted = Some(hello),
            Ok(None) => {}
            Err((err, alert)) => {
                assert!(delivery.damaged, "an undamaged ClientHello was refused");
                if let Some(alert) = alert {
                    assert!(
                        quic::alert_from_crypto_error(quic::crypto_error_code(alert)).is_some()
                    );
                }
                same_refusal(config, options, &read, &err, alert);
                return Accept::Failed;
            }
        }
    }
    let Some(mut accepted) = accepted else {
        assert!(delivery.damaged, "an undamaged ClientHello was incomplete");
        return Accept::Failed;
    };
    // A finished acceptor reads nothing more.
    assert!(matches!(
        acceptor.read_hs(&[]),
        Err((Error::General(_), None))
    ));
    if !delivery.damaged {
        let hello = accepted.client_hello();
        assert_eq!(hello.server_name(), Some("localhost"));
        assert_eq!(
            accepted.quic_transport_parameters(),
            &options.setup.client_params[..]
        );
    }
    options.zero_rtt(&mut accepted);
    let params = options.setup.server_params.clone();
    let connection = if options.setup.selected == options.setup.original {
        accepted.into_connection(config.clone(), params)
    } else {
        accepted.into_connection_with_version(config.clone(), options.setup.selected, params)
    };
    match connection {
        Ok(mut server) => {
            options.resumption(&mut server);
            for piece in later {
                if server.read_hs(&piece).is_err() {
                    return Accept::Failed;
                }
            }
            Accept::Server(Box::new(server))
        }
        Err((err, alert)) => {
            if let Some(alert) = alert {
                assert!(quic::alert_from_crypto_error(quic::crypto_error_code(alert)).is_some());
            }
            Accept::Refused(err, alert)
        }
    }
}

/// A ClientHello the acceptor refused before any configuration is refused
/// with the same error and alert by a `quic::ServerConnection` (without ECH
/// keys) that reads the same bytes. Nothing was resumed yet, so this
/// consumes no ticket.
fn same_refusal(
    config: &Arc<ServerConfig>,
    options: &ServerOptions<'_>,
    read: &[u8],
    err: &Error,
    alert: Option<AlertDescription>,
) {
    let Ok(mut server) = quic::ServerConnection::new(
        config.clone(),
        options.setup.original,
        options.setup.server_params.clone(),
    ) else {
        return;
    };
    assert_eq!(
        server.read_hs(read).as_ref(),
        Err(err),
        "acceptor and connection differ"
    );
    assert_eq!(
        server.alert(),
        alert,
        "acceptor and connection alerts differ"
    );
}
