//! `client-facing --async` and `client-facing --unbuffered`: the
//! client-facing server of ECH split mode over `browntls-tokio`
//! (`browntls::tokio::ech_split`), on a single-threaded Tokio runtime.
//!
//! Each connection is decided by a `ClientFacingAcceptor`. A forwarded one
//! is relayed to its back-end server by `Forward::relay`; a local one is
//! completed by `Local::into_stream` (`--async`) or
//! `Local::into_unbuffered_stream` (`--unbuffered`), then answered as the
//! Tokio servers answer.

use std::io::ErrorKind;
use std::sync::Arc;

use browntls::ServerConfig;
use browntls::ech::EchServerConfig;
use browntls::tokio::ech_split::{ClientFacingAcceptor, Decided, Forward, Local};
use browntls::tokio::{TlsAcceptor, unbuffered};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::output::{Value, emit, is_ech_required_io};
use super::{IO_TIMEOUT, Options, Result, async_io, required, unbuffered_io};

/// Completes the connections the client-facing server keeps.
enum LocalAcceptor {
    Buffered(TlsAcceptor),
    Unbuffered(unbuffered::TlsAcceptor),
}

impl LocalAcceptor {
    /// The `io` field of this mode's events.
    fn io(&self) -> &'static str {
        match self {
            Self::Buffered(_) => "async",
            Self::Unbuffered(_) => "tokio-unbuffered",
        }
    }
}

/// The client-facing server of split mode over Tokio transports; `local`
/// completes the connections that are not forwarded.
pub(super) fn client_facing(
    o: &Options,
    ech: Arc<EchServerConfig>,
    local: Arc<ServerConfig>,
) -> Result<()> {
    let local = if o.unbuffered_io {
        LocalAcceptor::Unbuffered(unbuffered::TlsAcceptor::from(local))
    } else {
        LocalAcceptor::Buffered(TlsAcceptor::from(local))
    };
    let acceptor = ClientFacingAcceptor::new(ech);
    async_io::runtime()?.block_on(async {
        let listen = required(o.listen.as_ref(), "--listen")?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|e| format!("bind {listen}: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        emit(&[
            ("event", "listening".into()),
            ("addr", addr.to_string().into()),
            ("io", local.io().into()),
        ]);
        let mut failed = None;
        for index in 0..o.accept {
            let (sock, peer) = listener
                .accept()
                .await
                .map_err(|e| format!("accept: {e}"))?;
            if let Err(e) = front(o, &acceptor, &local, sock, index).await {
                emit(&[
                    ("event", "error".into()),
                    ("index", Value::Num(index)),
                    ("peer", peer.to_string().into()),
                    ("message", e.clone().into()),
                    ("io", local.io().into()),
                ]);
                failed = Some(e);
            }
        }
        failed.map_or(Ok(()), |e| {
            Err(format!("at least one connection failed: {e}"))
        })
    })
}

/// Decides one connection, then relays or completes it.
async fn front(
    o: &Options,
    acceptor: &ClientFacingAcceptor,
    local: &LocalAcceptor,
    sock: TcpStream,
    index: usize,
) -> Result<()> {
    let decided = async_io::bounded("client-facing", acceptor.accept(sock)).await?;
    let (decision, ech, server_name) = match &decided {
        Decided::Forward(f) => ("Forward", f.ech_status(), f.server_name()),
        Decided::Local(l) => ("Local", l.ech_status(), l.server_name()),
        _ => return Err("client-facing: an unknown decision".into()),
    };
    let server_name = server_name.unwrap_or("none").to_owned();
    emit(&[
        ("event", "client-facing".into()),
        ("index", Value::Num(index)),
        ("decision", decision.into()),
        ("ech", format!("{ech:?}").into()),
        ("server_name", server_name.clone().into()),
        ("io", local.io().into()),
    ]);
    match decided {
        Decided::Forward(forward) => relay(o, forward, &server_name, index, local.io()).await,
        Decided::Local(conn) => complete(o, conn, local, index).await,
        _ => Err("client-facing: an unknown decision".into()),
    }
}

/// Relays a forwarded connection to the back-end server for `name`.
async fn relay(
    o: &Options,
    forward: Forward<TcpStream>,
    name: &str,
    index: usize,
    io: &'static str,
) -> Result<()> {
    let addr = o
        .backends
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, addr)| addr.as_str())
        .ok_or_else(|| format!("no back-end server for {name:?}"))?;
    let backend = async_io::connect_with_retry(addr, o.wait).await?;
    let mut fields = vec![
        ("event", "relayed".into()),
        ("index", Value::Num(index)),
        ("io", io.into()),
    ];
    match timeout(IO_TIMEOUT, forward.relay(backend)).await {
        Ok(Ok((to_backend, to_client))) => {
            let count = |n: u64| Value::Num(n.try_into().unwrap_or(usize::MAX));
            fields.push(("to_backend", count(to_backend)));
            fields.push(("to_client", count(to_client)));
        }
        // A peer that closes its socket with data still unread resets the
        // connection; the blocking relay treats that as the end too. The
        // relay reports it as an error, without the byte counts.
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionReset => {
            fields.push(("reset", Value::Bool(true)));
        }
        Ok(Err(e)) => return Err(format!("relay: {e}")),
        Err(_) => return Err("relay: timed out".into()),
    }
    emit(&fields);
    Ok(())
}

/// Completes a local connection as the public name and answers it. A
/// client refusing the rejection (`ech_required`) is reported as such, not
/// as an error.
async fn complete(
    o: &Options,
    conn: Local<TcpStream>,
    local: &LocalAcceptor,
    index: usize,
) -> Result<()> {
    #[cfg(feature = "zstd")]
    super::observed_zstd::reset();
    let ech = conn.ech_status();
    let handshake = match local {
        LocalAcceptor::Buffered(acceptor) => {
            match timeout(IO_TIMEOUT, conn.into_stream(acceptor)).await {
                Ok(Ok(tls)) => return async_io::answer(tls, index, o).await,
                Ok(Err(e)) => Ok(e),
                Err(_) => Err(()),
            }
        }
        LocalAcceptor::Unbuffered(acceptor) => {
            match timeout(IO_TIMEOUT, conn.into_unbuffered_stream(acceptor)).await {
                Ok(Ok(tls)) => return unbuffered_io::answer(tls, index, o).await,
                Ok(Err(e)) => Ok(e),
                Err(_) => Err(()),
            }
        }
    };
    let error = handshake.map_err(|()| "handshake: timed out".to_owned())?;
    // The client's Finished and its `ech_required` alert may be read
    // together, failing the handshake (otherwise the first read fails).
    if !is_ech_required_io(&error) {
        return Err(format!("handshake: {error}"));
    }
    async_io::ech_required(index, ech, local.io());
    Ok(())
}
