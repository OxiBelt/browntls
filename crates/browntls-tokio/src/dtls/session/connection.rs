//! What the event server's connection offers a session: negotiated
//! parameters, exporters, the datagram size and connection IDs. The
//! connection lives in the event server that the driver owns, so each call
//! travels the command queue and its result comes back on a channel of its
//! own.

use std::io;

use browntls_core::dtls::{
    ConnectionIdUsage, ServerConnection, SrtpKeyingMaterial, SrtpProtectionProfile,
};
use browntls_core::pki_types::CertificateDer;
use browntls_core::{HandshakeKind, ProtocolVersion, SupportedCipherSuite};
use tokio::sync::oneshot;

use super::super::{MAX_DATAGRAM, io_error};
use super::{Request, UdpSession, driver_gone};
use crate::heartbeat::heartbeat_error;

/// What a session's connection negotiated, and its current datagram size
/// and connection IDs, as [`UdpSession::parameters`] found them.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SessionParameters {
    /// `DTLSv1_3` or `DTLSv1_2`.
    pub protocol_version: Option<ProtocolVersion>,
    /// The negotiated cipher suite.
    pub cipher_suite: Option<SupportedCipherSuite>,
    /// The negotiated ALPN protocol.
    pub alpn_protocol: Option<Vec<u8>>,
    /// The client's certificate chain, end entity first, if it sent one
    /// (in the handshake or answering a post-handshake request).
    pub peer_certificates: Option<Vec<CertificateDer<'static>>>,
    /// A full or resumed handshake.
    pub handshake_kind: Option<HandshakeKind>,
    /// The server name the client indicated.
    pub server_name: Option<String>,
    /// The largest datagram the connection sends.
    pub mtu: usize,
    /// The most application data one datagram carries.
    pub max_application_data: Option<usize>,
    /// The client's CID the server sends with, if not empty.
    pub outbound_connection_id: Option<Vec<u8>>,
    /// How many spare client CIDs wait behind it.
    pub spare_outbound_connection_ids: usize,
    /// The DTLS-SRTP profile negotiated (RFC 5764), if any.
    pub srtp_protection_profile: Option<SrtpProtectionProfile>,
    /// The SRTP MKI both sides agreed on, if any.
    pub srtp_mki: Option<Vec<u8>>,
}

/// One call on the session's connection, with where its result goes.
pub(super) enum Call {
    Parameters(oneshot::Sender<SessionParameters>),
    Export {
        len: usize,
        label: Vec<u8>,
        context: Option<Vec<u8>>,
        result: oneshot::Sender<io::Result<Vec<u8>>>,
    },
    SetMtu {
        mtu: usize,
        result: oneshot::Sender<io::Result<()>>,
    },
    Issue {
        count: u8,
        usage: ConnectionIdUsage,
        result: oneshot::Sender<io::Result<usize>>,
    },
    RequestIds {
        count: u8,
        result: oneshot::Sender<io::Result<()>>,
    },
    Rotate(oneshot::Sender<io::Result<bool>>),
    SrtpKeys(oneshot::Sender<io::Result<SrtpKeyingMaterial>>),
    Heartbeat {
        payload: Vec<u8>,
        padding: usize,
        result: oneshot::Sender<io::Result<()>>,
    },
    TakeHeartbeat(oneshot::Sender<Option<Vec<u8>>>),
}

impl Call {
    /// Runs the call on `conn` and sends its result. What it queues for
    /// the client is sent by the event server's next operations.
    pub(super) fn run(self, conn: &mut ServerConnection) {
        match self {
            Self::Parameters(result) => {
                let _ = result.send(SessionParameters {
                    protocol_version: conn.protocol_version(),
                    cipher_suite: conn.negotiated_cipher_suite(),
                    alpn_protocol: conn.alpn_protocol().map(<[u8]>::to_vec),
                    peer_certificates: conn.peer_certificates().map(<[_]>::to_vec),
                    handshake_kind: conn.handshake_kind(),
                    server_name: conn.server_name().map(str::to_owned),
                    mtu: conn.mtu(),
                    max_application_data: conn.max_application_data(),
                    outbound_connection_id: conn.outbound_connection_id().map(<[u8]>::to_vec),
                    spare_outbound_connection_ids: conn.spare_outbound_connection_ids(),
                    srtp_protection_profile: conn.srtp_protection_profile(),
                    srtp_mki: conn.srtp_mki().map(<[u8]>::to_vec),
                });
            }
            Self::Export {
                len,
                label,
                context,
                result,
            } => {
                let _ = result.send(
                    conn.export_keying_material(vec![0; len], &label, context.as_deref())
                        .map_err(io_error),
                );
            }
            Self::SetMtu { mtu, result } => {
                let _ = result.send(
                    conn.set_mtu(mtu)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error)),
                );
            }
            Self::Issue {
                count,
                usage,
                result,
            } => {
                let _ = result.send(conn.issue_connection_ids(count, usage).map_err(io_error));
            }
            Self::RequestIds { count, result } => {
                let _ = result.send(conn.request_connection_ids(count).map_err(io_error));
            }
            Self::Rotate(result) => {
                let _ = result.send(conn.rotate_outbound_connection_id().map_err(io_error));
            }
            Self::SrtpKeys(result) => {
                let _ = result.send(conn.srtp_keying_material().map_err(io_error));
            }
            Self::Heartbeat {
                payload,
                padding,
                result,
            } => {
                let _ = result.send(
                    conn.send_heartbeat_request(&payload, padding)
                        .map_err(heartbeat_error),
                );
            }
            Self::TakeHeartbeat(result) => {
                let _ = result.send(conn.take_heartbeat_response());
            }
        }
    }
}

impl UdpSession {
    /// What the connection negotiated (version, suite, ALPN, the client's
    /// certificates, the handshake kind, the server name), and its current
    /// datagram size and CIDs. The connection is the event server's, so
    /// the call travels the command queue like [`Self::send`]; it sends
    /// nothing to the client. Cancellation before execution submits nothing.
    pub async fn parameters(&self) -> io::Result<SessionParameters> {
        self.call(Call::Parameters).await
    }

    /// Derives `len` bytes of keying material bound to this session (RFC
    /// 9846 §7.5 with the DTLS label prefix; the connection's
    /// `export_keying_material`), through the command queue like
    /// [`Self::parameters`]. A length, or a label and context together, over
    /// 65,535 bytes (each call is charged as one datagram of the command
    /// budget, see [`SessionLimits`](super::SessionLimits)) is
    /// `InvalidInput`; a refusal of the connection is `InvalidData`.
    pub async fn export_keying_material(
        &self,
        len: usize,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> io::Result<Vec<u8>> {
        let input = label.len().saturating_add(context.map_or(0, <[u8]>::len));
        if len > MAX_DATAGRAM || input > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "exporter input or output exceeds the session command byte cap",
            ));
        }
        let (label, context) = (label.to_vec(), context.map(<[u8]>::to_vec));
        self.call(|result| Call::Export {
            len,
            label,
            context,
            result,
        })
        .await?
    }

    /// Sets the largest datagram the server sends to this client (the
    /// connection's `set_mtu`: 256 to 65,507 bytes), through the command
    /// queue like [`Self::parameters`]. A refused size is `InvalidInput`.
    pub async fn set_mtu(&self, mtu: usize) -> io::Result<()> {
        self.call(|result| Call::SetMtu { mtu, result }).await?
    }

    /// Issues up to `count` fresh receiving CIDs to the client in a
    /// NewConnectionId message (RFC 9147 §9; the connection's
    /// `issue_connection_ids`), through the command queue like
    /// [`Self::parameters`], and returns how many it issued. The event
    /// server sends the message and retransmits it until the client
    /// acknowledges it, while the driver runs. A refusal (DTLS 1.2, no
    /// receiving CID negotiated, an update still unacknowledged) is
    /// `InvalidData` and leaves the session open.
    pub async fn issue_connection_ids(
        &self,
        count: u8,
        usage: ConnectionIdUsage,
    ) -> io::Result<usize> {
        self.call(|result| Call::Issue {
            count,
            usage,
            result,
        })
        .await?
    }

    /// Asks the client for `count` spare CIDs in a RequestConnectionId
    /// message (RFC 9147 §9; the connection's `request_connection_ids`),
    /// as [`Self::issue_connection_ids`] issues them; [`Self::parameters`]
    /// counts the spares that arrived.
    pub async fn request_connection_ids(&self, count: u8) -> io::Result<()> {
        self.call(|result| Call::RequestIds { count, result })
            .await?
    }

    /// Sends to the client with its next spare CID from now on, retiring
    /// the current one (RFC 9147 §9; the connection's
    /// `rotate_outbound_connection_id`); `false` without a spare. Through
    /// the command queue like [`Self::parameters`].
    pub async fn rotate_outbound_connection_id(&self) -> io::Result<bool> {
        self.call(Call::Rotate).await?
    }

    /// The SRTP master keys and salts of both directions (RFC 5764 §4.2;
    /// the connection's `srtp_keying_material`), through the command queue
    /// like [`Self::parameters`]. Without DTLS-SRTP negotiated it is
    /// `InvalidData`.
    pub async fn srtp_keying_material(&self) -> io::Result<SrtpKeyingMaterial> {
        self.call(Call::SrtpKeys).await?
    }

    /// Sends a HeartbeatRequest (RFC 6520 §3) of `payload` and `padding`
    /// random bytes (at least 16; the connection's
    /// `send_heartbeat_request`), through the command queue like
    /// [`Self::parameters`]. The event server sends the request and
    /// retransmits it on the DTLS timer while the driver runs, until its
    /// response arrives; [`Self::take_heartbeat_response`] then returns the
    /// payload. Ten transmissions without an answer end the session; a
    /// request larger than the path MTU is a probe, abandoned after three,
    /// which measures the path only when the socket sets Don't Fragment.
    /// A payload over 65,535 bytes, and a request the connection refuses
    /// (not negotiated, not allowed by the client, one in flight, padding
    /// too short, too large), are `InvalidInput` and leave the session
    /// open.
    pub async fn send_heartbeat_request(&self, payload: &[u8], padding: usize) -> io::Result<()> {
        if payload.len() > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "heartbeat payload exceeds the session command byte cap",
            ));
        }
        let payload = payload.to_vec();
        self.call(|result| Call::Heartbeat {
            payload,
            padding,
            result,
        })
        .await?
    }

    /// The payload of the response to the last heartbeat request, once it
    /// arrived, taken (the connection's `take_heartbeat_response`), through
    /// the command queue like [`Self::parameters`].
    pub async fn take_heartbeat_response(&self) -> io::Result<Option<Vec<u8>>> {
        self.call(Call::TakeHeartbeat).await
    }

    async fn call<T>(&self, call: impl FnOnce(oneshot::Sender<T>) -> Call) -> io::Result<T> {
        let (result, response) = oneshot::channel();
        self.submit(|| Request::Connection(call(result))).await?;
        response.await.map_err(|_| driver_gone())
    }
}
