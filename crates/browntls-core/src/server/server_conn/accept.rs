//! Reading a ClientHello before a [`ServerConfig`] is chosen: the part the
//! buffered [`Acceptor`](super::Acceptor) (`std`) and the
//! [`UnbufferedAcceptor`](super::UnbufferedAcceptor) share.
//!
//! Both drive a [`ConnectionCore`] parked in [`Accepting`]: the first
//! ClientHello is read with [`ConnectionCore::first_handshake_message`] and
//! checked with the configuration-independent part of the handshake
//! ([`hs::process_client_hello`]); once the application has chosen a
//! configuration, [`configure`] applies it to the same core, which then
//! continues exactly as a connection created with that configuration would
//! (deframer, handshake joiner and CommonState carried over).
//!
//! The QUIC acceptor (`quic::Acceptor`, RFC 9001) shares the same steps on
//! a core with QUIC state: [`read_quic_client_hello`] takes CRYPTO bytes
//! instead of records, and [`configure_quic`] adds the QUIC checks of the
//! configuration and the server's transport parameters.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{ClientHello, ServerConfig, ServerConnectionData};
use crate::common_state::{CommonState, Side};
use crate::conn::{ConnectionCore, Context, State};
use crate::enums::{AlertDescription, HandshakeType, ProtocolVersion, SignatureScheme};
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::msgs::base::Payload;
use crate::msgs::codec::Reader as CodecReader;
use crate::msgs::deframer::DeframerBuffer;
use crate::msgs::handshake::{ClientHelloPayload, HandshakeMessagePayload, HandshakePayload};
use crate::msgs::message::{Message, MessagePayload};
use crate::server::hs;
use crate::sync::Arc;

/// A core for an acceptor: no configuration yet, so it only reads the
/// first ClientHello (see [`read_client_hello`]).
pub(super) fn accepting_core() -> ConnectionCore<ServerConnectionData> {
    ConnectionCore::new(
        Box::new(Accepting),
        ServerConnectionData::default(),
        CommonState::new(Side::Server),
    )
}

/// A core for a QUIC acceptor: [`accepting_core`] with QUIC state, so that
/// the ClientHello checks include the QUIC ones (RFC 9001 §8.2, §8.4) and
/// alerts are recorded for CRYPTO_ERROR instead of queued as records.
pub(crate) fn accepting_quic_core(quic: crate::quic::Quic) -> ConnectionCore<ServerConnectionData> {
    let mut core = accepting_core();
    core.common_state.quic = Some(Box::new(quic));
    core
}

/// The ClientHello an acceptor read, checked by [`hs::process_client_hello`].
///
/// The parsed payload is kept apart from its encoding, so that
/// [`Self::client_hello`] needs no fallible match on a [`Message`]; the
/// message is rebuilt (without copying) by [`configure`].
pub(crate) struct AcceptedHello {
    version: ProtocolVersion,
    payload: ClientHelloPayload,
    encoded: Payload<'static>,
    sig_schemes: Vec<SignatureScheme>,
}

impl AcceptedHello {
    /// What a certificate resolver would see of the ClientHello.
    pub(crate) fn client_hello<'a>(&'a self, data: &'a ServerConnectionData) -> ClientHello<'a> {
        ClientHello::new(data.sni.as_ref(), &self.sig_schemes, &self.payload)
    }

    fn into_message(self) -> (Message<'static>, Vec<SignatureScheme>) {
        let message = Message {
            version: self.version,
            payload: MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(self.payload)),
                encoded: self.encoded,
            },
        };
        (message, self.sig_schemes)
    }
}

/// Reads the first ClientHello from `buffer` into `core` (made by
/// [`accepting_core`]).
///
/// Returns `None` while the ClientHello is incomplete: the records read so
/// far are discarded from `buffer` and their handshake bytes kept in the
/// core's joiner. Before it, only `change_cipher_spec` records are allowed
/// (set aside for a stateless HelloRetryRequest, RFC 9846 §4.3.2); anything
/// else, a malformed record or a ClientHello that fails the
/// configuration-independent checks ends the core with an error and a
/// queued fatal alert.
pub(super) fn read_client_hello(
    core: &mut ConnectionCore<ServerConnectionData>,
    buffer: &mut impl DeframerBuffer,
) -> Result<Option<AcceptedHello>, Error> {
    let result = match core.first_handshake_message(buffer) {
        Ok(Some(message)) => checked(core, message).map(Some),
        Ok(None) => Ok(None),
        Err(err) => Err(err),
    };
    result.map_err(|err| failed(core, err))
}

/// QUIC (RFC 9001 §4.1.3): reads the first ClientHello from in-order
/// CRYPTO bytes into `core` (made by [`accepting_quic_core`]).
///
/// Returns `None` while the ClientHello is incomplete, its bytes kept in the
/// core's joiner. Once it is complete, also returns the bytes of `data` that
/// did not fit in the joiner after it; the bytes that did stay in the
/// joiner. Both belong to whatever follows the ClientHello, for
/// [`configure_quic`] to judge. A malformed message, a first message that
/// is not a ClientHello, or a ClientHello that fails the
/// configuration-independent checks ends the core with an error and, unless
/// RFC 9001 makes it a PROTOCOL_VIOLATION, a recorded alert.
pub(crate) fn read_quic_client_hello(
    core: &mut ConnectionCore<ServerConnectionData>,
    data: &[u8],
) -> Result<Option<(AcceptedHello, Vec<u8>)>, Error> {
    let result = first_quic_message(core, data).and_then(|read| match read {
        Some((message, rest)) => checked(core, message).map(|hello| Some((hello, rest))),
        None => Ok(None),
    });
    result.map_err(|err| failed(core, err))
}

/// Pushes `data` into the joiner until a whole handshake message is there,
/// as [`ConnectionCore::read_quic_handshake`] does, and returns that message
/// with the bytes of `data` not pushed.
fn first_quic_message(
    core: &mut ConnectionCore<ServerConnectionData>,
    mut data: &[u8],
) -> Result<Option<(Message<'static>, Vec<u8>)>, Error> {
    loop {
        let joiner = &mut core.deframer.joiner;
        let take = data.len().min(joiner.room());
        if take > 0 {
            if let Err(err) = joiner.push(&data[..take]) {
                return Err(match err {
                    Error::InvalidMessage(e) => core
                        .common_state
                        .send_fatal_alert(AlertDescription::from(e), err),
                    other => other,
                });
            }
            data = &data[take..];
        }
        if let Some(len) = joiner.complete_message_len() {
            let bytes = &joiner.buffered()[..len];
            let version = ProtocolVersion::TLSv1_2;
            let parsed =
                match HandshakeMessagePayload::read_version(&mut CodecReader::init(bytes), version)
                {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        return Err(core
                            .common_state
                            .send_fatal_alert(AlertDescription::from(e), Error::from(e)));
                    }
                };
            let message = Message {
                version,
                payload: MessagePayload::Handshake {
                    parsed,
                    encoded: Payload::Borrowed(bytes),
                },
            }
            .into_owned();
            joiner.consume(len);
            return Ok(Some((message, data.to_vec())));
        }
        if data.is_empty() {
            return Ok(None);
        }
        if take == 0 {
            // Unreachable: the joiner refuses a declared length that does
            // not fit before it fills up.
            return Err(core.common_state.send_fatal_alert(
                AlertDescription::DecodeError,
                InvalidMessage::HandshakePayloadTooLarge,
            ));
        }
    }
}

/// Runs the configuration-independent ClientHello checks on `message`, in
/// the order a connection runs them: `ech_outer_extensions` first (RFC 9849
/// §5.1, which every ECH role checks before anything else), then
/// [`hs::process_client_hello`].
pub(super) fn check_client_hello<'a>(
    message: &'a Message<'_>,
    cx: &mut Context<'_, ServerConnectionData>,
) -> Result<(&'a ClientHelloPayload, Vec<SignatureScheme>), Error> {
    if let Some((payload, _)) = crate::ech::server::client_hello(message) {
        crate::ech::server::check_outer_extensions(payload)
            .map_err(|fatal| fatal.send(cx.common))?;
    }
    hs::process_client_hello(message, false, cx)
}

/// [`check_client_hello`] for an acceptor's `core`, keeping the message.
fn checked(
    core: &mut ConnectionCore<ServerConnectionData>,
    message: Message<'static>,
) -> Result<AcceptedHello, Error> {
    let mut cx = Context {
        common: &mut core.common_state,
        data: &mut core.data,
    };
    let (_, sig_schemes) = check_client_hello(&message, &mut cx)?;
    // `process_client_hello` accepted it as a ClientHello, so the
    // `else` branch is unreachable; it is an error rather than a panic.
    let Message {
        version,
        payload:
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(payload)),
                encoded,
            },
    } = message
    else {
        return Err(client_hello_expected(&message.payload));
    };
    Ok(AcceptedHello {
        version,
        payload,
        encoded,
        sig_schemes,
    })
}

/// Continues the handshake in `core` with `config`, from the ClientHello
/// [`read_client_hello`] returned.
///
/// Applies the checks and settings that a connection created with `config`
/// gets ([`ServerConfig::apply_to`]), then, with ECH keys in `config`
/// (RFC 9849 §7.1), replaces an accepted encrypted ClientHello by the inner
/// one (checked again by [`hs::process_client_hello`]), and processes the
/// ClientHello as [`hs::ExpectClientHello`] does: stateless retry cookie,
/// version, suite and group, certificate, early data, the first flight.
///
/// As for every handshake message, a ClientHello that changes the read key
/// (TLS 1.3) must end its record (RFC 8446 §5.1): handshake bytes that
/// followed it in its record, still in the joiner, are refused
/// ([`ConnectionCore::check_read_key_change`]).
///
/// On error the core has failed ([`ConnectionCore::fail`]: a TLS 1.2
/// session it resumed is forgotten) and a fatal alert is queued, also when
/// `config` itself is refused (`internal_error`).
pub(super) fn configure(
    core: &mut ConnectionCore<ServerConnectionData>,
    hello: AcceptedHello,
    config: Arc<ServerConfig>,
) -> Result<(), Error> {
    let epoch = core.read_epoch();
    let result = handshake_with(core, hello, config)
        .and_then(|state| core.check_read_key_change(epoch).map(|()| state));
    match result {
        Ok(state) => {
            core.state = Ok(state);
            Ok(())
        }
        Err(err) => Err(failed(core, err)),
    }
}

/// [`configure`] for a QUIC core: checks `config` as a QUIC server
/// connection does, answers with transport parameters `params`, handles
/// the ClientHello, then the bytes that came after it (`rest`, and those
/// left in the joiner).
///
/// Those bytes are refused as a PROTOCOL_VIOLATION when the ClientHello
/// moved the client to the Handshake level (RFC 9001 §4.1.3), and are
/// otherwise read as [`ConnectionCore::read_quic_handshake`] reads them
/// (after a HelloRetryRequest, where the client has nothing more to send).
/// On error the core has failed, with the alert recorded where there is one:
/// `internal_error` when `config` itself is refused.
pub(crate) fn configure_quic(
    core: &mut ConnectionCore<ServerConnectionData>,
    hello: AcceptedHello,
    config: Arc<ServerConfig>,
    params: Vec<u8>,
    rest: &[u8],
) -> Result<(), Error> {
    if let Err(err) = ConnectionCore::check_quic_server_config(&config) {
        return Err(failed(core, err));
    }
    let read_level = |core: &ConnectionCore<ServerConnectionData>| {
        core.common_state.quic.as_ref().map(|q| q.read_level)
    };
    let before = read_level(core);
    if let Some(quic) = &mut core.common_state.quic {
        quic.local_params = params;
    }
    configure(core, hello, config)?;
    let pending = !core.deframer.joiner.is_empty() || !rest.is_empty();
    if !pending {
        return Ok(());
    }
    if read_level(core) != before {
        return Err(core.fail(PeerMisbehaved::KeyEpochWithPendingFragment.into()));
    }
    core.read_quic_handshake(rest)
}

fn handshake_with(
    core: &mut ConnectionCore<ServerConnectionData>,
    hello: AcceptedHello,
    config: Arc<ServerConfig>,
) -> Result<Box<dyn State<ServerConnectionData>>, Error> {
    config.apply_to(&mut core.common_state)?;
    let mut cx = Context {
        common: &mut core.common_state,
        data: &mut core.data,
    };
    let (outer, outer_sig_schemes) = hello.into_message();
    // RFC 9849 §7.1: an encrypted ClientHello that decrypts replaces the one
    // the acceptor saw.
    let inner = crate::ech::server::process_client_hello(
        config.ech_role(),
        &mut cx.data.ech,
        cx.common,
        &outer,
        false,
        &*config.key_log,
    )?;
    let state = hs::ExpectClientHello::new(config);
    match &inner {
        Some(inner) => {
            let (payload, sig_schemes) = hs::process_client_hello(inner, false, &mut cx)?;
            state.with_certified_key(sig_schemes, payload, inner, &mut cx)
        }
        None => {
            let payload = match &outer.payload {
                MessagePayload::Handshake {
                    parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(payload)),
                    ..
                } => payload,
                // `into_message` built a ClientHello: unreachable.
                other => return Err(client_hello_expected(other)),
            };
            state.with_certified_key(outer_sig_schemes, payload, &outer, &mut cx)
        }
    }
}

/// Ends `core` with `err`, making sure a fatal alert is queued.
fn failed(core: &mut ConnectionCore<ServerConnectionData>, err: Error) -> Error {
    let err =
        ConnectionCore::<ServerConnectionData>::ensure_alert_sent(&mut core.common_state, err);
    core.fail(err)
}

fn client_hello_expected(payload: &MessagePayload<'_>) -> Error {
    crate::check::inappropriate_handshake_message(
        payload,
        &[crate::enums::ContentType::Handshake],
        &[HandshakeType::ClientHello],
    )
}

/// The state an acceptor's core parks in: it never handles messages itself
/// ([`read_client_hello`] reads them).
struct Accepting;

impl State<ServerConnectionData> for Accepting {
    fn handle(
        self: Box<Self>,
        _cx: &mut Context<'_, ServerConnectionData>,
        _message: Message<'_>,
    ) -> Result<Box<dyn State<ServerConnectionData>>, Error> {
        Err(Error::general(
            "Acceptor connections cannot process messages",
        ))
    }
}
