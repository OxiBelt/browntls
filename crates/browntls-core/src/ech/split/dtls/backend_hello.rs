//! Complete back-end hello classification for the protected DTLS split path.

use alloc::string::String;
use alloc::vec::Vec;

use super::records::{HelloFragment, parse_hello};
use super::{DtlsClientFacing, Stage};
use crate::dtls::reassembly::Fragment;
use crate::ech::server::Fatal;
use crate::enums::AlertDescription;
use crate::error::Error;
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
use crate::msgs::message::MessagePayload;

enum BackendHello {
    Retry(Option<Vec<u8>>),
    Server,
}

impl DtlsClientFacing {
    /// Reassembles the back-end's entire hello before classifying it.
    pub(super) fn backend_fragment(&mut self, fragment: &HelloFragment<'_>) -> Result<(), Error> {
        let Some(hellos) = &mut self.backend_hellos else {
            return Ok(());
        };
        if hellos.push(&fragment.header, fragment.bytes, 0) == Fragment::Accepted {
            return self.drain_backend_hellos();
        }
        Ok(())
    }

    fn drain_backend_hellos(&mut self) -> Result<(), Error> {
        loop {
            let Some(hellos) = &mut self.backend_hellos else {
                return Ok(());
            };
            let Some((_, bytes)) = hellos.peek() else {
                return Ok(());
            };
            let seq = hellos.next_receive_seq();
            let parsed = parse_hello(bytes).map(|message| match message.payload {
                MessagePayload::Handshake {
                    parsed: HandshakeMessagePayload(HandshakePayload::HelloRetryRequest(hrr)),
                    ..
                } => Some(BackendHello::Retry(
                    hrr.extensions.cookie.map(|cookie| cookie.0),
                )),
                MessagePayload::Handshake {
                    parsed: HandshakeMessagePayload(HandshakePayload::ServerHello(_)),
                    ..
                } => Some(BackendHello::Server),
                _ => None,
            });
            hellos.pop();
            match parsed {
                Ok(Some(BackendHello::Retry(cookie))) => {
                    self.hello_retry_request(seq, cookie)?;
                }
                Ok(Some(BackendHello::Server)) => self.server_hello(seq)?,
                Ok(None) => {
                    return Err(self.fail(Fatal(
                        AlertDescription::UnexpectedMessage,
                        Error::General(String::from(
                            "ECH split: unexpected back-end handshake message",
                        )),
                    )));
                }
                Err(error) => {
                    return Err(self.fail(Fatal(
                        AlertDescription::DecodeError,
                        Error::InvalidMessage(error),
                    )));
                }
            }
        }
    }

    fn hello_retry_request(&mut self, seq: u16, cookie: Option<Vec<u8>>) -> Result<(), Error> {
        if self.stage != Stage::AwaitBackendHello || seq != 0 {
            return Ok(());
        }
        let Some(cookie) = cookie.filter(|cookie| !cookie.is_empty()) else {
            return Err(self.without_cookie());
        };
        self.backend_cookie = Some(cookie);
        self.cookie_returned = false;
        self.stage = Stage::SecondHello;
        let mut second =
            crate::dtls::reassembly::Reassembler::new(self.max_second_hello, self.max_second_hello);
        second.set_next_receive_seq(1);
        self.second = Some(second);
        Ok(())
    }

    fn server_hello(&mut self, seq: u16) -> Result<(), Error> {
        match (self.stage, seq) {
            (Stage::AwaitBackendHello, 0) => return Err(self.without_cookie()),
            (Stage::AwaitServerHello, 1) if self.cookie_returned => self.validated = true,
            (Stage::AwaitServerHello, 1) => {
                return Err(self.fail(Fatal(
                    AlertDescription::IllegalParameter,
                    Error::General(String::from(
                        "ECH split: back-end hello before cookie return",
                    )),
                )));
            }
            _ => return Ok(()),
        }
        self.stage = Stage::Handshake;
        self.accepted = None;
        self.second = None;
        self.backend_hellos = None;
        self.backend_cookie = None;
        Ok(())
    }

    fn without_cookie(&mut self) -> Error {
        self.fail(Fatal(
            AlertDescription::InternalError,
            Error::General(String::from(
                "ECH client-facing server: the back-end server answered without \
                 the cookie exchange that validates the client's address",
            )),
        ))
    }
}
