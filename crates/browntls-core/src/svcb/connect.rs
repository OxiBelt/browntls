use alloc::vec::Vec;

use super::{PreparedAttempt, Transport};
use crate::pki_types::ServerName;
use crate::{ClientServerIdentity, Error, dtls, quic};

impl PreparedAttempt {
    /// Start buffered TLS for this stream endpoint.
    #[cfg(feature = "std")]
    pub fn client_connection(&self) -> Result<crate::ClientConnection, Error> {
        self.require(Transport::Tls)?;
        match self.service_identity() {
            Some(identity) => {
                crate::ClientConnection::new_with_identity(self.config.clone(), identity)
            }
            None => crate::ClientConnection::new(self.config.clone(), self.server_name()),
        }
    }

    /// Start unbuffered TLS for this stream endpoint.
    pub fn unbuffered_client_connection(
        &self,
    ) -> Result<crate::client::UnbufferedClientConnection, Error> {
        self.require(Transport::Tls)?;
        match self.service_identity() {
            Some(identity) => crate::client::UnbufferedClientConnection::new_with_identity(
                self.config.clone(),
                identity,
            ),
            None => crate::client::UnbufferedClientConnection::new(
                self.config.clone(),
                self.server_name(),
            ),
        }
    }

    /// Start QUIC-TLS with the supplied version and transport parameters.
    pub fn quic_connection(
        &self,
        version: quic::Version,
        params: Vec<u8>,
    ) -> Result<quic::ClientConnection, Error> {
        self.require(Transport::Quic)?;
        match self.service_identity() {
            Some(identity) => quic::ClientConnection::new_with_identity(
                self.config.clone(),
                version,
                identity,
                params,
            ),
            None => quic::ClientConnection::new(
                self.config.clone(),
                version,
                self.server_name(),
                params,
            ),
        }
    }

    /// Start low-level DTLS using the caller's endpoint settings.
    pub fn dtls_connection(
        &self,
        settings: dtls::Settings,
    ) -> Result<dtls::ClientConnection, Error> {
        self.require(Transport::Dtls)?;
        match self.service_identity() {
            Some(identity) => dtls::ClientConnection::new_with_identity_and_settings(
                self.config.clone(),
                identity,
                settings,
            ),
            None => dtls::ClientConnection::new_with_settings(
                self.config.clone(),
                self.server_name(),
                settings,
            ),
        }
    }

    fn require(&self, transport: Transport) -> Result<(), Error> {
        if self.endpoint.transport == transport {
            Ok(())
        } else {
            Err(Error::General(
                "SVCB attempt does not match the requested transport".into(),
            ))
        }
    }

    fn server_name(&self) -> ServerName<'static> {
        self.origin.clone().into()
    }

    fn service_identity(&self) -> Option<ClientServerIdentity> {
        self.identity
            .as_deref()
            .map(|identity| ClientServerIdentity::new(self.server_name(), identity.clone()))
    }
}
