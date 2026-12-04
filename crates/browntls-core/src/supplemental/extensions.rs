//! The hello extensions that negotiate supplemental data, as they travel
//! in a ClientHello or a ServerHello.
//!
//! The bodies are kept as received and decoded only by an endpoint that
//! takes part in the negotiation: one that does not (the feature off, TLS
//! 1.3, DTLS) treats them as before, as extensions it does not use.

use alloc::vec::Vec;

use crate::error::InvalidMessage;
use crate::msgs::base::PayloadU16;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::ExtensionType;

/// The supplemental data extensions of one hello message, each body as
/// received or to be sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SupplementalExtensions {
    /// RFC 4681 §2: a `UserMappingTypeList`.
    pub(crate) user_mapping: Option<Vec<u8>>,
    /// RFC 5878 §2.1: an `authz_format_list` for data from the client.
    pub(crate) client_authz: Option<Vec<u8>>,
    /// RFC 5878 §2.2: an `authz_format_list` for data from the server.
    pub(crate) server_authz: Option<Vec<u8>>,
}

impl SupplementalExtensions {
    /// The types present, for unsolicited-extension checks.
    pub(crate) fn types(&self) -> impl Iterator<Item = ExtensionType> + '_ {
        self.slots()
            .into_iter()
            .filter(|(_, body)| body.is_some())
            .map(|(typ, _)| typ)
    }

    /// Appends the extensions present to an extension block.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        for (typ, body) in self.slots() {
            if let Some(body) = body {
                typ.encode(out);
                PayloadU16::encode_slice(body, out);
            }
        }
    }

    /// The extensions in sending order.
    fn slots(&self) -> [(ExtensionType, &Option<Vec<u8>>); 3] {
        [
            (ExtensionType::UserMapping, &self.user_mapping),
            (ExtensionType::ClientAuthz, &self.client_authz),
            (ExtensionType::ServerAuthz, &self.server_authz),
        ]
    }

    /// Takes the body of extension `typ`, one of those this type holds.
    pub(crate) fn read(
        &mut self,
        typ: ExtensionType,
        body: &mut Reader<'_>,
    ) -> Result<(), InvalidMessage> {
        let slot = match typ {
            ExtensionType::UserMapping => &mut self.user_mapping,
            ExtensionType::ClientAuthz => &mut self.client_authz,
            ExtensionType::ServerAuthz => &mut self.server_authz,
            _ => return Err(InvalidMessage::UnexpectedMessage("supplemental extension")),
        };
        *slot = Some(body.rest().to_vec());
        Ok(())
    }
}
