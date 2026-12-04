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
}

impl SupplementalExtensions {
    /// The types present, for unsolicited-extension checks.
    pub(crate) fn types(&self) -> impl Iterator<Item = ExtensionType> + '_ {
        [(ExtensionType::UserMapping, &self.user_mapping)]
            .into_iter()
            .filter(|(_, body)| body.is_some())
            .map(|(typ, _)| typ)
    }

    /// Appends the extensions present to an extension block.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        if let Some(body) = &self.user_mapping {
            ExtensionType::UserMapping.encode(out);
            PayloadU16::encode_slice(body, out);
        }
    }

    /// Takes the body of extension `typ`, one of those this type holds.
    pub(crate) fn read(
        &mut self,
        typ: ExtensionType,
        body: &mut Reader<'_>,
    ) -> Result<(), InvalidMessage> {
        let slot = match typ {
            ExtensionType::UserMapping => &mut self.user_mapping,
            _ => return Err(InvalidMessage::UnexpectedMessage("supplemental extension")),
        };
        *slot = Some(body.rest().to_vec());
        Ok(())
    }
}
