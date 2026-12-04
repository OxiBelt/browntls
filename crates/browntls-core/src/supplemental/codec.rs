//! The SupplementalData handshake message (RFC 4680 §2).
//!
//! ```text
//! struct {
//!       SupplementalDataEntry supp_data<1..2^24-1>;
//! } SupplementalData;
//!
//! struct {
//!       SupplementalDataType supp_data_type;
//!       uint16 supp_data_length;
//!       select(SupplementalDataType) { }
//! } SupplementalDataEntry;
//! ```

use alloc::vec::Vec;

use super::MAX_SUPPLEMENTAL_DATA_ENTRIES;
use crate::error::InvalidMessage;
use crate::msgs::base::PayloadU16;
use crate::msgs::codec::{Codec, ListLength, Reader, encode_list, read_list};
use crate::msgs::handshake::MAX_HANDSHAKE_SIZE;

enum_builder! {
    /// The TLS Supplemental Data Formats registry (`SupplementalDataType`,
    /// RFC 4680 §5).
    #[repr(u16)]
    pub(crate) enum SupplementalDataType {
        /// `user_mapping_data`, a `UserMappingDataList` (RFC 4681 §3).
        UserMappingData => 0x0000,
        /// `authz_data`, an `AuthorizationData` (RFC 5878 §3).
        AuthzData => 0x4002,
    }
}

/// One `SupplementalDataEntry`: a type and its data, at most 2^16-1 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SupplementalDataEntry {
    pub(crate) typ: SupplementalDataType,
    pub(crate) data: Vec<u8>,
}

impl Codec<'_> for SupplementalDataEntry {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.typ.encode(bytes);
        PayloadU16::encode_slice(&self.data, bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let typ = SupplementalDataType::read(r)?;
        let data = PayloadU16::read(r)?.0;
        Ok(Self { typ, data })
    }
}

/// The body of a SupplementalData message: one or more entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SupplementalData(pub(crate) Vec<SupplementalDataEntry>);

impl Codec<'_> for SupplementalData {
    fn encode(&self, bytes: &mut Vec<u8>) {
        encode_list(
            ListLength::U24 {
                max: MAX_HANDSHAKE_SIZE as usize,
                error: InvalidMessage::MessageTooLarge,
            },
            &self.0,
            bytes,
        );
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let entries = read_list(
            ListLength::U24 {
                max: MAX_HANDSHAKE_SIZE as usize,
                error: InvalidMessage::MessageTooLarge,
            },
            r,
            MAX_SUPPLEMENTAL_DATA_ENTRIES,
        )?;
        // RFC 4680 §2: `supp_data<1..2^24-1>`.
        if entries.is_empty() {
            return Err(InvalidMessage::IllegalEmptyList("SupplementalData"));
        }
        Ok(Self(entries))
    }
}
