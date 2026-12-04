//! The `user_mapping` extension and its supplemental data (RFC 4681): a
//! client's hint, for a server that maps client certificates to directory
//! accounts, of the user principal name or domain to look the user up in.
//!
//! ```text
//! struct {
//!       UserMappingType user_mapping_types<1..2^8-1>;
//! } UserMappingTypeList;                       /* the extension */
//!
//! struct {
//!        UserMappingType user_mapping_version;
//!        uint16 user_mapping_length;
//!        select(UserMappingType) {
//!              case upn_domain_hint: UpnDomainHint;
//!        }
//! } UserMappingData;
//!
//! struct {
//!    UserMappingData user_mapping_data_list<1..2^16-1>;
//! } UserMappingDataList;                       /* user_mapping_data(0) */
//!
//! struct {
//!        opaque user_principal_name<0..2^16-1>;
//!        opaque domain_name<0..2^16-1>;
//! } UpnDomainHint;                             /* upn_domain_hint(64) */
//! ```

use alloc::string::{String, ToString};
use core::fmt;

use super::SupplementalDataError;

/// The longest `user_principal_name` a [`UpnDomainHint`] may hold, in
/// bytes. A local bound that keeps a SupplementalData message within one
/// handshake message.
pub const MAX_USER_PRINCIPAL_NAME_LEN: usize = 1024;

/// The longest `domain_name` a [`UpnDomainHint`] may hold, in bytes: the
/// longest domain name in text form (RFC 1034 §3.1).
pub const MAX_DOMAIN_NAME_LEN: usize = 253;

/// A UPN domain hint (`upn_domain_hint`, RFC 4681 §6): a user principal
/// name of the form `user@domain`, a domain name, or both.
///
/// It is an unauthenticated hint (RFC 4681 §5): a server must
/// authenticate the user by the client certificate alone, for example by
/// finding the account the hint names and checking that it holds that
/// certificate.
///
/// Its `Debug` output shows the lengths of the names, not the names: the
/// hint may itself be sensitive (RFC 4681 §5).
#[derive(Clone, PartialEq, Eq)]
pub struct UpnDomainHint {
    user_principal_name: Option<String>,
    domain_name: Option<String>,
}

impl fmt::Debug for UpnDomainHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpnDomainHint")
            .field(
                "user_principal_name_len",
                &self.user_principal_name.as_ref().map(String::len),
            )
            .field(
                "domain_name_len",
                &self.domain_name.as_ref().map(String::len),
            )
            .finish()
    }
}

impl UpnDomainHint {
    /// A hint with a user principal name, a domain name, or both (RFC 4681
    /// §6: at least one of them).
    ///
    /// `user_principal_name` must be `user@domain`, where `user` is a
    /// non-empty UTF-8 string without `@` and `domain` a domain name;
    /// `domain_name` must be a domain name: one or more labels of ASCII
    /// letters, digits and hyphens, each starting and ending with a letter
    /// or digit and at most 63 bytes long, separated by dots. A name with
    /// other characters must first be converted to its ASCII form (RFC
    /// 4681 §6, RFC 3490). Neither may be empty or longer than
    /// [`MAX_USER_PRINCIPAL_NAME_LEN`] and [`MAX_DOMAIN_NAME_LEN`] bytes.
    pub fn new(
        user_principal_name: Option<&str>,
        domain_name: Option<&str>,
    ) -> Result<Self, SupplementalDataError> {
        if user_principal_name.is_none() && domain_name.is_none() {
            return Err(SupplementalDataError::EmptyUpnDomainHint);
        }
        if let Some(upn) = user_principal_name
            && (upn.len() > MAX_USER_PRINCIPAL_NAME_LEN || !valid_user_principal_name(upn))
        {
            return Err(SupplementalDataError::InvalidUserPrincipalName);
        }
        if let Some(domain) = domain_name
            && !valid_domain_name(domain)
        {
            return Err(SupplementalDataError::InvalidDomainName);
        }
        Ok(Self {
            user_principal_name: user_principal_name.map(ToString::to_string),
            domain_name: domain_name.map(ToString::to_string),
        })
    }

    /// The user principal name, `user@domain`, if the hint has one.
    pub fn user_principal_name(&self) -> Option<&str> {
        self.user_principal_name.as_deref()
    }

    /// The domain name, if the hint has one.
    pub fn domain_name(&self) -> Option<&str> {
        self.domain_name.as_deref()
    }
}

/// `user@domain`: one `@`, a non-empty user part, a domain name after it.
fn valid_user_principal_name(upn: &str) -> bool {
    match upn.split_once('@') {
        Some((user, domain)) => !user.is_empty() && valid_domain_name(domain),
        None => false,
    }
}

/// A domain name in the usual text form (RFC 4681 §6, RFC 1034 §3.5).
fn valid_domain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_DOMAIN_NAME_LEN
        && name.split('.').all(|label| {
            let bytes = label.as_bytes();
            match (bytes.first(), bytes.last()) {
                (Some(first), Some(last)) => {
                    bytes.len() <= 63
                        && first.is_ascii_alphanumeric()
                        && last.is_ascii_alphanumeric()
                        && bytes
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                }
                _ => false,
            }
        })
}

#[cfg(feature = "tls12")]
pub(crate) use wire::*;

/// The wire forms, TLS 1.2 only.
#[cfg(feature = "tls12")]
mod wire {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{SupplementalDataError, UpnDomainHint};
    use crate::error::InvalidMessage;
    use crate::msgs::base::PayloadU16;
    use crate::msgs::codec::{
        Codec, ListLength, Reader, encode_vec_u8, read_list_prefix, read_nonempty_vec_u8,
    };

    enum_builder! {
        /// The TLS UserMappingType registry (RFC 4681 §7).
        #[repr(u8)]
        pub(crate) enum UserMappingType {
            /// RFC 4681 §6.
            UpnDomainHint => 0x40,
        }
    }

    /// The most `UserMappingData` entries a received `UserMappingDataList`
    /// may hold; more is a `decode_error`.
    pub(crate) const MAX_USER_MAPPING_DATA: usize = 16;

    /// Why a received `UserMappingDataList` was refused.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum ReceiveError {
        /// Framing (`decode_error`).
        Decode(InvalidMessage),
        /// A hint that breaks RFC 4681 §6, or two of them
        /// (`illegal_parameter`).
        Illegal(SupplementalDataError),
    }

    impl From<InvalidMessage> for ReceiveError {
        fn from(err: InvalidMessage) -> Self {
            Self::Decode(err)
        }
    }

    /// The `UserMappingDataList` holding `hint` alone.
    pub(crate) fn encode_list(hint: &UpnDomainHint) -> Vec<u8> {
        let mut inner = Vec::new();
        PayloadU16::encode_slice(
            hint.user_principal_name().unwrap_or_default().as_bytes(),
            &mut inner,
        );
        PayloadU16::encode_slice(
            hint.domain_name().unwrap_or_default().as_bytes(),
            &mut inner,
        );
        let mut entry = Vec::new();
        UserMappingType::UpnDomainHint.encode(&mut entry);
        PayloadU16::encode_slice(&inner, &mut entry);
        let mut out = Vec::new();
        PayloadU16::encode_slice(&entry, &mut out);
        out
    }

    /// The UPN domain hint of a received `UserMappingDataList`, if it has
    /// one. Hints of other types are skipped: RFC 4681 §3 lets the server
    /// use whichever applicable hint it supports.
    pub(crate) fn read_list(data: &[u8]) -> Result<Option<UpnDomainHint>, ReceiveError> {
        let mut r = Reader::init(data);
        let mut list = read_list_prefix(ListLength::U16, &mut r)?;
        r.expect_empty("UserMappingDataList")?;
        if !list.any_left() {
            return Err(InvalidMessage::IllegalEmptyList("UserMappingDataList").into());
        }
        let mut hint = None;
        let mut count = 0;
        while list.any_left() {
            count += 1;
            if count > MAX_USER_MAPPING_DATA {
                return Err(InvalidMessage::MessageTooLarge.into());
            }
            let typ = UserMappingType::read(&mut list)?;
            let body = PayloadU16::read(&mut list)?.0;
            if typ != UserMappingType::UpnDomainHint {
                continue;
            }
            if hint.is_some() {
                return Err(ReceiveError::Illegal(
                    SupplementalDataError::DuplicateUpnDomainHint,
                ));
            }
            hint = Some(read_hint(&body)?);
        }
        Ok(hint)
    }

    /// A received `UpnDomainHint`, checked like one built locally except
    /// for the local length bounds: the message bounds it already.
    fn read_hint(body: &[u8]) -> Result<UpnDomainHint, ReceiveError> {
        let mut r = Reader::init(body);
        let upn = PayloadU16::read(&mut r)?.0;
        let domain = PayloadU16::read(&mut r)?.0;
        r.expect_empty("UpnDomainHint")?;
        let text = |bytes: &[u8], err| -> Result<Option<String>, ReceiveError> {
            match bytes.is_empty() {
                true => Ok(None),
                false => core::str::from_utf8(bytes)
                    .map(|s| Some(String::from(s)))
                    .map_err(|_| ReceiveError::Illegal(err)),
            }
        };
        let upn = text(&upn, SupplementalDataError::InvalidUserPrincipalName)?;
        let domain = text(&domain, SupplementalDataError::InvalidDomainName)?;
        if upn.is_none() && domain.is_none() {
            return Err(ReceiveError::Illegal(
                SupplementalDataError::EmptyUpnDomainHint,
            ));
        }
        if let Some(upn) = &upn
            && !super::valid_user_principal_name(upn)
        {
            return Err(ReceiveError::Illegal(
                SupplementalDataError::InvalidUserPrincipalName,
            ));
        }
        if let Some(domain) = &domain
            && !super::valid_domain_name(domain)
        {
            return Err(ReceiveError::Illegal(
                SupplementalDataError::InvalidDomainName,
            ));
        }
        Ok(UpnDomainHint {
            user_principal_name: upn,
            domain_name: domain,
        })
    }

    /// The `user_mapping` extension body that lists `upn_domain_hint`, the
    /// one type this crate offers and accepts.
    pub(crate) fn type_list() -> Vec<u8> {
        let mut out = Vec::new();
        encode_vec_u8(&mut out, &[UserMappingType::UpnDomainHint]);
        out
    }

    /// Whether a received `UserMappingTypeList` lists `upn_domain_hint`;
    /// `offered` is what we may accept in it, if not everything.
    pub(crate) fn read_type_list(
        body: &[u8],
        offered: Option<&[UserMappingType]>,
    ) -> Result<bool, ReceiveError> {
        let mut r = Reader::init(body);
        let types: Vec<UserMappingType> = read_nonempty_vec_u8(&mut r, "UserMappingTypeList")?;
        r.expect_empty("UserMappingTypeList")?;
        if let Some(offered) = offered
            && types.iter().any(|typ| !offered.contains(typ))
        {
            return Err(ReceiveError::Illegal(
                SupplementalDataError::UnofferedUserMappingType,
            ));
        }
        Ok(types.contains(&UserMappingType::UpnDomainHint))
    }

    /// The user mapping part of one side's supplemental data state.
    #[derive(Debug, Default)]
    pub(crate) struct UserMappingState {
        /// Both hellos listed `upn_domain_hint`.
        pub(crate) negotiated: bool,
        /// Client: our hint went out.
        pub(crate) sent: bool,
        /// Server: the hint the client sent, if any.
        pub(crate) received: Option<UpnDomainHint>,
    }
}
