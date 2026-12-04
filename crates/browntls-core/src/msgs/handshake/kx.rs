//! TLS 1.2 key exchange messages (RFC 8422 §5.4, RFC 5246 §7.4.3/§7.4.7),
//! and those of the PSK suites (RFC 4279 §2, RFC 5489 §2).

use alloc::vec::Vec;

use super::KeyExchangeAlgorithm;
use crate::error::InvalidMessage;
use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::{ECCurveType, NamedGroup};
use crate::verify::DigitallySignedStruct;

/// `ECParameters` restricted to named curves (RFC 8422 §5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EcParameters {
    pub(crate) curve_type: ECCurveType,
    pub(crate) named_group: NamedGroup,
}

impl Codec<'_> for EcParameters {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.curve_type.encode(bytes);
        self.named_group.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let curve_type = ECCurveType::read(r)?;
        if curve_type != ECCurveType::NamedCurve {
            return Err(InvalidMessage::UnsupportedCurveType);
        }
        Ok(Self {
            curve_type,
            named_group: NamedGroup::read(r)?,
        })
    }
}

/// The client's ECDH public value (`ClientKeyExchange` body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientEcdhParams {
    pub(crate) public: PayloadU8,
}

impl Codec<'_> for ClientEcdhParams {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.public.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let public = PayloadU8::read(r)?;
        if public.0.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self { public })
    }
}

/// `ServerECDHParams` (RFC 8422 §5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerEcdhParams {
    pub(crate) curve_params: EcParameters,
    pub(crate) public: PayloadU8,
}

impl ServerEcdhParams {
    pub(crate) fn new(group: NamedGroup, pub_key: &[u8]) -> Self {
        Self {
            curve_params: EcParameters {
                curve_type: ECCurveType::NamedCurve,
                named_group: group,
            },
            public: PayloadU8::new(pub_key.to_vec()),
        }
    }
}

impl Codec<'_> for ServerEcdhParams {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.curve_params.encode(bytes);
        self.public.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let curve_params = EcParameters::read(r)?;
        let public = PayloadU8::read(r)?;
        if public.0.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self {
            curve_params,
            public,
        })
    }
}

/// The parameters half of a decoded ServerKeyExchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ServerKeyExchangeParams {
    Ecdh(ServerEcdhParams),
}

impl ServerKeyExchangeParams {
    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Ecdh(p) => p.encode(bytes),
        }
    }
}

/// A decoded ServerKeyExchange: parameters plus the signature over them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerKeyExchange {
    pub(crate) params: ServerKeyExchangeParams,
    pub(crate) dss: DigitallySignedStruct,
}

impl ServerKeyExchange {
    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        self.params.encode(bytes);
        self.dss.encode(bytes);
    }
}

/// A ServerKeyExchange as it arrives: its layout depends on the negotiated key
/// exchange algorithm, so it is kept opaque until the suite is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ServerKeyExchangePayload {
    Known(ServerKeyExchange),
    Unknown(Payload<'static>),
}

impl Codec<'_> for ServerKeyExchangePayload {
    fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Known(x) => x.encode(bytes),
            Self::Unknown(x) => x.encode(bytes),
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        Ok(Self::Unknown(Payload::read(r).into_owned()))
    }
}

impl ServerKeyExchangePayload {
    /// Decodes the opaque payload now that the key exchange algorithm is known.
    pub(crate) fn unwrap_given_kxa(
        &self,
        kxa: KeyExchangeAlgorithm,
    ) -> Result<ServerKeyExchange, InvalidMessage> {
        match self {
            Self::Known(x) => Ok(x.clone()),
            Self::Unknown(unk) => {
                let mut r = Reader::init(unk.bytes());
                let params = match kxa {
                    KeyExchangeAlgorithm::ECDHE => {
                        ServerKeyExchangeParams::Ecdh(ServerEcdhParams::read(&mut r)?)
                    }
                    other => return Err(InvalidMessage::UnsupportedKeyExchangeAlgorithm(other)),
                };
                let dss = DigitallySignedStruct::read(&mut r)?;
                r.expect_empty("ServerKeyExchange")?;
                Ok(ServerKeyExchange { params, dss })
            }
        }
    }
}

/// The ServerKeyExchange of a PSK suite: the identity hint, then for
/// `ECDHE_PSK` the ECDH parameters (RFC 5489 §2). It is not signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PskServerKeyExchange {
    pub(crate) hint: PayloadU16,
    pub(crate) ecdh: Option<ServerEcdhParams>,
}

impl PskServerKeyExchange {
    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        self.hint.encode(bytes);
        if let Some(ecdh) = &self.ecdh {
            ecdh.encode(bytes);
        }
    }

    /// Decodes `bytes`; with `ecdh` the ECDH parameters must follow the
    /// hint, without them nothing may.
    pub(crate) fn read_bytes(bytes: &[u8], ecdh: bool) -> Result<Self, InvalidMessage> {
        let mut r = Reader::init(bytes);
        let hint = PayloadU16::read(&mut r)?;
        let ecdh = match ecdh {
            true => Some(ServerEcdhParams::read(&mut r)?),
            false => None,
        };
        r.expect_empty("ServerKeyExchange")?;
        Ok(Self { hint, ecdh })
    }
}

/// The ClientKeyExchange of a PSK suite: the identity, then for
/// `ECDHE_PSK` the client's ECDH public value (RFC 5489 §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PskClientKeyExchange {
    pub(crate) identity: PayloadU16,
    pub(crate) ecdh: Option<ClientEcdhParams>,
}

impl PskClientKeyExchange {
    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        self.identity.encode(bytes);
        if let Some(ecdh) = &self.ecdh {
            ecdh.encode(bytes);
        }
    }

    /// Decodes `bytes`; with `ecdh` the public value must follow the
    /// identity, without it nothing may.
    pub(crate) fn read_bytes(bytes: &[u8], ecdh: bool) -> Result<Self, InvalidMessage> {
        let mut r = Reader::init(bytes);
        let identity = PayloadU16::read(&mut r)?;
        let ecdh = match ecdh {
            true => Some(ClientEcdhParams::read(&mut r)?),
            false => None,
        };
        r.expect_empty("ClientKeyExchange")?;
        Ok(Self { identity, ecdh })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enums::SignatureScheme;

    #[test]
    fn ecdhe_server_kx_roundtrip() {
        let skx = ServerKeyExchange {
            params: ServerKeyExchangeParams::Ecdh(ServerEcdhParams::new(
                NamedGroup::X25519,
                &[1; 32],
            )),
            dss: DigitallySignedStruct::new(SignatureScheme::ED25519, alloc::vec![2; 64]),
        };
        let mut enc = Vec::new();
        skx.encode(&mut enc);
        let opaque = ServerKeyExchangePayload::read_bytes(&enc).unwrap();
        assert_eq!(
            opaque
                .unwrap_given_kxa(KeyExchangeAlgorithm::ECDHE)
                .unwrap(),
            skx
        );
        assert_eq!(
            opaque.unwrap_given_kxa(KeyExchangeAlgorithm::DHE),
            Err(InvalidMessage::UnsupportedKeyExchangeAlgorithm(
                KeyExchangeAlgorithm::DHE
            ))
        );
        // explicit curve type is refused
        let bad = [1, 0, 0x1d, 1, 1];
        assert_eq!(
            ServerEcdhParams::read_bytes(&bad),
            Err(InvalidMessage::UnsupportedCurveType)
        );
        // empty point refused
        assert_eq!(
            ClientEcdhParams::read_bytes(&[0]),
            Err(InvalidMessage::IllegalEmptyValue)
        );
    }

    #[test]
    fn psk_key_exchange_roundtrip() {
        for ecdh in [false, true] {
            let skx = PskServerKeyExchange {
                hint: PayloadU16::new(b"hint".to_vec()),
                ecdh: ecdh.then(|| ServerEcdhParams::new(NamedGroup::X25519, &[3; 32])),
            };
            let mut enc = Vec::new();
            skx.encode(&mut enc);
            assert_eq!(PskServerKeyExchange::read_bytes(&enc, ecdh), Ok(skx));
            // The other layout does not parse.
            assert!(PskServerKeyExchange::read_bytes(&enc, !ecdh).is_err());

            let ckx = PskClientKeyExchange {
                identity: PayloadU16::new(b"client".to_vec()),
                ecdh: ecdh.then(|| ClientEcdhParams {
                    public: PayloadU8::new(alloc::vec![4; 32]),
                }),
            };
            let mut enc = Vec::new();
            ckx.encode(&mut enc);
            assert_eq!(PskClientKeyExchange::read_bytes(&enc, ecdh), Ok(ckx));
            assert!(PskClientKeyExchange::read_bytes(&enc, !ecdh).is_err());
            enc.push(0);
            assert!(PskClientKeyExchange::read_bytes(&enc, ecdh).is_err());
        }
        // RFC 4279 §2: a `PSK` ServerKeyExchange is the hint alone, which
        // may be empty.
        assert_eq!(
            PskServerKeyExchange::read_bytes(&[0, 0], false)
                .unwrap()
                .hint,
            PayloadU16::empty()
        );
        assert!(PskServerKeyExchange::read_bytes(&[0], false).is_err());
    }
}
