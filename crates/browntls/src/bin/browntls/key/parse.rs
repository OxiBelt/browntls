//! Reading private keys: PKCS #8 (`PRIVATE KEY`), PKCS #1
//! (`RSA PRIVATE KEY`) and SEC 1 (`EC PRIVATE KEY`), in PEM or DER.

use browntls::pki_types::pem::{self, SectionKind};
use browntls_crypto::composite_mldsa;
use browntls_crypto::curve448::ed448;
use browntls_crypto::curve25519::ed25519;
use browntls_crypto::der::Reader;
use browntls_crypto::mldsa::{self, MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use browntls_crypto::nist::{p256, p384, p521};
use browntls_crypto::rsa::{RsaKeyAlgorithm, RsaPrivateKey};
use browntls_crypto::slhdsa;
use browntls_crypto::zeroize::Zeroizing;

use super::{OID_EC_PUBLIC_KEY, PrivateKey};
use crate::error::{Error, Result};

/// `rsaEncryption` (RFC 8017 appendix C).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `id-RSASSA-PSS` (RFC 4055 §3.1).
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

/// The form of a DER private key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Pkcs8,
    Pkcs1,
    Sec1,
}

/// Parses a private key from PEM (the first key block) or DER (PKCS #8).
pub(crate) fn parse_private_key(input: &[u8]) -> Result<PrivateKey> {
    if !is_pem(input) {
        return from_der(input, Form::Pkcs8);
    }
    if contains(input, b"-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return Err(Error::new(
            "encrypted private keys are not supported; decrypt the key first",
        ));
    }
    for section in pem::sections(input) {
        let (kind, der) = section.map_err(|e| Error::new(format!("PEM: {e}")))?;
        let der = Zeroizing(der);
        let form = match kind {
            SectionKind::PrivateKey => Form::Pkcs8,
            SectionKind::RsaPrivateKey => Form::Pkcs1,
            SectionKind::EcPrivateKey => Form::Sec1,
            _ => continue,
        };
        return from_der(&der, form);
    }
    Err(Error::new("no private key found"))
}

/// Whether `input` looks like PEM rather than DER.
pub(crate) fn is_pem(input: &[u8]) -> bool {
    contains(input, b"-----BEGIN ")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn from_der(der: &[u8], form: Form) -> Result<PrivateKey> {
    let invalid = |e: browntls_crypto::Error| Error::new(format!("invalid private key: {e}"));
    match form {
        Form::Pkcs1 => Ok(PrivateKey::Rsa(
            Box::new(RsaPrivateKey::from_pkcs1_der(der).map_err(invalid)?),
            RsaKeyAlgorithm::RsaEncryption,
        )),
        Form::Sec1 => {
            let curve = sec1_curve(der).map_err(invalid)?;
            ec_key(&curve, der, true).map_err(invalid)
        }
        Form::Pkcs8 => {
            let (oid, params) = pkcs8_algorithm(der).map_err(invalid)?;
            pkcs8_key(&oid, &params, der).map_err(invalid)
        }
    }
}

/// The OBJECT IDENTIFIER and remaining parameter bytes of a PKCS #8 key's
/// `privateKeyAlgorithm`.
fn pkcs8_algorithm(der: &[u8]) -> std::result::Result<(Vec<u8>, Vec<u8>), browntls_crypto::Error> {
    let mut outer = Reader::new(der);
    let mut info = outer.read_sequence()?;
    outer.finish()?;
    info.read_small_integer()?;
    let mut alg = info.read_sequence()?;
    let oid = alg.read_oid()?.to_vec();
    Ok((oid, alg.remaining().to_vec()))
}

/// The named curve of an RFC 5915 `ECPrivateKey`; the parameters are
/// required, since nothing else names the curve.
fn sec1_curve(der: &[u8]) -> std::result::Result<Vec<u8>, browntls_crypto::Error> {
    let mut outer = Reader::new(der);
    let mut key = outer.read_sequence()?;
    key.read_small_integer()?;
    key.read_octet_string()?;
    let params = key
        .read_optional(0xa0)?
        .ok_or(browntls_crypto::Error::Unsupported)?;
    let mut params = Reader::new(params);
    Ok(params.read_oid()?.to_vec())
}

fn ec_key(
    curve: &[u8],
    der: &[u8],
    sec1: bool,
) -> std::result::Result<PrivateKey, browntls_crypto::Error> {
    macro_rules! load {
        ($curve:ident, $variant:ident) => {{
            let secret = if sec1 {
                $curve::SecretKey::from_sec1_der(der)?
            } else {
                $curve::SecretKey::from_pkcs8_der(der)?
            };
            PrivateKey::$variant($curve::SigningKey::new(secret))
        }};
    }
    Ok(if curve == p256::OID {
        load!(p256, P256)
    } else if curve == p384::OID {
        load!(p384, P384)
    } else if curve == p521::OID {
        load!(p521, P521)
    } else {
        return Err(browntls_crypto::Error::Unsupported);
    })
}

fn pkcs8_key(
    oid: &[u8],
    params: &[u8],
    der: &[u8],
) -> std::result::Result<PrivateKey, browntls_crypto::Error> {
    fn mldsa_key<P: ParameterSet>(
        der: &[u8],
    ) -> std::result::Result<Box<mldsa::SigningKey<P>>, browntls_crypto::Error> {
        Ok(Box::new(mldsa::SigningKey::<P>::from_pkcs8_der(der)?))
    }
    Ok(if oid == OID_EC_PUBLIC_KEY {
        let mut params = Reader::new(params);
        let curve = params.read_oid()?;
        params.finish()?;
        ec_key(curve, der, false)?
    } else if oid == ed25519::OID_ED25519 {
        PrivateKey::Ed25519(ed25519::SigningKey::from_pkcs8_der(der)?)
    } else if oid == ed448::OID_ED448 {
        PrivateKey::Ed448(ed448::SigningKey::from_pkcs8_der(der)?)
    } else if oid == OID_RSA_ENCRYPTION || oid == OID_RSASSA_PSS {
        let (key, alg) = RsaPrivateKey::from_pkcs8_der_with_algorithm(der)?;
        PrivateKey::Rsa(Box::new(key), alg)
    } else if oid == MlDsa44::OID {
        PrivateKey::MlDsa44(mldsa_key(der)?)
    } else if oid == MlDsa65::OID {
        PrivateKey::MlDsa65(mldsa_key(der)?)
    } else if oid == MlDsa87::OID {
        PrivateKey::MlDsa87(mldsa_key(der)?)
    } else if slhdsa::Algorithm::from_oid(oid).is_some() {
        // The loader checks the identifier, its parameters and the key.
        PrivateKey::SlhDsa(Box::new(slhdsa::SigningKey::from_pkcs8_der(der)?))
    } else if composite_mldsa::Algorithm::from_oid(oid).is_some() {
        PrivateKey::Composite(Box::new(composite_mldsa::SigningKey::from_pkcs8_der(der)?))
    } else {
        return Err(browntls_crypto::Error::Unsupported);
    })
}
