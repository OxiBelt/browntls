//! `browntls ech`: Encrypted Client Hello (RFC 9849) keys and
//! configurations, kept in the PEM format of RFC 9934 (an `ECHCONFIG`
//! block holding an `ECHConfigList`, after the HPKE private key for a
//! server).

use std::path::{Path, PathBuf};

use browntls::crypto::hpke::{Hpke, HpkeKem};
use browntls::crypto::native::hpke::ALL_SUPPORTED_SUITES;
use browntls::ech::EchServerKey;
use browntls::ech::pem::{EchPem, NATIVE_PKCS8_CODEC};
use browntls_crypto::rand::{OsRng, SecureRandom};
use clap::{Args, Subcommand, ValueEnum};

use super::OutputArgs;
use crate::encoding;
use crate::error::{Context, Error, Result};
use crate::io;
use crate::output::{Format, Report, Value};

/// The `ECHConfig` version of RFC 9849.
const ECH_VERSION: u16 = 0xfe0d;

/// Make and inspect Encrypted Client Hello keys and configurations.
#[derive(Subcommand, Debug)]
pub(crate) enum EchCommand {
    /// Generate a server's ECH key and configuration (RFC 9934 PEM with
    /// the private key).
    Generate(GenerateArgs),
    /// Write the public `ECHConfigList` of an ECH file, to publish or give
    /// to clients.
    Public(PublicArgs),
    /// Show the configurations of an ECH file.
    Inspect(InspectArgs),
}

/// The KEM of a generated key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Kem {
    /// DHKEM(X25519, HKDF-SHA256).
    X25519,
    /// DHKEM(P-256, HKDF-SHA256).
    P256,
    /// DHKEM(P-384, HKDF-SHA384).
    P384,
    /// DHKEM(P-521, HKDF-SHA512).
    P521,
    /// DHKEM(X448, HKDF-SHA512).
    X448,
}

impl Kem {
    fn id(self) -> HpkeKem {
        match self {
            Self::X25519 => HpkeKem::DHKEM_X25519_HKDF_SHA256,
            Self::P256 => HpkeKem::DHKEM_P256_HKDF_SHA256,
            Self::P384 => HpkeKem::DHKEM_P384_HKDF_SHA384,
            Self::P521 => HpkeKem::DHKEM_P521_HKDF_SHA512,
            Self::X448 => HpkeKem::DHKEM_X448_HKDF_SHA512,
        }
    }
}

/// Arguments of `browntls ech generate`.
#[derive(Args, Debug)]
pub(crate) struct GenerateArgs {
    /// The public name: the server name that clients send in clear, for
    /// which the server must hold a certificate (a DNS name).
    #[arg(long, value_name = "NAME")]
    public_name: String,
    /// The configuration identifier (default: random).
    #[arg(long, value_name = "N")]
    config_id: Option<u8>,
    /// The HPKE KEM; the configuration offers every KDF and AEAD of the
    /// provider with it.
    #[arg(long, value_enum, default_value_t = Kem::X25519)]
    kem: Kem,
    /// The longest server name the key hides (clients pad to it); 0 lets
    /// clients choose.
    #[arg(long, value_name = "N", default_value_t = 0)]
    max_name_length: u8,
    /// Also write the public configuration (PEM) to this file.
    #[arg(long, value_name = "FILE")]
    public_out: Option<PathBuf>,
    #[command(flatten)]
    output: OutputArgs,
}

/// How a public `ECHConfigList` is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ListEncoding {
    /// An `ECHCONFIG` PEM block (RFC 9934).
    Pem,
    /// Base64, as the `ech` parameter of a DNS HTTPS record (RFC 9848).
    Base64,
    /// The binary list with its length prefix.
    Binary,
}

/// Arguments of `browntls ech public`.
#[derive(Args, Debug)]
pub(crate) struct PublicArgs {
    /// The ECH file (PEM with or without the private key, Base64 or
    /// binary).
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// How the list is written.
    #[arg(short, long, value_enum, default_value_t = ListEncoding::Pem)]
    encoding: ListEncoding,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls ech inspect`.
#[derive(Args, Debug)]
pub(crate) struct InspectArgs {
    /// The ECH file (PEM with or without the private key, Base64 or
    /// binary).
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// Runs `browntls ech`.
pub(crate) fn run(command: &EchCommand) -> Result<()> {
    match command {
        EchCommand::Generate(args) => generate(args),
        EchCommand::Public(args) => public(args),
        EchCommand::Inspect(args) => inspect(args),
    }
}

/// The provider's HPKE suites with `kem`.
fn suites(kem: HpkeKem) -> Vec<&'static dyn Hpke> {
    ALL_SUPPORTED_SUITES
        .iter()
        .copied()
        .filter(|s| s.suite().kem == kem)
        .collect()
}

/// Reads an ECH file: an RFC 9934 PEM file (with or without the private
/// key), the Base64 form of an `ECHConfigList`, or the binary list.
pub(crate) fn load(path: &Path) -> Result<EchPem> {
    let data = io::read_secret(path)?;
    let text = data.trim_ascii();
    let pem = if text.starts_with(b"-----BEGIN") {
        EchPem::from_pem_slice(&data, Some(&NATIVE_PKCS8_CODEC))
    } else if let Ok(list) = browntls::pki_types::pem::base64_decode(text) {
        EchPem::from_config_list(&list)
    } else {
        EchPem::from_config_list(&data)
    };
    pem.map_err(|e| Error::new(format!("not a usable ECH file: {e}")))
        .context(path.display())
}

fn generate(args: &GenerateArgs) -> Result<()> {
    if args.public_out.is_some() && args.public_out == args.output.output {
        return Err(Error::new("--public-out and --output name the same file"));
    }
    let config_id = match args.config_id {
        Some(id) => id,
        None => {
            let mut id = [0];
            OsRng.fill(&mut id)?;
            id[0]
        }
    };
    let key = EchServerKey::generate(
        config_id,
        &args.public_name,
        args.max_name_length,
        &suites(args.kem.id()),
    )
    .map_err(|e| Error::new(format!("cannot generate an ECH key: {e}")))?;
    let config = key.ech_config();
    let len = u16::try_from(config.len()).map_err(|_| Error::new("ECHConfig too long"))?;
    let mut list = len.to_be_bytes().to_vec();
    list.extend_from_slice(config);
    let pem = EchPem::from_server_key(&key, &list, &NATIVE_PKCS8_CODEC)
        .map_err(|e| Error::new(format!("cannot encode the ECH key: {e}")))?;
    let private = pem
        .to_private_pem(&NATIVE_PKCS8_CODEC)
        .map_err(|e| Error::new(format!("cannot encode the ECH key: {e}")))?;
    args.output.output().write_secret(private.as_bytes())?;
    if let Some(path) = &args.public_out {
        io::Output::new(Some(path.clone()), args.output.force).write(&pem.to_public_pem())?;
    }
    Ok(())
}

fn public(args: &PublicArgs) -> Result<()> {
    let pem = load(&args.file)?;
    let data = match args.encoding {
        ListEncoding::Pem => pem.to_public_pem(),
        ListEncoding::Base64 => {
            format!("{}\n", encoding::base64(pem.ech_config_list())).into_bytes()
        }
        ListEncoding::Binary => pem.ech_config_list().to_vec(),
    };
    args.output.output().write(&data)
}

fn inspect(args: &InspectArgs) -> Result<()> {
    let pem = load(&args.file)?;
    let list = pem.ech_config_list();
    let configs = describe_list(list).ok_or_else(|| Error::new("malformed ECHConfigList"))?;
    let report = Report::new()
        .bool("Private key", pem.has_private_key())
        .field("Configurations", Value::List(configs))
        .str("Base64", encoding::base64(list));
    io::write_stdout(report.render(args.format).as_bytes())
}

/// A reader of TLS presentation-language fields.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

fn kem_name(id: u16) -> String {
    match id {
        0x0010 => "DHKEM(P-256, HKDF-SHA256)".to_owned(),
        0x0011 => "DHKEM(P-384, HKDF-SHA384)".to_owned(),
        0x0012 => "DHKEM(P-521, HKDF-SHA512)".to_owned(),
        0x0020 => "DHKEM(X25519, HKDF-SHA256)".to_owned(),
        0x0021 => "DHKEM(X448, HKDF-SHA512)".to_owned(),
        other => format!("unknown KEM {other:#06x}"),
    }
}

fn suite_name(kdf: u16, aead: u16) -> String {
    let kdf = match kdf {
        1 => "HKDF-SHA256".to_owned(),
        2 => "HKDF-SHA384".to_owned(),
        3 => "HKDF-SHA512".to_owned(),
        other => format!("KDF {other:#06x}"),
    };
    let aead = match aead {
        1 => "AES-128-GCM".to_owned(),
        2 => "AES-256-GCM".to_owned(),
        3 => "ChaCha20Poly1305".to_owned(),
        0xffff => "export only".to_owned(),
        other => format!("AEAD {other:#06x}"),
    };
    format!("{kdf}, {aead}")
}

/// One report per entry of an `ECHConfigList` (with its length prefix),
/// or `None` if it is malformed.
fn describe_list(list: &[u8]) -> Option<Vec<Value>> {
    let mut outer = Cursor(list);
    let mut entries = Cursor(outer.vec16()?);
    if !outer.0.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    while !entries.0.is_empty() {
        let version = entries.u16()?;
        let contents = entries.vec16()?;
        let report = Report::new().str("Version", format!("{version:#06x}"));
        if version != ECH_VERSION {
            out.push(Value::Obj(report.str("Note", "unknown version, skipped")));
            continue;
        }
        let mut c = Cursor(contents);
        let config_id = c.u8()?;
        let kem = c.u16()?;
        let _public_key = c.vec16()?;
        let mut suites = Cursor(c.vec16()?);
        let mut names = Vec::new();
        while !suites.0.is_empty() {
            names.push(suite_name(suites.u16()?, suites.u16()?));
        }
        let max_name_length = c.u8()?;
        let public_name = c.vec8()?;
        let mut extensions = Cursor(c.vec16()?);
        let mut ext_types = Vec::new();
        while !extensions.0.is_empty() {
            let ty = extensions.u16()?;
            extensions.vec16()?;
            ext_types.push(format!("{ty:#06x}"));
        }
        if !c.0.is_empty() {
            return None;
        }
        out.push(Value::Obj(
            report
                .num("Config ID", u64::from(config_id))
                .str("KEM", kem_name(kem))
                .strs("Cipher suites", names)
                .str("Public name", String::from_utf8_lossy(public_name))
                .num("Maximum name length", u64::from(max_name_length))
                .strs("Extensions", ext_types),
        ));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn lists_are_described() {
        let key = EchServerKey::generate(
            9,
            "public.example",
            32,
            &suites(HpkeKem::DHKEM_P256_HKDF_SHA256),
        )
        .unwrap();
        let config = key.ech_config();
        let mut list = u16::try_from(config.len()).unwrap().to_be_bytes().to_vec();
        list.extend_from_slice(config);
        let text = Report::new()
            .field("C", Value::List(describe_list(&list).unwrap()))
            .render(Format::Text);
        assert!(text.contains("Config ID: 9"), "{text}");
        assert!(text.contains("DHKEM(P-256, HKDF-SHA256)"), "{text}");
        assert!(text.contains("HKDF-SHA256, AES-128-GCM"), "{text}");
        assert!(text.contains("Public name: public.example"), "{text}");
        assert!(text.contains("Maximum name length: 32"), "{text}");
        // Truncated or with trailing bytes: refused.
        assert!(describe_list(&list[..list.len() - 1]).is_none());
        list.push(0);
        assert!(describe_list(&list).is_none());
    }
}
