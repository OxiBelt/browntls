//! `browntls key`: generating, converting, inspecting and using private
//! keys.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};

use super::{Encoding, OutputArgs};
use crate::encoding;
use crate::error::{Context, Error, Result};
use crate::hash::HashArg;
use crate::io;
use crate::key::{self, KeyAlgorithm, PrivateKey, PublicKey, RsaPadding, SignOptions};
use crate::output::{Format, Report};

/// The largest message `key sign` and `key verify` read (256 MiB): the
/// signature schemes here need the whole message in memory.
const MAX_MESSAGE_LEN: u64 = 256 << 20;

/// `browntls key` subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum KeyCommand {
    /// Generate a private key (PKCS #8 PEM).
    Generate(GenerateArgs),
    /// Print the public key of a private key (SubjectPublicKeyInfo PEM).
    Public(PublicArgs),
    /// Show the type, size and fingerprints of a private or public key.
    Inspect(InspectArgs),
    /// Sign a file.
    Sign(SignArgs),
    /// Verify a signature over a file.
    Verify(VerifyArgs),
}

/// Arguments of `browntls key generate`.
#[derive(Args, Debug)]
pub(crate) struct GenerateArgs {
    /// The key type.
    #[arg(short, long, value_enum, default_value_t = KeyAlgorithm::P256)]
    algorithm: KeyAlgorithm,
    /// RSA modulus size in bits (2048, 3072 or 4096).
    #[arg(long, default_value_t = 3072)]
    bits: usize,
    /// Also write the public key to this file.
    #[arg(long, value_name = "FILE")]
    public_out: Option<PathBuf>,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls key public`.
#[derive(Args, Debug)]
pub(crate) struct PublicArgs {
    /// The private key (`-` for standard input).
    #[arg(value_name = "KEY", default_value = "-")]
    key: PathBuf,
    /// Write DER instead of PEM.
    #[arg(long)]
    der: bool,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls key inspect`.
#[derive(Args, Debug)]
pub(crate) struct InspectArgs {
    /// The private or public key (`-` for standard input).
    #[arg(value_name = "KEY", default_value = "-")]
    key: PathBuf,
    /// The report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// The message hash and RSA padding of a signature, shared by the
/// commands that sign or verify.
#[derive(Args, Debug)]
pub(crate) struct HashPaddingArgs {
    /// Message hash for ECDSA and RSA (default: the curve's hash, or
    /// sha256 for RSA).
    #[arg(long, value_enum)]
    hash: Option<HashArg>,
    /// RSA padding (default: pkcs1, or pss for an RSA-PSS key).
    #[arg(long, value_enum)]
    rsa_padding: Option<RsaPadding>,
}

impl HashPaddingArgs {
    /// The options, without a context string.
    pub(crate) fn options(&self) -> SignOptions {
        SignOptions {
            hash: self.hash,
            padding: self.rsa_padding,
            context: Vec::new(),
        }
    }
}

/// Choices about the signature scheme of `key sign` and `key verify`.
#[derive(Args, Debug)]
pub(crate) struct SchemeArgs {
    #[command(flatten)]
    hash_padding: HashPaddingArgs,
    /// Context string for Ed448 and ML-DSA (UTF-8, at most 255 bytes).
    #[arg(long, default_value = "")]
    context: String,
}

impl SchemeArgs {
    fn options(&self) -> SignOptions {
        SignOptions {
            context: self.context.as_bytes().to_vec(),
            ..self.hash_padding.options()
        }
    }
}

/// Arguments of `browntls key sign`.
#[derive(Args, Debug)]
pub(crate) struct SignArgs {
    /// The private key.
    #[arg(short, long, value_name = "KEY")]
    key: PathBuf,
    /// The file to sign (`-` for standard input).
    #[arg(value_name = "FILE", default_value = "-")]
    input: PathBuf,
    /// How the signature is written.
    #[arg(short, long, value_enum, default_value_t = Encoding::Binary)]
    encoding: Encoding,
    #[command(flatten)]
    scheme: SchemeArgs,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls key verify`.
#[derive(Args, Debug)]
pub(crate) struct VerifyArgs {
    /// The public key, or a private key whose public half is used.
    #[arg(short, long, value_name = "KEY")]
    key: PathBuf,
    /// The signature file.
    #[arg(short, long, value_name = "FILE")]
    signature: PathBuf,
    /// The signed file (`-` for standard input).
    #[arg(value_name = "FILE", default_value = "-")]
    input: PathBuf,
    /// How the signature file is encoded.
    #[arg(short, long, value_enum, default_value_t = Encoding::Binary)]
    encoding: Encoding,
    #[command(flatten)]
    scheme: SchemeArgs,
}

/// Runs `browntls key`.
pub(crate) fn run(command: &KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Generate(args) => generate(args),
        KeyCommand::Public(args) => public(args),
        KeyCommand::Inspect(args) => inspect(args),
        KeyCommand::Sign(args) => sign(args),
        KeyCommand::Verify(args) => verify(args),
    }
}

/// Reads the private key at `path`.
pub(crate) fn load_private_key(path: &Path) -> Result<PrivateKey> {
    let data = zeroizing(io::read_object(path)?);
    key::parse_private_key(&data).context(path.display())
}

/// Reads the public key at `path` (or the public half of a private key).
pub(crate) fn load_public_key(path: &Path) -> Result<PublicKey> {
    let data = zeroizing(io::read_object(path)?);
    key::parse_public_key(&data).context(path.display())
}

fn zeroizing(data: Vec<u8>) -> browntls_crypto::zeroize::Zeroizing<Vec<u8>> {
    browntls_crypto::zeroize::Zeroizing(data)
}

fn generate(args: &GenerateArgs) -> Result<()> {
    if args.public_out.is_some() && args.public_out == args.output.output {
        return Err(Error::new("--public-out and --output name the same file"));
    }
    let key = PrivateKey::generate(args.algorithm, args.bits)?;
    args.output.output().write_secret(&key.to_pkcs8_pem()?)?;
    if let Some(path) = &args.public_out {
        let public = key.public_key().to_spki_pem()?;
        io::Output::new(Some(path.clone()), args.output.force).write(public.as_bytes())?;
    }
    Ok(())
}

fn public(args: &PublicArgs) -> Result<()> {
    let public = load_public_key(&args.key)?;
    let out = args.output.output();
    if args.der {
        out.write(&public.to_spki_der()?)
    } else {
        out.write(public.to_spki_pem()?.as_bytes())
    }
}

/// The report of `key inspect` for `public` (shared with the certificate
/// and request reports).
pub(crate) fn key_report(public: &PublicKey) -> Result<Report> {
    let spki = public.to_spki_der()?;
    let sha256 =
        browntls_crypto::hash::DynHash::digest(browntls_crypto::hash::HashAlgorithm::Sha256, &spki);
    let mut report = Report::new().str("Algorithm", public.describe());
    if let Some(bits) = public.bits() {
        report = report.num("Bits", bits as u64);
    }
    Ok(report
        .str("SPKI SHA-256", encoding::colon_hex(sha256.as_ref()))
        .str("SPKI SHA-256 Base64", encoding::base64(sha256.as_ref())))
}

fn inspect(args: &InspectArgs) -> Result<()> {
    let data = zeroizing(io::read_object(&args.key)?);
    let private = key::parse_private_key(&data).ok();
    let public = match &private {
        Some(key) => key.public_key(),
        None => key::parse_public_key(&data).context(args.key.display())?,
    };
    let report = Report::new()
        .bool("Private", private.is_some())
        .field("Key", crate::output::Value::Obj(key_report(&public)?));
    io::write_stdout(report.render(args.format).as_bytes())
}

/// Reads a message of at most [`MAX_MESSAGE_LEN`] bytes.
fn read_message(path: &Path) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    io::open(path)?
        .take(MAX_MESSAGE_LEN + 1)
        .read_to_end(&mut out)
        .context(path.display())?;
    if out.len() as u64 > MAX_MESSAGE_LEN {
        return Err(Error::new(format!(
            "{}: larger than {MAX_MESSAGE_LEN} bytes",
            path.display()
        )));
    }
    Ok(out)
}

fn sign(args: &SignArgs) -> Result<()> {
    let key = load_private_key(&args.key)?;
    let msg = read_message(&args.input)?;
    let signature = key.sign(&msg, &args.scheme.options())?;
    args.output
        .output()
        .write(&args.encoding.encode(&signature))
}

fn verify(args: &VerifyArgs) -> Result<()> {
    let key = load_public_key(&args.key)?;
    let signature = io::read_object(&args.signature)?;
    let signature = args
        .encoding
        .decode(&signature)
        .context(args.signature.display())?;
    let msg = read_message(&args.input)?;
    key.verify(&msg, &signature, &args.scheme.options())?;
    io::write_stdout(b"Signature OK\n")
}
