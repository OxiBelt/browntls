//! `browntls ocsp`: Online Certificate Status Protocol (RFC 6960, in the
//! lightweight profile of RFC 9919) requests, responses signed by a CA,
//! their verification with `browntls-pki`, and fetching from a responder.

mod cache;
pub(crate) mod http;

use std::path::{Path, PathBuf};
use std::time::Duration;

use browntls::pki_types::ocsp::{
    self, CertId, CertIdHash, CertIdHashers, CertStatus, OcspIssuer, OcspPolicy, OcspSigner,
    VerifiedOcspStatus,
};
use browntls::pki_types::{Cert, CertificateDer, UnixTime, subject_public_keys_match};
use browntls::revocation::RevocationDigests;
use clap::{Args, Subcommand, ValueEnum};

use super::key::{HashPaddingArgs, load_private_key};
use super::{OutputArgs, certinfo};
use crate::der;
use crate::encoding;
use crate::error::{Context, Error, Result};
use crate::io;
use crate::output::{Format, Report};
use crate::x509::build;
use crate::x509::time::{DateTime, NO_EXPIRY};
use crate::x509::{name, sigalg};

/// `id-pkix-ocsp-basic` (RFC 6960 §4.2.1).
const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// `browntls ocsp` subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum OcspCommand {
    /// Write the OCSP request for a certificate (DER).
    Request(RequestArgs),
    /// Sign an OCSP response for a certificate with its CA's key (DER), for
    /// testing and for stapling with `serve --ocsp-response`.
    Respond(RespondArgs),
    /// Verify an OCSP response for a certificate and show the status it
    /// gives.
    Check(CheckArgs),
    /// Ask the certificate's OCSP responder over HTTP, verify the answer
    /// and show the status it gives.
    Fetch(FetchArgs),
}

/// The hash of a `CertID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum IdHash {
    /// SHA-1, for responders that only know RFC 5019 (it only names the
    /// issuer).
    Sha1,
    /// SHA-256, which RFC 9919 requires.
    Sha256,
}

impl IdHash {
    fn get(self) -> CertIdHash {
        match self {
            Self::Sha1 => CertIdHash::Sha1,
            Self::Sha256 => CertIdHash::Sha256,
        }
    }
}

/// The certificate in question and its issuer.
#[derive(Args, Debug)]
pub(crate) struct Subject {
    /// The certificate whose status is asked (the first of the file).
    #[arg(long, value_name = "CERT")]
    cert: PathBuf,
    /// The certificate of its issuer (the first of the file).
    #[arg(long, value_name = "CERT")]
    issuer: PathBuf,
}

/// Arguments of `browntls ocsp request`.
#[derive(Args, Debug)]
pub(crate) struct RequestArgs {
    #[command(flatten)]
    subject: Subject,
    /// The hash of the certificate identifier.
    #[arg(long, value_enum, default_value_t = IdHash::Sha256)]
    id_hash: IdHash,
    #[command(flatten)]
    output: OutputArgs,
}

/// A revocation reason (RFC 5280 §5.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Reason {
    /// unspecified (0).
    Unspecified,
    /// keyCompromise (1).
    KeyCompromise,
    /// cACompromise (2).
    CaCompromise,
    /// affiliationChanged (3).
    AffiliationChanged,
    /// superseded (4).
    Superseded,
    /// cessationOfOperation (5).
    CessationOfOperation,
    /// certificateHold (6).
    CertificateHold,
}

/// The status to state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Status {
    /// The certificate is not revoked.
    Good,
    /// The certificate is revoked (at thisUpdate, or at `--revoked-at`).
    Revoked,
    /// The responder does not know the certificate.
    Unknown,
}

/// Arguments of `browntls ocsp respond`.
#[derive(Args, Debug)]
pub(crate) struct RespondArgs {
    /// The certificate the response is about (the first of the file).
    #[arg(long, value_name = "CERT")]
    cert: PathBuf,
    /// The CA certificate that issued it; the response is signed with its
    /// key and names it by key hash (`byKey`, RFC 9919 §3.2.2).
    #[arg(long, value_name = "CERT")]
    ca_cert: PathBuf,
    /// The CA's private key.
    #[arg(long, value_name = "KEY")]
    ca_key: PathBuf,
    /// The status to state.
    #[arg(long, value_enum, default_value_t = Status::Good)]
    status: Status,
    /// With `--status revoked`, the revocation time (UTC, such as
    /// 2026-12-05T06:00:00Z; default thisUpdate).
    #[arg(long, value_name = "TIME")]
    revoked_at: Option<String>,
    /// With `--status revoked`, the reason.
    #[arg(long, value_enum)]
    reason: Option<Reason>,
    /// Days from thisUpdate to nextUpdate.
    #[arg(long, default_value_t = 7)]
    days: u32,
    /// thisUpdate and producedAt (UTC, such as 2026-12-05T06:00:00Z;
    /// default now), for example to make a stale response for a test.
    #[arg(long, value_name = "TIME")]
    this_update: Option<String>,
    /// The hash of the certificate identifier.
    #[arg(long, value_enum, default_value_t = IdHash::Sha256)]
    id_hash: IdHash,
    #[command(flatten)]
    scheme: HashPaddingArgs,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls ocsp check`.
#[derive(Args, Debug)]
pub(crate) struct CheckArgs {
    /// The DER OCSP response (`-` for standard input).
    #[arg(value_name = "RESPONSE", default_value = "-")]
    response: PathBuf,
    #[command(flatten)]
    subject: Subject,
    /// Check freshness at this UTC time (such as 2026-12-05T06:00:00Z)
    /// instead of now.
    #[arg(long, value_name = "TIME")]
    at: Option<String>,
    /// Apply the policy for a response fetched from a responder (valid
    /// until nextUpdate) rather than for a stapled one (also at most ten
    /// days old). Both require nextUpdate (RFC 9919 §5).
    #[arg(long)]
    fetched: bool,
    /// The report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// Arguments of `browntls ocsp fetch`.
#[derive(Args, Debug)]
pub(crate) struct FetchArgs {
    #[command(flatten)]
    subject: Subject,
    /// The responder (`http://` only; default: the first `http://` OCSP
    /// responder the certificate names).
    #[arg(long, value_name = "URL")]
    url: Option<String>,
    /// The hash of the certificate identifier.
    #[arg(long, value_enum, default_value_t = IdHash::Sha256)]
    id_hash: IdHash,
    /// Seconds allowed for the exchange.
    #[arg(long, value_name = "SECONDS", default_value_t = 10)]
    timeout: u64,
    /// Write the response (DER) to this file once it verified, whatever
    /// the status, for example to staple it.
    #[arg(long, value_name = "FILE")]
    save: Option<PathBuf>,
    /// Keep verified responses in this directory and answer from it until
    /// their nextUpdate, without asking the responder (RFC 9919 §7.1).
    #[arg(long, value_name = "DIR")]
    cache: Option<PathBuf>,
    /// Replace an existing `--save` file.
    #[arg(long, requires = "save")]
    force: bool,
    /// The report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// Runs `browntls ocsp`.
pub(crate) fn run(command: &OcspCommand) -> Result<()> {
    match command {
        OcspCommand::Request(args) => request(args),
        OcspCommand::Respond(args) => respond(args),
        OcspCommand::Check(args) => check(args),
        OcspCommand::Fetch(args) => fetch(args),
    }
}

/// The digests of the native provider for certificate identifiers.
pub(crate) fn hashers() -> CertIdHashers {
    let digests = RevocationDigests::native();
    CertIdHashers {
        sha1: digests.sha1,
        sha256: Some(digests.sha256),
    }
}

/// The DER of the first certificate of `path`.
fn first_cert(path: &Path) -> Result<Vec<u8>> {
    let mut certs = certinfo::load_certs(path)?;
    Ok(certs.swap_remove(0))
}

/// Parses a certificate read by [`first_cert`].
fn parse<'a>(der: &'a CertificateDer<'a>, path: &Path) -> Result<Cert<'a>> {
    certinfo::parse(der).context(path.display())
}

/// The identifier of `cert`, issued by `issuer`, which must have issued
/// it by name.
fn cert_id(hash: IdHash, cert: &Cert<'_>, issuer: &Cert<'_>) -> Result<CertId> {
    if cert.issuer() != issuer.subject() {
        return Err(Error::new(
            "the certificate was not issued by --issuer (the names differ)",
        ));
    }
    CertId::new(
        hash.get(),
        &hashers(),
        cert,
        issuer.subject_public_key_info().as_ref(),
    )
    .map_err(|e| Error::new(format!("cannot identify the certificate: {e:?}")))
}

/// A UNIX time from an optional RFC 3339 option, or now.
fn time_option(text: Option<&str>) -> Result<UnixTime> {
    match text {
        Some(text) => {
            let t = DateTime::parse_rfc3339(text)?;
            Ok(UnixTime::since_unix_epoch(Duration::from_secs(
                t.to_unix().unwrap_or(0),
            )))
        }
        None => Ok(UnixTime::now()),
    }
}

fn request(args: &RequestArgs) -> Result<()> {
    let cert_der = CertificateDer::from(first_cert(&args.subject.cert)?);
    let issuer_der = CertificateDer::from(first_cert(&args.subject.issuer)?);
    let cert = parse(&cert_der, &args.subject.cert)?;
    let issuer = parse(&issuer_der, &args.subject.issuer)?;
    let id = cert_id(args.id_hash, &cert, &issuer)?;
    let der = ocsp::encode_request(&id, None)
        .map_err(|e| Error::new(format!("cannot encode the request: {e:?}")))?;
    args.output.output().write(&der)
}

/// An ENUMERATED of a small value.
fn enumerated(value: u8) -> Vec<u8> {
    der::tlv(0x0a, &[value])
}

fn respond(args: &RespondArgs) -> Result<()> {
    let cert_der = CertificateDer::from(first_cert(&args.cert)?);
    let ca_der = CertificateDer::from(first_cert(&args.ca_cert)?);
    let cert = parse(&cert_der, &args.cert)?;
    let ca = parse(&ca_der, &args.ca_cert)?;
    let ca_key = load_private_key(&args.ca_key)?;
    let own_spki = ca_key.public_key().to_spki_der()?;
    if !subject_public_keys_match(ca.subject_public_key_info().as_ref(), &own_spki).unwrap_or(false)
    {
        return Err(Error::new("--ca-key is not the key of --ca-cert"));
    }
    if args.status != Status::Revoked && (args.revoked_at.is_some() || args.reason.is_some()) {
        return Err(Error::new(
            "--revoked-at and --reason need --status revoked",
        ));
    }
    if args.days == 0 {
        return Err(Error::new("--days must be at least 1"));
    }
    let id = cert_id(args.id_hash, &cert, &ca)?;
    let now = time_option(args.this_update.as_deref())?.as_secs();
    let status = match args.status {
        Status::Good => der::tlv(0x80, &[]),
        Status::Unknown => der::tlv(0x82, &[]),
        Status::Revoked => {
            let when = match &args.revoked_at {
                Some(text) => time_option(Some(text))?.as_secs(),
                None => now,
            };
            let mut info = DateTime::from_unix(when).to_generalized_der()?;
            if let Some(reason) = args.reason {
                info.extend(der::tlv(0xa0, &enumerated(reason as u8)));
            }
            der::tlv(0xa1, &info)
        }
    };
    let next_update = now
        .saturating_add(u64::from(args.days) * 86_400)
        .min(NO_EXPIRY);
    let single = der::sequence(&[
        &id.to_der(),
        &status,
        &DateTime::from_unix(now).to_generalized_der()?,
        &der::tlv(
            0xa0,
            &DateTime::from_unix(next_update).to_generalized_der()?,
        ),
    ]);
    // ResponseData: version v1 (the default, omitted), responderID byKey
    // ([2] EXPLICIT KeyHash, the SHA-1 of the subjectPublicKey bits, which
    // RFC 9919 §3.2.2 requires), producedAt, responses.
    let key_hash = ocsp_key_hash(ca.subject_public_key_info().as_ref())?;
    let responder = der::tlv(0xa2, &der::octet_string(&key_hash));
    let tbs = der::sequence(&[
        &responder,
        &DateTime::from_unix(now).to_generalized_der()?,
        &der::sequence(&[&single]),
    ]);
    let (algorithm, options) = sigalg::for_key(&ca_key.public_key(), &args.scheme.options())?;
    let basic = build::sign_structure(&tbs, algorithm, &ca_key, &options)?;
    let response = der::sequence(&[
        &enumerated(0),
        &der::tlv(
            0xa0,
            &der::sequence(&[&der::oid(OID_OCSP_BASIC), &der::octet_string(&basic)]),
        ),
    ]);
    // Read it back as a client does, at thisUpdate.
    let provider = browntls::crypto::native::default_provider();
    let policy = OcspPolicy::fetched(
        provider.signature_verification_algorithms.all,
        hashers(),
        UnixTime::since_unix_epoch(Duration::from_secs(now)),
    );
    ocsp::verify_response(&response, &cert, &OcspIssuer::from_cert(&ca), &policy).map_err(|e| {
        Error::new(format!(
            "internal error: the response does not verify: {e:?}"
        ))
    })?;
    args.output.output().write(&response)
}

/// Verifies `response` for `cert` under `policy` and reports it; a
/// certificate that is not good, or a response that does not verify, is a
/// negative result.
fn verify_and_report(
    response: &[u8],
    cert: &Cert<'_>,
    issuer: &Cert<'_>,
    fetched: bool,
    time: UnixTime,
    report: Report,
) -> Result<(Report, Result<()>)> {
    let provider = browntls::crypto::native::default_provider();
    let algs = provider.signature_verification_algorithms.all;
    let policy = if fetched {
        OcspPolicy::fetched(algs, hashers(), time)
    } else {
        OcspPolicy::stapled(algs, hashers(), time)
    };
    let verified =
        ocsp::verify_response(response, cert, &OcspIssuer::from_cert(issuer), &policy)
            .map_err(|e| Error::negative(format!("the OCSP response is not usable: {e:?}")))?;
    let (report, outcome) = describe(&verified, report);
    Ok((report, outcome))
}

/// The report lines of a verified status, and whether it is good.
fn describe(status: &VerifiedOcspStatus<'_>, report: Report) -> (Report, Result<()>) {
    let time = |t: UnixTime| DateTime::from_unix(t.as_secs()).rfc3339();
    let (text, outcome) = match status.status {
        CertStatus::Good => ("good".to_owned(), Ok(())),
        CertStatus::Revoked { time: when, reason } => {
            let reason = reason.map_or_else(String::new, |r| format!(", {r:?}"));
            (
                format!("revoked at {}{reason}", time(when)),
                Err(Error::negative("the certificate is revoked")),
            )
        }
        CertStatus::Unknown => (
            "unknown".to_owned(),
            Err(Error::negative(
                "the responder does not know the certificate",
            )),
        ),
    };
    let mut report = report
        .str("Status", text)
        .str("This update", time(status.this_update))
        .str(
            "Next update",
            status.next_update.map_or_else(|| "(none)".to_owned(), time),
        )
        .str("Produced at", time(status.produced_at))
        .str("Usable until", time(status.expires))
        .str(
            "Signer",
            match status.signer {
                OcspSigner::Issuer => "the issuer".to_owned(),
                OcspSigner::Delegate { .. } => "a delegated responder".to_owned(),
                other => format!("{other:?}"),
            },
        )
        .str("Certificate ID hash", format!("{:?}", status.cert_id_hash));
    if let Some(list) = status.sct_list {
        report = report.num("SCT list bytes", list.len() as u64);
    }
    (report, outcome)
}

fn check(args: &CheckArgs) -> Result<()> {
    let response = io::read_object(&args.response)?;
    let cert_der = CertificateDer::from(first_cert(&args.subject.cert)?);
    let issuer_der = CertificateDer::from(first_cert(&args.subject.issuer)?);
    let cert = parse(&cert_der, &args.subject.cert)?;
    let issuer = parse(&issuer_der, &args.subject.issuer)?;
    let time = time_option(args.at.as_deref())?;
    let report = Report::new()
        .str("Certificate", name::format_contents(cert.subject()))
        .str("Serial", encoding::colon_hex(cert.serial()));
    let (report, outcome) =
        verify_and_report(&response, &cert, &issuer, args.fetched, time, report)?;
    io::write_stdout(report.render(args.format).as_bytes())?;
    outcome
}

/// The `byKey` responder identifier of the holder of `spki`: the SHA-1 of
/// its `subjectPublicKey` bits (RFC 6960 §4.2.1).
fn ocsp_key_hash(spki: &[u8]) -> Result<[u8; 20]> {
    let bits = crate::x509::ext::spki_key_bits(spki)
        .ok_or_else(|| Error::new("malformed SubjectPublicKeyInfo"))?;
    let sha1 = hashers()
        .sha1
        .ok_or_else(|| Error::new("SHA-1 is unavailable"))?;
    Ok(sha1(bits))
}

/// The first `http://` responder URL the certificate names.
pub(crate) fn responder_url(cert: &Cert<'_>) -> Option<String> {
    ocsp::ocsp_responder_uris(cert)
        .ok()?
        .find(|uri| uri.starts_with("http://"))
        .map(str::to_owned)
}

/// Checks what RFC 9919 §4.2 asks before a status request: the
/// certificate's signature verifies with the issuer's key, and the
/// certificate has not expired.
fn check_before_asking(cert: &Cert<'_>, issuer: &Cert<'_>, now: UnixTime) -> Result<()> {
    let provider = browntls::crypto::native::default_provider();
    cert.signed_data()
        .verify_signature(
            provider.signature_verification_algorithms.all,
            issuer.subject_public_key_info().as_ref(),
        )
        .map_err(|e| {
            Error::new(format!(
                "the certificate's signature does not verify with --issuer's key ({e:?}); \
                 not asking the responder"
            ))
        })?;
    if now > cert.not_after() {
        return Err(Error::new(
            "the certificate has expired; not asking the responder",
        ));
    }
    Ok(())
}

/// Whether `response` verifies for `cert` under the fetched-response
/// policy at `now` (the answer may still be revoked or unknown).
fn verifies(response: &[u8], cert: &Cert<'_>, issuer: &Cert<'_>, now: UnixTime) -> bool {
    let provider = browntls::crypto::native::default_provider();
    let policy = OcspPolicy::fetched(
        provider.signature_verification_algorithms.all,
        hashers(),
        now,
    );
    ocsp::verify_response(response, cert, &OcspIssuer::from_cert(issuer), &policy).is_ok()
}

/// The file that caches responses for `id` in `dir`: the hexadecimal
/// SHA-256 of the `CertID` encoding.
fn cache_file(dir: &Path, id: &CertId) -> PathBuf {
    let digest = RevocationDigests::native().sha256;
    dir.join(format!("{}.ocsp", encoding::hex(&digest(&id.to_der()))))
}

fn fetch(args: &FetchArgs) -> Result<()> {
    let cert_der = CertificateDer::from(first_cert(&args.subject.cert)?);
    let issuer_der = CertificateDer::from(first_cert(&args.subject.issuer)?);
    let cert = parse(&cert_der, &args.subject.cert)?;
    let issuer = parse(&issuer_der, &args.subject.issuer)?;
    let now = UnixTime::now();
    let url = match &args.url {
        Some(url) => url.clone(),
        None => responder_url(&cert).ok_or_else(|| {
            Error::new("the certificate names no http:// OCSP responder; give --url")
        })?,
    };
    let id = cert_id(args.id_hash, &cert, &issuer)?;
    check_before_asking(&cert, &issuer, now)?;
    let cache = args
        .cache
        .as_deref()
        .map(cache::CacheDir::open)
        .transpose()?;
    let cached = args.cache.as_ref().map(|dir| cache_file(dir, &id));
    let from_cache = cache
        .as_ref()
        .zip(cached.as_ref())
        .and_then(|(dir, path)| dir.read(path.file_name()?, ocsp::MAX_RESPONSE_LEN))
        .filter(|response| verifies(response, &cert, &issuer, now));

    let (response, source, cache_hit) = if let Some(response) = from_cache {
        (response, "cache".to_owned(), true)
    } else {
        let request = ocsp::encode_request(&id, None)
            .map_err(|e| Error::new(format!("cannot encode the request: {e:?}")))?;
        let method = http::Method::for_request(&url, &request);
        let rt = super::tls::runtime()?;
        let ask = |no_cache: bool| {
            rt.block_on(http::fetch_ocsp(
                &url,
                &method,
                &request,
                no_cache,
                ocsp::MAX_RESPONSE_LEN,
                Duration::from_secs(args.timeout),
            ))
            .map_err(|e| Error::new(format!("{}: {e}", url.escape_debug())))
        };
        let mut response = ask(false)?;
        let is_get = matches!(method, http::Method::Get(_));
        // RFC 9919 §7.2: a stale answer to a GET may come from a cache on
        // the way; ask once more past the caches.
        if is_get && stale(&response, &cert, &issuer, now) {
            response = ask(true)?;
        }
        let source = format!("{url} ({})", if is_get { "GET" } else { "POST" });
        (response, source, false)
    };
    let report = Report::new()
        .str("Certificate", name::format_contents(cert.subject()))
        .str("Serial", encoding::colon_hex(cert.serial()))
        .str("Responder", url.clone())
        .str("Source", source);
    let (report, outcome) = verify_and_report(&response, &cert, &issuer, true, now, report)?;
    // Only authenticated, successful responses reach this point (RFC 9919
    // §7.1 caches those).
    if !cache_hit
        && let (Some(dir), Some(path)) = (&cache, &cached)
        && let Some(name) = path.file_name()
    {
        dir.replace(name, &response)?;
    }
    if let Some(path) = &args.save {
        io::Output::new(Some(path.clone()), args.force).write(&response)?;
    }
    io::write_stdout(report.render(args.format).as_bytes())?;
    outcome
}

/// Whether `response` is authentic but outside its validity window.
fn stale(response: &[u8], cert: &Cert<'_>, issuer: &Cert<'_>, now: UnixTime) -> bool {
    let provider = browntls::crypto::native::default_provider();
    let policy = OcspPolicy::fetched(
        provider.signature_verification_algorithms.all,
        hashers(),
        now,
    );
    ocsp::verify_response(response, cert, &OcspIssuer::from_cert(issuer), &policy)
        .is_err_and(|e| e.is_stale())
}
