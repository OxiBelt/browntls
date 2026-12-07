//! TLS 1.2 supplemental data (RFC 4680): user mapping (RFC 4681) and
//! authorization data (RFC 5878).
//!
//! ```text
//! client --user-mapping-hint UPN,DOMAIN   (either part may be empty)
//! server --accept-user-mapping
//! both   --authz-provide FORMAT:VALUE     (repeatable)
//!        --authz-accept FORMAT            (repeatable)
//! ```
//!
//! `FORMAT` is `x509_attr_cert`, `saml_assertion`, `x509_attr_cert_url` or
//! `saml_assertion_url`. For the first two, `VALUE` is the object itself
//! (its UTF-8 bytes, which nothing parses); for the URL formats it is the
//! URL, sent with the SHA-256 of the URL text as the object's hash, so
//! that a peer can check the hash without fetching anything.
//!
//! The blocking `connection` events then report `user_mapping_hint_sent`
//! (client), `user_mapping_hint` (server, `UPN,DOMAIN` or `none`) and
//! `peer_authorization_data` (both): the received entries joined by `;`,
//! each `FORMAT:HEX` for an object or `FORMAT:URL:ALGORITHM:HEX` for a URL.

use std::fmt::Write as _;

use browntls::crypto::hash::HashAlgorithm;
use browntls::crypto::native::hash::SHA256;
use browntls::supplemental::{AuthorizationData, AuthzConfig, AuthzDataFormat, UpnDomainHint};
use browntls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};

use super::output::Value;
use super::{Options, Result};

const FORMATS: [(&str, AuthzDataFormat); 4] = [
    ("x509_attr_cert", AuthzDataFormat::X509AttrCert),
    ("saml_assertion", AuthzDataFormat::SamlAssertion),
    ("x509_attr_cert_url", AuthzDataFormat::X509AttrCertUrl),
    ("saml_assertion_url", AuthzDataFormat::SamlAssertionUrl),
];

fn format(name: &str) -> Result<AuthzDataFormat> {
    FORMATS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, f)| *f)
        .ok_or_else(|| format!("unknown authorization data format {name:?}"))
}

fn format_name(format: AuthzDataFormat) -> &'static str {
    FORMATS
        .iter()
        .find(|(_, f)| *f == format)
        .map_or("unknown", |(n, _)| n)
}

/// One `--authz-provide FORMAT:VALUE` entry.
fn entry(value: &str) -> Result<AuthorizationData> {
    let (name, body) = value
        .split_once(':')
        .ok_or_else(|| format!("--authz-provide {value:?}: expected FORMAT:VALUE"))?;
    let hash = || SHA256.hash(body.as_bytes());
    match format(name)? {
        AuthzDataFormat::X509AttrCert => AuthorizationData::x509_attr_cert(body.as_bytes()),
        AuthzDataFormat::SamlAssertion => AuthorizationData::saml_assertion(body.as_bytes()),
        AuthzDataFormat::X509AttrCertUrl => {
            AuthorizationData::x509_attr_cert_url(body, HashAlgorithm::SHA256, hash().as_ref())
        }
        AuthzDataFormat::SamlAssertionUrl => {
            AuthorizationData::saml_assertion_url(body, HashAlgorithm::SHA256, hash().as_ref())
        }
        _ => return Err(format!("--authz-provide {value:?}: unsupported format")),
    }
    .map_err(|e| format!("--authz-provide {value:?}: {e}"))
}

fn authz(o: &Options) -> Result<AuthzConfig> {
    let provide = o
        .authz_provide
        .iter()
        .map(|v| entry(v))
        .collect::<Result<Vec<_>>>()?;
    let accept = o
        .authz_accept
        .iter()
        .map(|v| format(v))
        .collect::<Result<Vec<_>>>()?;
    AuthzConfig::new(provide, &accept).map_err(|e| format!("authorization data: {e}"))
}

fn configured(o: &Options) -> bool {
    o.user_mapping_hint.is_some()
        || o.accept_user_mapping
        || !o.authz_provide.is_empty()
        || !o.authz_accept.is_empty()
}

/// Gives a client its hint and authorization data, if any.
pub(super) fn client(o: &Options, config: &mut ClientConfig) -> Result<()> {
    if let Some(hint) = &o.user_mapping_hint {
        let (upn, domain) = hint
            .split_once(',')
            .ok_or_else(|| format!("--user-mapping-hint {hint:?}: expected UPN,DOMAIN"))?;
        let upn = (!upn.is_empty()).then_some(upn);
        let domain = (!domain.is_empty()).then_some(domain);
        config.user_mapping_hint = Some(
            UpnDomainHint::new(upn, domain)
                .map_err(|e| format!("--user-mapping-hint {hint:?}: {e}"))?,
        );
    }
    config.authz = authz(o)?;
    Ok(())
}

/// Gives a server user mapping and its authorization data, if asked for.
pub(super) fn server(o: &Options, config: &mut ServerConfig) -> Result<()> {
    config.accept_user_mapping = o.accept_user_mapping;
    config.authz = authz(o)?;
    Ok(())
}

/// `peer_authorization_data`: the received entries, as documented above.
fn received(data: &[AuthorizationData]) -> String {
    let mut out = String::new();
    for (i, entry) in data.iter().enumerate() {
        if i > 0 {
            out.push(';');
        }
        out.push_str(format_name(entry.format()));
        out.push(':');
        if let Some(object) = entry.object() {
            push_hex(&mut out, object);
        } else if let (Some(url), Some((algorithm, hash))) = (entry.url(), entry.hash()) {
            let _ = write!(out, "{url}:{algorithm:?}:");
            push_hex(&mut out, hash);
        }
    }
    out
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

/// The client's fields of a `connection` event, when configured.
pub(super) fn client_fields(o: &Options, conn: &ClientConnection) -> Vec<(&'static str, Value)> {
    if !configured(o) {
        return Vec::new();
    }
    vec![
        (
            "user_mapping_hint_sent",
            Value::Bool(conn.user_mapping_hint_sent()),
        ),
        (
            "peer_authorization_data",
            received(conn.peer_authorization_data()).into(),
        ),
    ]
}

/// The server's fields of a `connection` event, when configured.
pub(super) fn server_fields(o: &Options, conn: &ServerConnection) -> Vec<(&'static str, Value)> {
    if !configured(o) {
        return Vec::new();
    }
    let hint = conn.user_mapping_hint().map_or_else(
        || "none".to_owned(),
        |h| {
            format!(
                "{},{}",
                h.user_principal_name().unwrap_or(""),
                h.domain_name().unwrap_or("")
            )
        },
    );
    vec![
        ("user_mapping_hint", hint.into()),
        (
            "peer_authorization_data",
            received(conn.peer_authorization_data()).into(),
        ),
    ]
}
