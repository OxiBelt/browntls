//! Cached information (RFC 7924, `cached_info`), TLS 1.2.
//!
//! ```text
//! client --cached-info-store        a memory cache: later connections of
//!                                   the run (--connections N) offer what
//!                                   earlier ones left
//!        --cached-info-seed FILE    the cache starts with the Certificate
//!                                   message of the PEM chain FILE
//! server --cached-info cert[,cert_req]   the messages it replaces
//! ```
//!
//! The blocking `connection` events then report `cached_info_replaced`:
//! the types whose message travelled as its fingerprint (`cert`,
//! `cert,cert_req`), or `none`.

use std::sync::Arc;

use browntls::cached_info::{
    CachedInformationType, CachedObject, ClientCachedInfoMemoryCache, ClientCachedInfoStore,
};
use browntls::pki_types::ServerName;
use browntls::{ClientConfig, CommonState, ServerConfig};

use super::output::Value;
use super::{Options, Result, certs};

/// The TLS 1.2 Certificate message (header included) of `chain`.
fn certificate_message(path: &str) -> Result<Vec<u8>> {
    let u24 = |n: usize| -> Result<[u8; 3]> {
        let n = u32::try_from(n)
            .ok()
            .filter(|n| *n < 1 << 24)
            .ok_or("chain too large")?;
        let [_, a, b, c] = n.to_be_bytes();
        Ok([a, b, c])
    };
    let mut list = Vec::new();
    for cert in certs(path)? {
        list.extend(u24(cert.len())?);
        list.extend_from_slice(&cert);
    }
    let mut body = u24(list.len())?.to_vec();
    body.extend(list);
    let mut message = vec![11];
    message.extend(u24(body.len())?);
    message.extend(body);
    Ok(message)
}

pub(super) fn client(o: &Options, config: &mut ClientConfig, name: &str) -> Result<()> {
    if !o.cached_info_store && o.cached_info_seed.is_none() {
        return Ok(());
    }
    let store = ClientCachedInfoMemoryCache::new(4, 4);
    if let Some(path) = &o.cached_info_seed {
        let object = CachedObject::new(
            &o.provider(),
            CachedInformationType::Cert,
            certificate_message(path)?,
        )
        .map_err(|e| format!("{path}: {e}"))?;
        let name = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
        store.insert(name, Arc::new(object));
    }
    config.cached_info = Some(Arc::new(store));
    Ok(())
}

pub(super) fn server(o: &Options, config: &mut ServerConfig) -> Result<()> {
    let Some(types) = &o.cached_info else {
        return Ok(());
    };
    for typ in types.split(',') {
        match typ {
            "cert" => config.cached_info.cert = true,
            "cert_req" => config.cached_info.cert_req = true,
            _ => return Err(format!("--cached-info: unknown type {typ:?}")),
        }
    }
    Ok(())
}

/// The `connection` event's field, with the extension configured.
pub(super) fn fields(o: &Options, conn: &CommonState) -> Vec<(&'static str, Value)> {
    if !o.cached_info_store && o.cached_info_seed.is_none() && o.cached_info.is_none() {
        return Vec::new();
    }
    let replaced = conn.cached_info_replaced();
    let names: Vec<&str> = [
        (CachedInformationType::Cert, "cert"),
        (CachedInformationType::CertReq, "cert_req"),
    ]
    .into_iter()
    .filter(|(typ, _)| replaced.contains(*typ))
    .map(|(_, name)| name)
    .collect();
    let value = if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(",")
    };
    vec![("cached_info_replaced", value.into())]
}
