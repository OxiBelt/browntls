//! The TLS 1.2 PSK cipher suites (RFC 4279, RFC 5487, RFC 5489, RFC 6655,
//! RFC 7905, RFC 8442):
//! `--tls12-psk-file FILE --tls12-psk-identity ID`.
//!
//! The key comes from the file, never from the command line. With it, the
//! provider adds the native PSK suites unless `--suite` names suites. A
//! client offers them with the key; a server accepts the key next to its
//! certificate or, without `--cert` and `--key`, alone
//! (`with_tls12_psks_only`). The `connection` event reports the key's
//! identity as `external_psk_identity`.

use std::sync::Arc;

use browntls::psk::{ResolvesServerTls12Psk, Tls12Psk};
use browntls::{ClientConfig, ServerConfig};

use super::{Options, Result, read_file};

/// The key of `--tls12-psk-file` and `--tls12-psk-identity`, if given.
fn key(o: &Options) -> Result<Option<Arc<Tls12Psk>>> {
    match (&o.tls12_psk_file, &o.tls12_psk_identity) {
        (Some(path), Some(identity)) => {
            Tls12Psk::new(identity.as_bytes().to_vec(), read_file(path)?)
                .map(|psk| Some(Arc::new(psk)))
                .map_err(|error| error.to_string())
        }
        (None, None) => Ok(None),
        _ => Err("--tls12-psk-file and --tls12-psk-identity go together".into()),
    }
}

/// The keys of a server without a certificate (`no_cert`), if it has one.
pub(super) fn psk_only(
    o: &Options,
    no_cert: bool,
) -> Result<Option<Arc<dyn ResolvesServerTls12Psk>>> {
    if !no_cert {
        return Ok(None);
    }
    Ok(key(o)?.map(|psk| Arc::new(vec![psk]) as Arc<dyn ResolvesServerTls12Psk>))
}

/// Gives a server with a certificate the key too.
pub(super) fn server(o: &Options, config: &mut ServerConfig) -> Result<()> {
    if config.tls12_psks.is_none() {
        config.tls12_psks = key(o)?.map(|psk| Arc::new(vec![psk]) as _);
    }
    Ok(())
}

/// Gives a client the key.
pub(super) fn client(o: &Options, config: &mut ClientConfig) -> Result<()> {
    config.tls12_psks.extend(key(o)?);
    Ok(())
}
