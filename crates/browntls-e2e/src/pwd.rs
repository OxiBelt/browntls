//! TLS-PWD (RFC 8492), TLS 1.2 only:
//! `--pwd-user NAME --pwd-password TEXT`, a server's `--pwd-salt HEX` and
//! `--pwd-protect-key FILE`, a client's `--pwd-protect-peer FILE`.
//!
//! A client with a user name and password offers the suites `--suite`
//! names (the TLS-PWD ones among them) and names itself in `pwd_clear`, or
//! in `pwd_protect` under the server's P-256 protection public key (the
//! file holds the uncompressed SEC 1 point). A server without `--cert` and
//! `--key` serves TLS-PWD alone (`with_pwd_only`) with one record for the
//! user, salted with `--pwd-salt` (a fresh salt without it), and, given
//! the file of a 32-byte P-256 secret, recovers protected user names. The
//! server's `connection` event reports the user as `pwd_username`.

use std::sync::Arc;

use browntls::ClientConfig;
use browntls::pwd::{
    Curve, ProtectionKey, PwdCredentials, PwdRecord, PwdServerConfig, PwdStore, UnknownUsers,
};

use super::{Options, Result, read_file};

/// The one user a server knows.
#[derive(Debug)]
struct OneUser(String, PwdRecord);

impl PwdStore for OneUser {
    fn lookup(&self, username: &str) -> Option<PwdRecord> {
        (username == self.0).then(|| self.1.clone())
    }
}

fn user(o: &Options) -> Result<Option<(&str, &str)>> {
    match (&o.pwd_user, &o.pwd_password) {
        (Some(user), Some(password)) => Ok(Some((user, password))),
        (None, None) => {
            if o.pwd_salt.is_some() || o.pwd_protect_key.is_some() || o.pwd_protect_peer.is_some() {
                return Err("the --pwd-* options need --pwd-user and --pwd-password".into());
            }
            Ok(None)
        }
        _ => Err("--pwd-user and --pwd-password go together".into()),
    }
}

/// A server's TLS-PWD configuration, if it has a user.
pub(super) fn server(o: &Options) -> Result<Option<PwdServerConfig>> {
    let Some((name, password)) = user(o)? else {
        return Ok(None);
    };
    let record = match &o.pwd_salt {
        Some(salt) => PwdRecord::new(name, password, &hex(salt)?),
        None => PwdRecord::generate(name, password),
    }
    .map_err(|e| e.to_string())?;
    let store = Arc::new(OneUser(name.to_owned(), record));
    // A test peer: refuse an unknown name rather than simulate one, so that
    // a wrong name shows as such.
    let mut config = PwdServerConfig::new(store)
        .map_err(|e| e.to_string())?
        .with_unknown_users(UnknownUsers::Reject);
    if let Some(path) = &o.pwd_protect_key {
        let key = ProtectionKey::from_secret_bytes(Curve::P256, &read_file(path)?)
            .map_err(|e| e.to_string())?;
        config = config.with_protection_key(key);
    }
    Ok(Some(config))
}

/// Gives a client its TLS-PWD credentials.
pub(super) fn client(o: &Options, config: &mut ClientConfig) -> Result<()> {
    let Some((name, password)) = user(o)? else {
        return Ok(());
    };
    let mut creds = PwdCredentials::new(name, password).map_err(|e| e.to_string())?;
    if let Some(path) = &o.pwd_protect_peer {
        creds = creds
            .with_username_protection(Curve::P256, &read_file(path)?)
            .map_err(|e| e.to_string())?;
    }
    config.pwd = Some(creds);
    Ok(())
}

fn hex(text: &str) -> Result<Vec<u8>> {
    let bad = || format!("--pwd-salt: not an even number of hex digits: {text:?}");
    let digit = |c: u8| char::from(c).to_digit(16).ok_or_else(bad);
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(bad());
    }
    bytes
        .chunks(2)
        .map(|pair| u8::try_from(digit(pair[0])? << 4 | digit(pair[1])?).map_err(|_| bad()))
        .collect()
}
