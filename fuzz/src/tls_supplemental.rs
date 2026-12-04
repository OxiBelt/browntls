//! Supplemental data in TLS 1.2, RFC 4680, with RFC 4681 and RFC 5878
//! (`fuzz_targets/tls_supplemental.rs`).
//!
//! Reaches every public function of `browntls_core::supplemental` and the
//! connection accessors that report supplemental data:
//!
//! * [`UpnDomainHint`] construction from fuzzed user principal and domain
//!   names (RFC 4681 §6), its accessors and its error;
//! * [`AuthorizationData`] construction of every format from fuzzed
//!   objects, URLs, hash algorithms and hashes (RFC 5878 §3.3), its
//!   accessors, and `AuthzConfig` of the entries built, against a model
//!   of the constructors and of the configuration bounds;
//! * TLS 1.2 handshakes, buffered or unbuffered, in which the client's
//!   hint and certificate, the server's acceptance and its request for a
//!   certificate, and the formats each side provides and accepts are
//!   fuzz-chosen, optionally with the client's SupplementalData message
//!   replaced by fuzzed bytes, and a second handshake that tries to
//!   resume.
//!
//! Checked properties: construction accepts exactly what an independent
//! model of the RFC 4681 §6 and RFC 5878 §3.3 rules and the local bounds
//! accept, and the accessors return what was given; an undisturbed
//! handshake completes, the hint reaches the server exactly when a model
//! of the negotiation says so (both sides opted in, the server asked for a
//! certificate and the client sent one), and each side reports exactly
//! the authorization data of the formats it accepts and the peer
//! provides; a session that carried supplemental data is not resumed; a
//! replaced SupplementalData message never completes a handshake.
//!
//! Input: up to 16 operations, each an operation byte followed by its
//! arguments (see [`run`]); at most four handshakes per input.

use std::sync::{Arc, OnceLock};

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use browntls_core::server::{UnbufferedServerConnection, WebPkiClientVerifier};
use browntls_core::supplemental::{
    AuthorizationData, MAX_DOMAIN_NAME_LEN, MAX_USER_PRINCIPAL_NAME_LEN, SupplementalDataError,
    UpnDomainHint,
};
use browntls_core::{
    ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConfig, ServerConnection,
    version,
};

use crate::input::{Input, put_short_field};

mod authz;
mod handshake;

use self::handshake::handshake;

/// Operations per input.
const MAX_OPS: usize = 16;

/// Handshakes per input.
const MAX_HANDSHAKES: usize = 4;

/// The `tls_supplemental` fuzz target.
///
/// Operations (first byte modulo 3):
///
/// 0. build a UPN domain hint: presence flags, then the user principal
///    name and the domain name (8-bit-prefixed fields);
/// 1. handshake: see [`handshake`];
/// 2. build RFC 5878 authorization data and a configuration of it: see
///    [`authz::build`].
pub fn run(data: &[u8]) {
    crate::init();
    let mut input = Input::new(data);
    let mut handshakes = 0;
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(3) {
            0 => {
                let flags = input.byte();
                let upn = input.short_field();
                let domain = input.short_field();
                build_hint(flags, upn, domain);
            }
            2 => authz::build(&mut input),
            _ => {
                if handshakes < MAX_HANDSHAKES {
                    handshakes += 1;
                    handshake(&mut input);
                }
            }
        }
    }
}

// ------------------------------------------------------------ UPN hints

/// An independent reading of a domain name in the usual text form (RFC
/// 4681 §6): dot-separated labels of letters, digits and inner hyphens.
fn model_domain(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_DOMAIN_NAME_LEN {
        return false;
    }
    for label in name.split('.') {
        let chars: Vec<char> = label.chars().collect();
        let ok = !chars.is_empty()
            && chars.len() <= 63
            && chars.iter().all(|c| c.is_ascii_alphanumeric() || *c == '-')
            && chars[0] != '-'
            && chars[chars.len() - 1] != '-';
        if !ok {
            return false;
        }
    }
    true
}

/// `user@domain`, the user part non-empty and without `@`.
fn model_upn(upn: &str) -> bool {
    let Some(at) = upn.find('@') else {
        return false;
    };
    upn.len() <= MAX_USER_PRINCIPAL_NAME_LEN && at > 0 && model_domain(&upn[at + 1..])
}

fn build_hint(flags: u8, upn: &[u8], domain: &[u8]) {
    let (Ok(upn), Ok(domain)) = (std::str::from_utf8(upn), std::str::from_utf8(domain)) else {
        return;
    };
    let upn = (flags & 1 != 0).then_some(upn);
    let domain = (flags & 2 != 0).then_some(domain);
    let expected = match (upn, domain) {
        (None, None) => Err(SupplementalDataError::EmptyUpnDomainHint),
        (Some(u), _) if !model_upn(u) => Err(SupplementalDataError::InvalidUserPrincipalName),
        (_, Some(d)) if !model_domain(d) => Err(SupplementalDataError::InvalidDomainName),
        _ => Ok(()),
    };
    match (UpnDomainHint::new(upn, domain), expected) {
        (Ok(hint), Ok(())) => {
            assert_eq!(hint.user_principal_name(), upn);
            assert_eq!(hint.domain_name(), domain);
            let _ = format!("{hint:?}");
        }
        (Err(err), Err(want)) => {
            assert_eq!(err, want, "{upn:?} {domain:?}");
            assert!(!err.to_string().is_empty());
        }
        (got, want) => panic!("UpnDomainHint {upn:?} {domain:?}: {got:?} vs {want:?}"),
    }
}

/// Starting inputs: hints valid and not, and handshakes across the
/// negotiation matrix.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (flags, upn, domain) in [
        (3u8, &b"alice@corp.example"[..], &b"corp.example"[..]),
        (1, b"alice@corp.example", b""),
        (2, b"", b"a-b.example"),
        (0, b"", b""),
        (1, b"alice", b""),
        (1, b"@corp.example", b""),
        (2, b"", b"-bad.example"),
        (2, b"", b"bad..example"),
        (1, "j\u{f6}rg@corp.example".as_bytes(), b""),
        (2, b"", "b\u{fc}cher.example".as_bytes()),
        (1, b"\xff@corp.example", b""),
    ] {
        let mut seed = vec![0, flags];
        put_short_field(&mut seed, upn);
        put_short_field(&mut seed, domain);
        seeds.push(seed);
    }
    seeds.extend(handshake::seeds());
    seeds.extend(authz::seeds());
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every seed runs, and the handshake seeds complete as the model says.
    #[test]
    fn seeds_hold_to_the_model() {
        for seed in seeds() {
            run(&seed);
        }
        assert!(model_domain("a.b-c.d1"));
        assert!(!model_domain("a.-b"));
        assert!(model_upn("x@y.z"));
        assert!(!model_upn("x@y@z"));
    }
}
