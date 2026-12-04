//! The TLS-PWD part of the ClientHello (RFC 8492 §4.3, §4.5.1.1): TLS-PWD
//! suites are offered only with credentials, and then with `pwd_clear` or
//! `pwd_protect`.

use super::super::super::ClientConfig;
use super::super::super::common::ClientHelloDetails;
use crate::enums::CipherSuite;
use crate::error::Error;
use crate::msgs::handshake::ClientExtensions;
use crate::suites::SupportedCipherSuite;

/// Whether `suite` may be offered: a TLS-PWD suite only with credentials
/// and not over DTLS (and never in a build without TLS-PWD support).
pub(super) fn permits(config: &ClientConfig, suite: &SupportedCipherSuite, dtls: bool) -> bool {
    #[cfg(all(feature = "tls12", feature = "native"))]
    {
        crate::pwd::client_offers(config.pwd.as_ref(), suite, dtls)
    }
    #[cfg(not(all(feature = "tls12", feature = "native")))]
    {
        let _ = (config, dtls);
        !is_pwd(suite)
    }
}

#[cfg(not(all(feature = "tls12", feature = "native")))]
fn is_pwd(suite: &SupportedCipherSuite) -> bool {
    #[cfg(feature = "tls12")]
    if let SupportedCipherSuite::Tls12(suite) = suite {
        return suite.kx == crate::crypto::KeyExchangeAlgorithm::ECCPWD;
    }
    let _ = suite;
    false
}

/// Adds `pwd_clear` or `pwd_protect` when an offered suite is a TLS-PWD
/// one, which [`permits`] allows with credentials only. A second
/// ClientHello (`retry`) repeats the first one's extension.
pub(super) fn offer(
    config: &ClientConfig,
    offered: &[CipherSuite],
    exts: &mut ClientExtensions,
    hello: &mut ClientHelloDetails,
    retry: bool,
) -> Result<(), Error> {
    #[cfg(all(feature = "tls12", feature = "native"))]
    if let Some(credentials) = &config.pwd
        && offered.iter().any(|cs| {
            config
                .find_cipher_suite(*cs)
                .is_some_and(|suite| crate::pwd::is_pwd(&suite))
        })
    {
        let (ty, body) = match (&hello.pwd_name, retry) {
            (Some(sent), true) => sent.clone(),
            _ => crate::pwd::client_extension(credentials)?,
        };
        match ty {
            crate::msgs::enums::ExtensionType::PwdProtect => exts.pwd_protect = Some(body.clone()),
            _ => exts.pwd_clear = Some(body.clone()),
        }
        hello.pwd_name = Some((ty, body));
    }
    #[cfg(not(all(feature = "tls12", feature = "native")))]
    let _ = (config, offered, exts, hello, retry);
    Ok(())
}
