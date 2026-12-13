//! The TLS `client` command: one line per connection over TCP, with the
//! ECH rejection and retry handling of RFC 9849 §6.1.6.

use std::io::Write;
use std::sync::Arc;

use browntls::client::ClientHelloPadding;
use browntls::pki_types::ServerName;
use browntls::{ClientConfig, ClientConnection, Error, PeerIncompatible, StreamOwned};

#[cfg(feature = "zstd")]
use super::observed_zstd;
use super::output::{Value, emit, negotiated, tls_error};
use super::{
    Options, Result, async_io, certified_key_with_credential, close, configured_record_size_limit,
    connect_with_retry, read_line, required, roots, service_identity, set_timeouts, unbuffered_io,
    zstd_compression_diagnostic,
};

pub(super) fn client(o: &Options) -> Result<()> {
    let connect = required(o.connect.as_ref(), "--connect")?;
    let name = required(o.server_name.as_ref(), "--server-name")?;
    let srp = o.srp_credentials()?;
    // A plain SRP server sends no certificate to verify.
    let roots = match (&o.ca, &srp) {
        (Some(ca), _) => roots(ca)?,
        (None, Some(_)) => Arc::new(browntls::RootCertStore::empty()),
        (None, None) => roots(required(o.ca.as_ref(), "--ca")?)?,
    };
    let message = o.message.as_deref().unwrap_or("hello from browntls");
    let builder = ClientConfig::builder_with_provider(o.provider())
        .with_protocol_versions(o.versions())
        .map_err(|e| e.to_string())?;
    let builder = if super::transparency::enabled(o) {
        let ca = required(o.ca.as_ref(), "--ca")?;
        builder.with_webpki_verifier(super::transparency::verifier(o, ca)?)
    } else if o.revocation_full_chain {
        let ca = required(o.ca.as_ref(), "--ca")?;
        builder.with_webpki_verifier(o.revocation_verifier(ca)?)
    } else {
        builder.with_root_certificates(roots)
    };
    let mut config = match o.chain()? {
        Some((chain, key)) if o.delegated_credentials => {
            let provider = o.provider();
            let certified = certified_key_with_credential(
                browntls::Side::Client,
                chain,
                key,
                provider.as_ref(),
            )?;
            builder.with_client_cert_resolver(Arc::new(browntls::sign::SingleCertAndKey::from(
                certified,
            )))
        }
        Some((chain, key)) if o.rsa_pkcs1_legacy => builder
            .with_client_cert_resolver(super::rsa_pkcs1_legacy::client_resolver(chain, &key)?),
        Some((chain, key)) if super::certificate_url::enabled(o) => builder
            .with_client_cert_resolver(super::certificate_url::client_resolver(o, chain, key)?),
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| e.to_string())?,
        None => builder.with_no_client_auth(),
    };
    config.allow_mac_then_encrypt = o.allow_mac_then_encrypt;
    config.srp = srp;
    if let Some(limit) = o.record_size_limit {
        config.record_size_limit = limit;
    }
    config.enable_grease = o.grease;
    config.enable_delegated_credentials = o.delegated_credentials;
    config.heartbeat = super::heartbeat::mode(o);
    if o.key_log {
        config.key_log = Arc::new(browntls::KeyLogFile::new());
    }
    if o.zstd_cert_compression {
        #[cfg(feature = "zstd")]
        {
            config.cert_compressors = vec![&browntls::compress::ZSTD];
            config.cert_decompressors = vec![&observed_zstd::OBSERVED_ZSTD];
        }
    }
    if let Some(psk) = o.external_psk()? {
        config.external_psks.push(psk);
        config.cert_with_extern_psk = !o.external_psk_plain;
        config.require_cert_with_extern_psk = !o.external_psk_plain;
        config.require_external_psk = true;
    }
    config.enable_status_request_v2 = o.status_request_v2;
    super::tls12_psk::client(o, &mut config)?;
    super::pwd::client(o, &mut config)?;
    super::trusted_ca::client(o, &mut config)?;
    super::supplemental::client(o, &mut config)?;
    super::openpgp::client(o, &mut config)?;
    super::external_binding::client(o, &mut config)?;
    super::cached_info::client(o, &mut config, name)?;
    config.enable_client_certificate_url = super::certificate_url::enabled(o);
    config.tls13_ticket_request = o.ticket_request;
    if let Some(n) = o.padding {
        config.client_hello_padding = ClientHelloPadding::AtLeast(n);
    }
    config.ech_mode = o.ech_client(None)?;
    let mut config = Arc::new(config);
    let server_name = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
    let identity = service_identity(&o.reference_ids)?;
    if o.async_io && o.unbuffered_io {
        return Err("--async and --unbuffered are mutually exclusive".into());
    }
    if o.heartbeat && (o.async_io || o.unbuffered_io) {
        return Err("--heartbeat needs the blocking streams".into());
    }
    if o.unbuffered_io {
        return unbuffered_io::client(o, config, server_name, identity, message);
    }
    if o.async_io {
        return async_io::client(o, config, server_name, identity, message);
    }

    let mut retried = false;
    let mut index = 0;
    while index < o.connections {
        #[cfg(feature = "zstd")]
        observed_zstd::reset();
        let sock = connect_with_retry(connect, o.wait)?;
        set_timeouts(&sock)?;
        let conn = match &identity {
            Some(identity) => ClientConnection::new_with_identity(
                config.clone(),
                browntls::ClientServerIdentity::new(server_name.clone(), identity.clone()),
            ),
            None => ClientConnection::new(config.clone(), server_name.clone()),
        }
        .map_err(|e| e.to_string())?;
        let mut tls = StreamOwned::new(conn, sock);
        // With --key-update, the request follows a KeyUpdate under the new
        // keys.
        let heartbeat = super::heartbeat::exchange(o, &mut tls)
            .map_err(|e| format!("connection {index}: {e}"))?;
        let exported_authenticator = super::exported_auth::client(o, &mut tls)
            .map_err(|e| format!("connection {index}: {e}"))?;
        let key_update = if o.key_update {
            super::key_update(&mut tls)
        } else {
            Ok(())
        };
        let reply = key_update
            .and_then(|()| {
                tls.write_all(format!("{message}\n").as_bytes())
                    .and_then(|()| tls.flush())
                    .map_err(|e| format!("write: {e}"))
            })
            .and_then(|()| read_line(&mut tls));
        let reply = match reply {
            Ok(reply) => reply,
            Err(e) => match tls_error(&mut tls.conn) {
                Some(Error::PeerIncompatible(
                    PeerIncompatible::IncorrectCertificateTypeExtension,
                )) if o.openpgp_only_after_first && index == 1 => {
                    emit(&[
                        ("event", "openpgp-policy-rejected".into()),
                        ("index", Value::Num(index)),
                        ("error", "IncorrectCertificateTypeExtension".into()),
                        (
                            "resumption_control",
                            if o.disable_resumption_after_first {
                                "disabled"
                            } else {
                                "shared-store"
                            }
                            .into(),
                        ),
                    ]);
                    return Ok(());
                }
                Some(Error::RejectedEch(rejected)) => {
                    emit(&[
                        ("event", "ech-rejected".into()),
                        ("index", Value::Num(index)),
                        ("retry_configs", Value::Bool(rejected.can_retry())),
                    ]);
                    // RFC 9849 §6.1.6: one retry with the new configurations.
                    let retry_configs = rejected.retry_configs().filter(|_| rejected.can_retry());
                    match retry_configs {
                        Some(list) if o.ech_retry && !retried => {
                            retried = true;
                            let mut next = (*config).clone();
                            next.ech_mode = o.ech_client(Some(list))?;
                            config = Arc::new(next);
                            continue;
                        }
                        _ => return Err(format!("connection {index}: ECH rejected")),
                    }
                }
                Some(err) => return Err(format!("connection {index}: {e}: {err}")),
                None => return Err(format!("connection {index}: {e}")),
            },
        };
        let mut fields = vec![
            ("event", "connection".into()),
            ("role", "client".into()),
            ("index", Value::Num(index)),
        ];
        fields.extend(negotiated(&tls.conn));
        if let Some(field) = zstd_compression_diagnostic(o) {
            fields.push(field);
        }
        fields.push((
            "delegated_credential",
            Value::Bool(tls.conn.delegated_credential().is_some()),
        ));
        fields.push((
            "record_size_limit_configured",
            configured_record_size_limit(o),
        ));
        fields.extend(super::key_update_field(o));
        fields.extend(heartbeat);
        fields.push(("ech", format!("{:?}", tls.conn.ech_status()).into()));
        fields.push((
            "trusted_ca_keys_acknowledged",
            Value::Bool(tls.conn.trusted_ca_keys_acknowledged()),
        ));
        fields.extend(super::supplemental::client_fields(o, &tls.conn));
        fields.extend(super::openpgp::fields(o, &tls.conn));
        fields.extend(exported_authenticator);
        fields.extend(super::external_binding::fields(o, &tls.conn));
        fields.extend(super::cached_info::fields(o, &tls.conn));
        fields.extend(super::transparency::fields(o, &tls.conn));
        fields.extend(super::rsa_pkcs1_legacy::fields(o));
        fields.push(("sent", message.into()));
        fields.push(("received", reply.clone().into()));
        fields.push((
            "service_identity_matched",
            Value::Bool(tls.conn.matched_service_identity().is_some()),
        ));
        emit(&fields);
        close(&mut tls);
        if let Some(expected) = o.expect_reply.as_ref().filter(|e| **e != reply) {
            return Err(format!(
                "connection {index}: reply {reply:?}, expected {expected:?}"
            ));
        }
        index += 1;
        if o.openpgp_only_after_first && index == 1 {
            let mut changed = (*config).clone();
            let mut openpgp = changed
                .openpgp
                .as_ref()
                .ok_or("--openpgp-only-after-first needs OpenPGP client settings")?
                .as_ref()
                .clone();
            openpgp.offer_x509 = false;
            changed.openpgp = Some(Arc::new(openpgp));
            if o.disable_resumption_after_first {
                changed.resumption = browntls::client::Resumption::disabled();
            }
            config = Arc::new(changed);
        }
    }
    Ok(())
}
