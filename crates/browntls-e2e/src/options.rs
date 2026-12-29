//! The command-line options of every subcommand, and the files they name.

use std::sync::Arc;
use std::time::Duration;

use browntls::client::TicketRequest;
use browntls::client::WebPkiServerVerifier;
use browntls::crypto::hash::HashAlgorithm;
use browntls::crypto::hpke::HpkeKem;
use browntls::crypto::{CryptoProvider, SupportedKxGroup, native};
use browntls::pki_types::pem::PemObject;
use browntls::pki_types::{CertificateDer, PrivateKeyDer};
use browntls::psk::ExternalPsk;
use browntls::revocation::{RevocationDigests, RevocationPolicy};
use browntls::sign::CertifiedKey;
use browntls::srp::{
    Group, SrpCredentials, SrpServerConfig, SrpVerifier, SrpVerifierStore, UnknownUsers,
};
use browntls::{RootCertStore, SupportedCipherSuite, SupportedProtocolVersion, version};

use crate::{Result, ech_options, external_binding, transparency};

#[derive(Debug, Default)]
pub(crate) struct Options {
    pub(crate) listen: Option<String>,
    pub(crate) connect: Option<String>,
    pub(crate) server_name: Option<String>,
    /// ALPN protocols of `quic-client` and `quic-server` (`--alpn`).
    pub(crate) alpn: Vec<String>,
    pub(crate) reference_ids: Vec<String>,
    pub(crate) ca: Option<String>,
    pub(crate) client_ca: Option<String>,
    pub(crate) cert: Option<String>,
    pub(crate) key: Option<String>,
    pub(crate) message: Option<String>,
    pub(crate) dtls_rebind: Option<String>,
    pub(crate) expect_reply: Option<String>,
    pub(crate) accept: usize,
    pub(crate) connections: usize,
    pub(crate) dtls12_resumption: Option<String>,
    pub(crate) wait: Duration,
    pub(crate) versions: Vec<&'static SupportedProtocolVersion>,
    pub(crate) suites: Vec<SupportedCipherSuite>,
    pub(crate) groups: Vec<&'static dyn SupportedKxGroup>,
    pub(crate) allow_mac_then_encrypt: bool,
    /// `None`: the library default; `Some(None)`: no extension.
    pub(crate) record_size_limit: Option<Option<u16>>,
    pub(crate) grease: bool,
    pub(crate) delegated_credentials: bool,
    pub(crate) ticket_request: Option<TicketRequest>,
    pub(crate) padding: Option<u16>,
    /// Certificates for particular server names: (name, chain, key).
    pub(crate) sni_certs: Vec<(String, String, String)>,
    pub(crate) out: Option<String>,
    pub(crate) public_name: Option<String>,
    pub(crate) config_id: u8,
    pub(crate) ech_config: Option<String>,
    pub(crate) ech_key: Option<String>,
    pub(crate) ech_config_list: Option<String>,
    pub(crate) ech_pems: Vec<String>,
    pub(crate) ech_retry_pems: Vec<String>,
    pub(crate) ech_keygen_pem: bool,
    pub(crate) ech_kem: Option<HpkeKem>,
    pub(crate) ech_backend: bool,
    pub(crate) ech_grease: bool,
    pub(crate) ech_random_config_id: bool,
    pub(crate) ech_retry: bool,
    pub(crate) ech_trial_decryption: bool,
    pub(crate) ech_public_name_check: bool,
    /// Back-end servers of the client-facing server: (inner server name,
    /// address).
    pub(crate) backends: Vec<(String, String)>,
    /// Client and server I/O through `browntls-tokio` (`--async`).
    pub(crate) async_io: bool,
    /// Client and server I/O through `browntls-tokio::unbuffered`.
    pub(crate) unbuffered_io: bool,
    /// `server --unbuffered`: each connection is split into its read and
    /// write halves (`--split`).
    pub(crate) split_io: bool,
    pub(crate) dtls_cid: bool,
    /// Shared route key used only by the DTLS ECH split CID probe.
    pub(crate) dtls_cid_routing_key: Option<String>,
    /// DTLS-SRTP profiles, comma-separated (`--srtp`).
    pub(crate) srtp: Option<String>,
    pub(crate) post_handshake_auth: bool,
    pub(crate) early_data: bool,
    /// `quic-server`: the 0-RTT check refuses (`--refuse-early-data`).
    pub(crate) refuse_early_data: bool,
    /// Select QUIC version 2 for the framed test connection.
    pub(crate) quic_v2: bool,
    /// Test packets on paths 0 and 1 after a QUIC-TLS handshake.
    pub(crate) quic_multipath: bool,
    /// Offer QUIC Extended Key Update and exercise it if negotiated.
    pub(crate) extended_key_update: bool,
    /// A KeyUpdate before this side's application data (`--key-update`).
    pub(crate) key_update: bool,
    pub(crate) external_psk_file: Option<String>,
    pub(crate) external_psk_identity: Option<String>,
    /// Authentication and relay identity for the DTLS ECH split test tools.
    pub(crate) tunnel_server_name: Option<String>,
    pub(crate) tunnel_psk_file: Option<String>,
    pub(crate) tunnel_psk_identity: Option<String>,
    pub(crate) tunnel_cert: Option<String>,
    pub(crate) tunnel_key: Option<String>,
    pub(crate) tunnel_ca: Option<String>,
    pub(crate) tunnel_client_ca: Option<String>,
    /// The key is used only through the RFC 9258 importer with this
    /// context (`--external-psk-import-context`).
    pub(crate) external_psk_import_context: Option<String>,
    /// The external PSK authenticates alone (RFC 9846 §2.2), without the
    /// RFC 9973 certificate this peer otherwise requires with one
    /// (`--external-psk-plain`).
    pub(crate) external_psk_plain: bool,
    pub(crate) tls12_psk_file: Option<String>,
    pub(crate) tls12_psk_identity: Option<String>,
    pub(crate) zstd_cert_compression: bool,
    pub(crate) key_log: bool,
    /// RFC 6961 on either side (`--status-request-v2`).
    pub(crate) status_request_v2: bool,
    /// Server: DER OCSP responses for the chain, in chain order
    /// (`--ocsp-staple`, repeatable).
    pub(crate) ocsp_staples: Vec<String>,
    /// Client: a revocation policy covering the whole chain
    /// (`--revocation-full-chain`).
    pub(crate) revocation_full_chain: bool,
    /// SRP (RFC 5054) user name and password (`--srp-user`,
    /// `--srp-password`): a client's credentials, or a server's one user.
    pub(crate) srp_user: Option<String>,
    pub(crate) pwd_user: Option<String>,
    pub(crate) pwd_password: Option<String>,
    pub(crate) pwd_salt: Option<String>,
    pub(crate) pwd_protect_key: Option<String>,
    pub(crate) pwd_protect_peer: Option<String>,
    pub(crate) srp_password: Option<String>,
    /// The group of a server's SRP verifier (`--srp-group`, default 2048).
    pub(crate) srp_group: Option<Group>,
    /// RFC 6520 heartbeats on a blocking TLS connection (`--heartbeat`).
    pub(crate) heartbeat: bool,
    /// RFC 6066 §6 identifiers a client lists (`--trusted-ca-key`).
    pub(crate) trusted_ca_keys: Vec<String>,
    /// Chains a server registers under their root (`--trusted-ca-chain`):
    /// (CA, chain, key).
    pub(crate) trusted_ca_chains: Vec<(String, String, String)>,
    /// RFC 4681: a client's `UPN,DOMAIN` hint (`--user-mapping-hint`) and
    /// a server's switch (`--accept-user-mapping`).
    pub(crate) user_mapping_hint: Option<String>,
    pub(crate) accept_user_mapping: bool,
    /// RFC 5878 entries to send (`--authz-provide FORMAT:VALUE`) and
    /// formats to take (`--authz-accept FORMAT`); see `supplemental.rs`.
    pub(crate) authz_provide: Vec<String>,
    pub(crate) authz_accept: Vec<String>,
    /// RFC 6091: own certificate and key (`--openpgp-cert`,
    /// `--openpgp-key`), the trusted peer certificate (`--openpgp-peer`)
    /// and `openpgp-cert --user-id`; see `openpgp.rs`.
    pub(crate) openpgp_cert: Option<String>,
    pub(crate) openpgp_key: Option<String>,
    pub(crate) openpgp_peer: Option<String>,
    pub(crate) openpgp_user_id: Option<String>,
    /// A test fixture's version 4 OpenPGP creation time, in Unix seconds.
    pub(crate) openpgp_created_at: Option<u64>,
    pub(crate) openpgp_send_fingerprint: bool,
    /// Test-only TLS 1.2 policy transition from mixed certificate types to
    /// OpenPGP-only on the second client connection.
    pub(crate) openpgp_only_after_first: bool,
    /// Test-only control: use disabled session resumption after the first
    /// connection in `--openpgp-only-after-first` mode.
    pub(crate) disable_resumption_after_first: bool,
    /// RFC 9261 exported authenticators (`--ea MODE`, `--ea-cert`,
    /// `--ea-key`, `--ea-scheme`, `--ea-empty-context`); see
    /// `exported_auth.rs`.
    pub(crate) ea: Option<String>,
    pub(crate) ea_empty_context: bool,
    pub(crate) ea_cert: Option<String>,
    pub(crate) ea_key: Option<String>,
    pub(crate) ea_schemes: Vec<browntls::SignatureScheme>,
    /// RFC 8844 values; see `external_binding.rs`.
    pub(crate) external_binding: external_binding::BindingOptions,
    /// RFC 7924: a client's memory cache (`--cached-info-store`) and its
    /// first Certificate message (`--cached-info-seed`), a server's types
    /// (`--cached-info`); see `cached_info.rs`.
    pub(crate) cached_info_store: bool,
    pub(crate) cached_info_seed: Option<String>,
    pub(crate) cached_info: Option<String>,
    /// RFC 6066 §5: a client's URLs (`--certificate-url`,
    /// `--certificate-url-pkipath`) and a server's switch
    /// (`--accept-certificate-url`); see `certificate_url.rs`.
    pub(crate) certificate_urls: Vec<String>,
    pub(crate) certificate_url_pkipath: Option<String>,
    pub(crate) accept_certificate_url: bool,
    /// RFC 9162: a client's logs and requirements (`--ct-log`,
    /// `--ct-min-scts`, `--ct-require-inclusion`) and a server's list
    /// (`--transparency-info`); see `transparency.rs`.
    pub(crate) ct_logs: Vec<String>,
    pub(crate) ct_min_scts: Option<usize>,
    pub(crate) ct_require_inclusion: bool,
    pub(crate) transparency_info: Option<String>,
    /// RFC 9963: each side's opt-in to the legacy RSASSA-PKCS1-v1_5
    /// client schemes (`--rsa-pkcs1-legacy`); see `rsa_pkcs1_legacy.rs`.
    pub(crate) rsa_pkcs1_legacy: bool,
}

impl Options {
    pub(crate) fn parse(args: &[String], command: &str) -> Result<Self> {
        let mut o = Self {
            accept: 1,
            connections: 1,
            wait: Duration::from_secs(30),
            ..Self::default()
        };
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            if flag == "--allow-mac-then-encrypt" {
                o.allow_mac_then_encrypt = true;
                continue;
            }
            let switch = match flag.as_str() {
                "--grease" => Some(&mut o.grease),
                "--delegated-credentials" => Some(&mut o.delegated_credentials),
                "--ech-backend" => Some(&mut o.ech_backend),
                "--ech-grease" => Some(&mut o.ech_grease),
                "--ech-random-config-id" => Some(&mut o.ech_random_config_id),
                "--ech-retry" => Some(&mut o.ech_retry),
                "--ech-pem" if command == "ech-keygen" => Some(&mut o.ech_keygen_pem),
                "--ech-trial-decryption" => Some(&mut o.ech_trial_decryption),
                "--ech-public-name-check" => Some(&mut o.ech_public_name_check),
                "--async" => Some(&mut o.async_io),
                "--unbuffered" => Some(&mut o.unbuffered_io),
                "--split" if command == "server" => Some(&mut o.split_io),
                "--dtls-cid" => Some(&mut o.dtls_cid),
                "--post-handshake-auth" if command.starts_with("dtls-") => {
                    Some(&mut o.post_handshake_auth)
                }
                "--early-data"
                    if command.starts_with("dtls-")
                        || command.starts_with("quic-")
                        || command == "server" =>
                {
                    Some(&mut o.early_data)
                }
                "--key-update"
                    if matches!(command, "client" | "server") || command.starts_with("dtls-") =>
                {
                    Some(&mut o.key_update)
                }
                "--quic-v2" if matches!(command, "quic-client" | "quic-server") => {
                    Some(&mut o.quic_v2)
                }
                "--quic-multipath" if matches!(command, "quic-client" | "quic-server") => {
                    Some(&mut o.quic_multipath)
                }
                "--extended-key-update" if matches!(command, "quic-client" | "quic-server") => {
                    Some(&mut o.extended_key_update)
                }
                "--refuse-early-data" if command == "quic-server" => Some(&mut o.refuse_early_data),
                "--heartbeat" if matches!(command, "client" | "server") => Some(&mut o.heartbeat),
                "--ea-empty-context" if matches!(command, "client" | "server") => {
                    Some(&mut o.ea_empty_context)
                }
                "--zstd-cert-compression" => Some(&mut o.zstd_cert_compression),
                "--key-log" => Some(&mut o.key_log),
                "--status-request-v2" => Some(&mut o.status_request_v2),
                "--revocation-full-chain" => Some(&mut o.revocation_full_chain),
                "--accept-user-mapping" if command == "server" => Some(&mut o.accept_user_mapping),
                "--external-psk-plain" if matches!(command, "client" | "server") => {
                    Some(&mut o.external_psk_plain)
                }
                "--openpgp-send-fingerprint" if matches!(command, "client" | "server") => {
                    Some(&mut o.openpgp_send_fingerprint)
                }
                "--openpgp-only-after-first" if command == "client" => {
                    Some(&mut o.openpgp_only_after_first)
                }
                "--disable-resumption-after-first" if command == "client" => {
                    Some(&mut o.disable_resumption_after_first)
                }
                "--external-binding-required" if matches!(command, "client" | "server") => {
                    Some(&mut o.external_binding.required)
                }
                "--cached-info-store" if command == "client" => Some(&mut o.cached_info_store),
                "--accept-certificate-url" if command == "server" => {
                    Some(&mut o.accept_certificate_url)
                }
                "--ct-require-inclusion" if command == "client" => {
                    Some(&mut o.ct_require_inclusion)
                }
                "--rsa-pkcs1-legacy" if matches!(command, "client" | "server") => {
                    Some(&mut o.rsa_pkcs1_legacy)
                }
                _ => None,
            };
            if let Some(switch) = switch {
                *switch = true;
                continue;
            }
            let value = it
                .next()
                .ok_or_else(|| format!("{flag} needs a value"))?
                .clone();
            match flag.as_str() {
                "--listen" => o.listen = Some(value),
                "--connect" => o.connect = Some(value),
                "--server-name" => o.server_name = Some(value),
                "--alpn" => o.alpn.push(value),
                "--reference-id" => o.reference_ids.push(value),
                "--ca" => o.ca = Some(value),
                "--client-ca" => o.client_ca = Some(value),
                "--cert" => o.cert = Some(value),
                "--key" => o.key = Some(value),
                "--external-psk-file" => o.external_psk_file = Some(value),
                "--external-psk-identity" => o.external_psk_identity = Some(value),
                "--external-psk-import-context" => o.external_psk_import_context = Some(value),
                "--ocsp-staple" => o.ocsp_staples.push(value),
                "--tls12-psk-file" => o.tls12_psk_file = Some(value),
                "--tls12-psk-identity" => o.tls12_psk_identity = Some(value),
                "--message" => o.message = Some(value),
                "--dtls-rebind" => {
                    if !matches!(value.as_str(), "basic" | "enhanced") {
                        return Err(format!("unknown DTLS rebind mode {value:?}"));
                    }
                    o.dtls_rebind = Some(value);
                }
                "--expect-reply" => o.expect_reply = Some(value),
                "--accept" => o.accept = parse_count(flag, &value)?,
                "--connections" => o.connections = parse_count(flag, &value)?,
                "--dtls12-resumption" => o.dtls12_resumption = Some(value),
                "--srtp" if command.starts_with("dtls-") => o.srtp = Some(value),
                "--wait" => o.wait = Duration::from_secs(parse_count(flag, &value)? as u64),
                "--tls" => o.versions.push(match value.as_str() {
                    "1.2" => &version::TLS12,
                    "1.3" => &version::TLS13,
                    _ => return Err(format!("unknown TLS version {value:?}")),
                }),
                "--suite" => o.suites.push(
                    *native::ALL_CIPHER_SUITES
                        .iter()
                        .chain(native::cipher_suite::ALL_SRP_CIPHER_SUITES)
                        .chain(native::cipher_suite::ALL_PWD_CIPHER_SUITES)
                        .chain(native::TLS12_PSK_CIPHER_SUITES)
                        .find(|s| format!("{:?}", s.suite()) == value)
                        .ok_or_else(|| format!("unknown cipher suite {value:?}"))?,
                ),
                "--group" => o.groups.push(
                    *native::ALL_KX_GROUPS
                        .iter()
                        .find(|g| format!("{:?}", g.name()) == value)
                        .ok_or_else(|| format!("unknown key exchange group {value:?}"))?,
                ),
                "--record-size-limit" => {
                    o.record_size_limit = Some(match value.as_str() {
                        "none" => None,
                        n => Some(n.parse().map_err(|_| format!("{flag}: {value:?}"))?),
                    });
                }
                "--ticket-request" => {
                    let (new, resumption) = value
                        .split_once(',')
                        .ok_or_else(|| format!("{flag} needs NEW,RESUMPTION"))?;
                    let count = |v: &str| v.parse::<u8>().map_err(|_| format!("{flag}: {value:?}"));
                    o.ticket_request = Some(TicketRequest {
                        new_session_count: count(new)?,
                        resumption_count: count(resumption)?,
                    });
                }
                "--padding" => {
                    o.padding = Some(value.parse().map_err(|_| format!("{flag}: {value:?}"))?);
                }
                "--sni-cert" => {
                    let mut parts = value.splitn(3, ',');
                    match (parts.next(), parts.next(), parts.next()) {
                        (Some(name), Some(cert), Some(key)) => {
                            o.sni_certs.push((name.into(), cert.into(), key.into()));
                        }
                        _ => return Err(format!("{flag} needs NAME,CERT,KEY")),
                    }
                }
                "--trusted-ca-key" if command == "client" => o.trusted_ca_keys.push(value),
                "--trusted-ca-chain" if command == "server" => {
                    let mut parts = value.splitn(3, ',');
                    match (parts.next(), parts.next(), parts.next()) {
                        (Some(ca), Some(cert), Some(key)) => {
                            o.trusted_ca_chains
                                .push((ca.into(), cert.into(), key.into()));
                        }
                        _ => return Err(format!("{flag} needs CA,CERT,KEY")),
                    }
                }
                "--user-mapping-hint" if command == "client" => o.user_mapping_hint = Some(value),
                "--authz-provide" if matches!(command, "client" | "server") => {
                    o.authz_provide.push(value);
                }
                "--authz-accept" if matches!(command, "client" | "server") => {
                    o.authz_accept.push(value);
                }
                "--openpgp-cert" if matches!(command, "client" | "server") => {
                    o.openpgp_cert = Some(value);
                }
                "--openpgp-key" if matches!(command, "client" | "server") => {
                    o.openpgp_key = Some(value);
                }
                "--openpgp-peer" if matches!(command, "client" | "server") => {
                    o.openpgp_peer = Some(value);
                }
                "--user-id" if command == "openpgp-cert" => o.openpgp_user_id = Some(value),
                "--openpgp-created-at" if command == "openpgp-cert" => {
                    o.openpgp_created_at = Some(
                        value
                            .parse()
                            .map_err(|_| format!("invalid --openpgp-created-at {value:?}"))?,
                    );
                }
                "--ea" if matches!(command, "client" | "server") => o.ea = Some(value),
                "--ea-cert" if matches!(command, "client" | "server") => o.ea_cert = Some(value),
                "--ea-key" if matches!(command, "client" | "server") => o.ea_key = Some(value),
                "--ea-scheme" if matches!(command, "client" | "server") => {
                    o.ea_schemes
                        .push(crate::exported_auth::parse_scheme(&value)?);
                }
                "--external-id-hash" => o.external_binding.id_hash = Some(value),
                "--external-session-id" => o.external_binding.session_id = Some(value),
                "--peer-external-id-hash" => o.external_binding.peer_id_hash = Some(value),
                "--peer-external-session-id" => {
                    o.external_binding.peer_session_id = Some(value);
                }
                "--cached-info-seed" if command == "client" => o.cached_info_seed = Some(value),
                "--cached-info" if command == "server" => o.cached_info = Some(value),
                "--certificate-url" if command == "client" => o.certificate_urls.push(value),
                "--certificate-url-pkipath" if command == "client" => {
                    o.certificate_url_pkipath = Some(value);
                }
                "--ct-log" if command == "client" => o.ct_logs.push(value),
                "--ct-min-scts" if command == "client" => {
                    o.ct_min_scts = Some(parse_count(flag, &value)?);
                }
                "--transparency-info" if command == "server" => o.transparency_info = Some(value),
                "--srp-user" => o.srp_user = Some(value),
                "--pwd-user" => o.pwd_user = Some(value),
                "--pwd-password" => o.pwd_password = Some(value),
                "--pwd-salt" if command == "server" => o.pwd_salt = Some(value),
                "--pwd-protect-key" if command == "server" => o.pwd_protect_key = Some(value),
                "--pwd-protect-peer" if command == "client" => o.pwd_protect_peer = Some(value),
                "--srp-password" => o.srp_password = Some(value),
                "--srp-group" => {
                    o.srp_group = Some(
                        *Group::ALL
                            .iter()
                            .find(|g| g.prime_bits().to_string() == value)
                            .ok_or_else(|| format!("unknown SRP group {value:?}"))?,
                    );
                }
                "--out" => o.out = Some(value),
                "--public-name" => o.public_name = Some(value),
                "--config-id" => {
                    o.config_id = value.parse().map_err(|_| format!("{flag}: {value:?}"))?;
                }
                "--ech-config" => o.ech_config = Some(value),
                "--ech-key" => o.ech_key = Some(value),
                "--ech-config-list" => o.ech_config_list = Some(value),
                "--ech-pem" => o.ech_pems.push(value),
                "--ech-retry-pem" => o.ech_retry_pems.push(value),
                "--ech-kem" => o.ech_kem = Some(ech_options::parse_kem(&value)?),
                "--backend" => {
                    let (name, addr) = value
                        .split_once('=')
                        .ok_or_else(|| format!("{flag} needs NAME=HOST:PORT"))?;
                    o.backends.push((name.into(), addr.into()));
                }
                "--tunnel-server-name" if command.starts_with("dtls-") => {
                    o.tunnel_server_name = Some(value);
                }
                "--dtls-cid-routing-key"
                    if matches!(command, "dtls-server" | "dtls-client-facing") =>
                {
                    o.dtls_cid_routing_key = Some(value);
                }
                "--tunnel-psk-file" if command.starts_with("dtls-") => {
                    o.tunnel_psk_file = Some(value);
                }
                "--tunnel-psk-identity" if command.starts_with("dtls-") => {
                    o.tunnel_psk_identity = Some(value);
                }
                "--tunnel-cert" if command.starts_with("dtls-") => {
                    o.tunnel_cert = Some(value);
                }
                "--tunnel-key" if command.starts_with("dtls-") => {
                    o.tunnel_key = Some(value);
                }
                "--tunnel-ca" if command == "dtls-client-facing" => {
                    o.tunnel_ca = Some(value);
                }
                "--tunnel-client-ca" if command == "dtls-backend-relay" => {
                    o.tunnel_client_ca = Some(value);
                }
                _ => return Err(format!("unknown option {flag}")),
            }
        }
        o.validate_ech_options(command)?;
        if matches!(command, "dtls-client-facing" | "dtls-backend-relay") {
            crate::dtls_split::validate_options(&o, command)?;
        }
        crate::exported_auth::check(&o, command)?;
        crate::rsa_pkcs1_legacy::check(&o, command)?;
        if o.openpgp_only_after_first {
            if command != "client" {
                return Err("--openpgp-only-after-first is client-only".into());
            }
            if o.openpgp_peer.is_none() {
                return Err("--openpgp-only-after-first needs --openpgp-peer".into());
            }
            if o.versions.len() != 1 || o.versions[0].version != version::TLS12.version {
                return Err("--openpgp-only-after-first needs --tls 1.2 only".into());
            }
            if o.connections != 2 {
                return Err("--openpgp-only-after-first needs --connections 2".into());
            }
        } else if o.disable_resumption_after_first {
            return Err("--disable-resumption-after-first needs --openpgp-only-after-first".into());
        }
        if o.zstd_cert_compression && !cfg!(feature = "zstd") {
            return Err("--zstd-cert-compression requires a build with the zstd feature".into());
        }
        if o.quic_multipath && o.early_data {
            return Err("multipath test fixtures exclude 0-RTT".into());
        }
        Ok(o)
    }

    /// The native provider restricted to the requested suites and groups.
    /// Its defaults include TLS 1.3 authentication with ML-DSA keys.
    ///
    /// The library defaults are TLS 1.3 suites and X25519MLKEM768 alone. A
    /// run that enables TLS 1.2 (`--tls 1.2`) opts in as an application
    /// would: every certificate suite ([`native::ALL_CIPHER_SUITES`]) unless
    /// `--suite` names some, and [`native::COMPAT_KX_GROUPS`] unless
    /// `--group` names some.
    pub(crate) fn provider(&self) -> Arc<CryptoProvider> {
        let mut provider = native::default_provider();
        if self
            .versions
            .iter()
            .any(|v| v.version == version::TLS12.version)
        {
            provider.cipher_suites = native::ALL_CIPHER_SUITES.to_vec();
            provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
        }
        if !self.suites.is_empty() {
            provider.cipher_suites.clone_from(&self.suites);
        } else if self.tls12_psk_file.is_some() {
            provider
                .cipher_suites
                .extend(native::TLS12_PSK_CIPHER_SUITES);
        }
        if !self.groups.is_empty() {
            provider.kx_groups.clone_from(&self.groups);
        }
        Arc::new(provider)
    }

    pub(crate) fn versions(&self) -> &[&'static SupportedProtocolVersion] {
        if self.versions.is_empty() {
            browntls::DEFAULT_VERSIONS
        } else {
            &self.versions
        }
    }

    pub(crate) fn dtls_versions(&self) -> browntls::dtls::Versions {
        use browntls::dtls::Versions;

        let tls12 = self
            .versions
            .iter()
            .any(|v| v.version == version::TLS12.version);
        let tls13 = self
            .versions
            .iter()
            .any(|v| v.version == version::TLS13.version);
        match (tls12, tls13) {
            (true, true) => Versions::V1_2And1_3,
            (true, false) => Versions::V1_2,
            _ => Versions::V1_3,
        }
    }

    pub(crate) fn chain(
        &self,
    ) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>> {
        match (&self.cert, &self.key) {
            (Some(cert), Some(key)) => {
                let chain = certs(cert)?;
                let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e:?}"))?;
                Ok(Some((chain, key)))
            }
            (None, None) => Ok(None),
            _ => Err("--cert and --key go together".into()),
        }
    }

    /// The server credential with the `--ocsp-staple` responses and the
    /// `--transparency-info` list.
    pub(crate) fn stapled_key(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        provider: &CryptoProvider,
    ) -> Result<Arc<CertifiedKey>> {
        let mut certified =
            CertifiedKey::from_der(chain, key, provider).map_err(|e| e.to_string())?;
        for (index, path) in self.ocsp_staples.iter().enumerate() {
            certified
                .set_ocsp_for(index, Some(read_file(path)?))
                .map_err(|e| format!("{path}: {e}"))?;
        }
        transparency::set_list(self, &mut certified)?;
        Ok(Arc::new(certified))
    }

    /// The client's verifier for all requested WebPKI policies.
    pub(crate) fn webpki_verifier(&self, ca: &str) -> Result<Arc<WebPkiServerVerifier>> {
        let mut builder = WebPkiServerVerifier::builder_with_provider(roots(ca)?, self.provider());
        if self.revocation_full_chain {
            let policy = RevocationPolicy::new(RevocationDigests::native()).check_full_chain();
            builder = builder.with_revocation_policy(policy);
        }
        if transparency::enabled(self) {
            builder = builder.with_certificate_transparency(transparency::requirements(self)?);
        }
        builder.build().map_err(|e| e.to_string())
    }

    /// Loads the per-run PSK from a file. Its bytes are never accepted on the
    /// command line or included in peer output.
    pub(crate) fn external_psk(&self) -> Result<Option<Arc<ExternalPsk>>> {
        let psk = match (&self.external_psk_file, &self.external_psk_identity) {
            (Some(path), Some(identity)) => ExternalPsk::new(
                identity.as_bytes().to_vec(),
                read_file(path)?,
                HashAlgorithm::SHA256,
            )
            .map_err(|error| error.to_string())?,
            (None, None)
                if self.external_psk_import_context.is_none() && !self.external_psk_plain =>
            {
                return Ok(None);
            }
            _ => {
                return Err(
                    "--external-psk-file and --external-psk-identity go together, \
                            and --external-psk-import-context and --external-psk-plain need both"
                        .into(),
                );
            }
        };
        let psk = match &self.external_psk_import_context {
            Some(context) => psk
                .imported(context.as_bytes().to_vec())
                .map_err(|error| error.to_string())?,
            None => psk,
        };
        Ok(Some(Arc::new(psk)))
    }
}

impl Options {
    /// A client's SRP credentials.
    pub(crate) fn srp_credentials(&self) -> Result<Option<SrpCredentials>> {
        match (&self.srp_user, &self.srp_password) {
            (Some(user), Some(password)) => SrpCredentials::new(user, password)
                .map(Some)
                .map_err(|e| e.to_string()),
            (None, None) => Ok(None),
            _ => Err("--srp-user and --srp-password go together".into()),
        }
    }

    /// A server's SRP configuration: one user, whose verifier is computed
    /// now with a fresh salt; other names are refused with
    /// `unknown_psk_identity`, so that a failure says which it was.
    pub(crate) fn srp_server(&self) -> Result<Option<SrpServerConfig>> {
        let Some(creds) = self.srp_credentials()? else {
            return Ok(None);
        };
        let group = self.srp_group.unwrap_or(Group::Srp2048);
        let password = self.srp_password.as_deref().unwrap_or_default();
        let verifier =
            SrpVerifier::generate(group, creds.username(), password).map_err(|e| e.to_string())?;
        let store = OneUser(creds.username().to_owned(), verifier);
        SrpServerConfig::new(Arc::new(store))
            .map(|config| Some(config.with_unknown_users(UnknownUsers::Reject)))
            .map_err(|e| e.to_string())
    }
}

/// A verifier store with one user.
#[derive(Debug)]
struct OneUser(String, SrpVerifier);

impl SrpVerifierStore for OneUser {
    fn lookup(&self, username: &str) -> Option<SrpVerifier> {
        (username == self.0).then(|| self.1.clone())
    }
}

fn parse_count(flag: &str, value: &str) -> Result<usize> {
    match value.parse::<usize>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(format!("{flag} needs a positive integer, not {value:?}")),
    }
}

pub(crate) fn required<'a>(value: Option<&'a String>, flag: &str) -> Result<&'a str> {
    value
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} is required"))
}

/// Every certificate in a PEM file.
pub(crate) fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{path}: {e:?}"))?;
    if certs.is_empty() {
        return Err(format!("{path}: no certificate"));
    }
    Ok(certs)
}

pub(crate) fn roots(path: &str) -> Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    for cert in certs(path)? {
        roots.add(cert).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(Arc::new(roots))
}

pub(crate) fn read_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}
