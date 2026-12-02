use alloc::format;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use browntls_pki::DnsName;

use super::{DnsWireName, Record, SvcParam, WireError};
use crate::crypto::SecureRandom;
use crate::crypto::hpke::Hpke;
use crate::ech::{EchConfig, EchMode};
use crate::sync::Arc;
use crate::{ClientConfig, ServiceIdentity};

/// The DNS record type for a service binding lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum RecordType {
    /// A scheme with an explicit SVCB protocol mapping.
    Svcb = 64,
    /// An HTTPS origin.
    Https = 65,
}

/// The transport used for a connection attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transport {
    /// TLS over a byte stream, typically TCP.
    Tls,
    /// QUIC version and transport parameters are supplied at connection time.
    Quic,
    /// DTLS over datagrams.
    Dtls,
}

/// One application-supported ALPN and the transport it uses.
#[derive(Clone, Copy, Debug)]
pub struct Alpn<'a> {
    /// The protocol identifier as sent in TLS.
    pub id: &'a [u8],
    /// The transport on which the application supports it.
    pub transport: Transport,
}

/// A generic SVCB scheme mapping supplied by the application.
#[derive(Clone, Copy, Debug)]
pub struct Scheme<'a> {
    /// The scheme's mappings from application protocol IDs to transports.
    pub protocols: &'a [Alpn<'a>],
    /// The scheme's default ALPN identifiers.
    pub defaults: &'a [&'a [u8]],
    /// Keys that the scheme treats as mandatory whenever present.
    pub mandatory_keys: &'a [u16],
}

/// Selection of ECH from DNS for this origin.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub enum DnsEch<'a> {
    /// Preserve the existing client setting and leave optional DNS ECH unused.
    #[default]
    Disabled,
    /// Use DNS ECH when there is no configured ECH. An existing real
    /// configuration is eligible when the record advertises the identical
    /// encoded configuration. Conflicting advertised ECH is refused.
    PreserveConfigured(&'a [&'static dyn Hpke]),
    /// Prefer a usable advertised ECH configuration over a configured one.
    /// A record without ECH still uses the configured setting.
    OverrideConfigured(&'a [&'static dyn Hpke]),
}

impl DnsEch<'_> {
    fn enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// Origin-specific DNS service discovery policy.
///
/// The destination check runs on every proposed target, port, and transport.
/// The application must also enforce its IP policy on the address it dials.
///
/// [`Policy::new`] fails closed: without `allow_fallback` a plan holds only
/// discovered alternatives. RFC 9460 §3 requires HTTPS clients to be
/// "SVCB-optional", and §3.1 requires fallback after the alias hop limit
/// (loops are treated alike), so a conforming HTTPS client sets
/// `allow_fallback`.
pub struct Policy<'a> {
    /// Allow RFC 9460 fallback when eligible (SVCB-optional, §3). Off by
    /// default, which requires discovery (SVCB-reliant). Conforming HTTPS
    /// clients turn it on.
    pub allow_fallback: bool,
    /// Expose address hints for the application to consider after applying its
    /// IP policy. Prefer available A/AAAA results.
    pub use_address_hints: bool,
    /// How DNS-provided ECH interacts with the origin's existing configuration.
    pub ech: DnsEch<'a>,
    /// Required authorization for proposed dial targets.
    pub allow_destination: &'a dyn Fn(DnsWireName<'_>, u16, Transport) -> bool,
}

impl fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("allow_fallback", &self.allow_fallback)
            .field("use_address_hints", &self.use_address_hints)
            .field("ech", &self.ech)
            .finish_non_exhaustive()
    }
}

impl<'a> Policy<'a> {
    /// Require service discovery and use the supplied destination policy.
    ///
    /// The result is SVCB-reliant (`allow_fallback` is false), which RFC 9460
    /// §3 does not permit for HTTPS: set `allow_fallback` for HTTPS origins.
    pub fn new(allow_destination: &'a dyn Fn(DnsWireName<'_>, u16, Transport) -> bool) -> Self {
        Self {
            allow_fallback: false,
            use_address_hints: false,
            ech: DnsEch::Disabled,
            allow_destination,
        }
    }
}

/// The outstanding DNS question, independent of the authenticated TLS origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query<'a> {
    /// Absolute DNS owner name to query.
    pub name: DnsWireName<'a>,
    /// Record type that must be preserved across AliasMode lookups.
    pub record_type: RecordType,
}

/// The application's outcome for a DNS question.
///
/// Only supply complete answers and negative results accepted under the
/// application's DNS policy. This type makes no assertion about DNSSEC.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Lookup<'a> {
    /// A caller-approved complete RRset, after normal CNAME traversal.
    Answer {
        /// Canonical owner of the RRset, including wildcard synthesis.
        owner: DnsWireName<'a>,
        /// Wire RDATA fields from the same owner, class, and record type.
        records: &'a [&'a [u8]],
    },
    /// Caller-approved NODATA or NXDOMAIN.
    NoData {
        /// Final DNS name after normal CNAME traversal.
        owner: DnsWireName<'a>,
    },
    /// Failure of a lookup whose transport and answers were unprotected.
    UnprotectedFailure,
    /// Authentication failure, or failure of a protected lookup. Fatal.
    ProtectedFailure,
}

/// What resolution requires next.
#[derive(Debug)]
pub enum Progress {
    /// Call `Resolution::query` and perform the next DNS lookup.
    LookupAlias,
    /// Process the resulting plan under the application's dial policy.
    Complete(ConnectionPlan),
}

/// A service binding resolution or policy failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolutionError {
    /// An invalid origin, query, protocol mapping, or TLS configuration.
    Configuration,
    /// The answer does not correspond to the outstanding query.
    QueryMismatch,
    /// Resolution has already returned an outcome.
    Finished,
    /// An input limit was exceeded.
    InputLimit,
    /// A protected DNS lookup failed.
    ProtectedLookup,
    /// The RRset contained a malformed record.
    Malformed(WireError),
    /// AliasMode reported that service was unavailable.
    Unavailable,
    /// An alias loop or the alias hop limit prevented resolution.
    AliasLimit,
    /// No alternative or fallback attempt was permitted.
    NoEndpoint,
    /// Available service bindings require ECH and no attempt is usable.
    EchRequired,
    /// Random ordering could not be obtained from the configured provider.
    Random,
}

impl fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => write!(f, "malformed service binding RRset: {error}"),
            _ => write!(f, "HTTPS/SVCB resolution: {self:?}"),
        }
    }
}

impl core::error::Error for ResolutionError {}

/// How a destination was obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointKind {
    /// A compatible ServiceMode record.
    Service {
        /// The DNS priority of the selected record.
        priority: u16,
    },
    /// Address lookup of the final name following AliasMode.
    AliasAddress,
    /// Connection to the original authority.
    Authority,
}

/// A DNS destination. TLS authentication uses the origin stored in the attempt.
#[derive(Clone, Debug)]
pub struct Endpoint {
    name: Vec<u8>,
    /// Destination port.
    pub port: u16,
    /// Transport to dial.
    pub transport: Transport,
    /// Address hints. Use A/AAAA results when available and authorize the IP.
    pub hints: Vec<IpAddr>,
    /// How this destination was obtained.
    pub kind: EndpointKind,
}

impl Endpoint {
    /// Absolute DNS name to resolve or pass to a name-oriented proxy.
    pub fn name(&self) -> DnsWireName<'_> {
        DnsWireName(&self.name)
    }
}

/// One connection attempt with the caller's original TLS identity.
///
/// Use the dial endpoint and the accompanying TLS configuration together.
/// Discovered attempts are prepared with fresh authentication.
#[derive(Clone, Debug)]
pub struct PreparedAttempt {
    pub(super) endpoint: Endpoint,
    pub(super) origin: DnsName<'static>,
    pub(super) identity: Option<Arc<ServiceIdentity>>,
    pub(super) config: Arc<ClientConfig>,
}

impl PreparedAttempt {
    /// The endpoint to dial. This name is independent of TLS identity.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The application's origin used by TLS.
    pub fn origin(&self) -> &DnsName<'static> {
        &self.origin
    }
}

/// Ordered connection attempts and the reason for any discovery failure.
///
/// Try ServiceMode alternatives in order. Fallback is intended for eligible
/// connectivity failures, never to bypass TLS authentication or ECH errors.
#[derive(Debug)]
pub struct ConnectionPlan {
    /// ServiceMode candidates, in ascending priority with ties shuffled.
    pub alternatives: Vec<PreparedAttempt>,
    /// Eligible AliasMode address attempts, before authority fallback.
    pub alias_addresses: Vec<PreparedAttempt>,
    /// Eligible direct-origin attempts.
    pub authority: Vec<PreparedAttempt>,
    /// The discovery outcome that led to an empty ServiceMode list.
    pub discovery_failure: Option<ResolutionError>,
}

/// A single, caller-driven HTTPS or SVCB resolution.
///
/// Callers own DNS request transport, validation, expiry, CNAME traversal,
/// final A/AAAA lookups, and use of the connection plan.
#[derive(Debug)]
pub struct Resolution<'a> {
    config: Arc<ClientConfig>,
    origin: DnsName<'static>,
    origin_wire: Vec<u8>,
    identity: Option<Arc<ServiceIdentity>>,
    port: u16,
    record_type: RecordType,
    query_name: Vec<u8>,
    visited: Vec<Vec<u8>>,
    alias_hops: usize,
    scheme: Scheme<'a>,
    policy: Policy<'a>,
    finished: bool,
}

const HTTP_1_1: &[u8] = b"http/1.1";
const HTTPS_PROTOCOLS: &[Alpn<'_>] = &[
    Alpn {
        id: HTTP_1_1,
        transport: Transport::Tls,
    },
    Alpn {
        id: b"h2",
        transport: Transport::Tls,
    },
    Alpn {
        id: b"h3",
        transport: Transport::Quic,
    },
];
const HTTPS_DEFAULTS: &[&[u8]] = &[HTTP_1_1];
const MAX_RECORDS: usize = 64;
const MAX_RDATA_BYTES: usize = 65536;
const MAX_ALIASES: usize = 8;

impl<'a> Resolution<'a> {
    /// Start HTTPS service binding for a caller-supplied origin.
    ///
    /// The configuration's ALPN list controls the offered HTTP protocols.
    /// An empty list means HTTP/1.1 over TLS without ALPN: such a client
    /// uses ServiceMode records whose ALPN set includes "http/1.1" and its
    /// attempts send no ALPN. HTTPS applies the standard TCP/QUIC mapping
    /// and requires origin SNI.
    pub fn https(
        config: Arc<ClientConfig>,
        origin: DnsName<'static>,
        port: u16,
        identity: Option<ServiceIdentity>,
        policy: Policy<'a>,
    ) -> Result<Self, ResolutionError> {
        if !config.enable_sni {
            return Err(ResolutionError::Configuration);
        }
        let query = if port == 443 {
            origin_wire(&origin)?
        } else {
            text_name(&format!("_{port}._https.{}", origin.as_ref()))?
        };
        Self::start(
            config,
            origin,
            port,
            identity,
            Query {
                name: DnsWireName::from_wire(&query).map_err(|_| ResolutionError::Configuration)?,
                record_type: RecordType::Https,
            },
            Scheme {
                protocols: HTTPS_PROTOCOLS,
                defaults: HTTPS_DEFAULTS,
                mandatory_keys: &[2, 3],
            },
            policy,
        )
    }

    /// Start generic SVCB using the scheme's lookup name and mapping.
    ///
    /// For an HTTPS origin use `Self::https`. The mapping is intersected with
    /// the configuration's ALPN list in the configuration's preference order.
    ///
    /// At most keys 0 to 6 are understood: 4 and 6 only with
    /// `use_address_hints`, 5 only with DNS ECH. A record listing another key
    /// in `mandatory`, or holding a key of the scheme's `mandatory_keys` that
    /// is not understood, is skipped. Values of other keys reach no plan
    /// (`Record::from_rdata` still shows them as `SvcParam::Unknown`).
    #[allow(clippy::too_many_arguments)]
    pub fn svcb(
        config: Arc<ClientConfig>,
        origin: DnsName<'static>,
        port: u16,
        identity: Option<ServiceIdentity>,
        query_name: DnsWireName<'_>,
        scheme: Scheme<'a>,
        policy: Policy<'a>,
    ) -> Result<Self, ResolutionError> {
        Self::start(
            config,
            origin,
            port,
            identity,
            Query {
                name: query_name,
                record_type: RecordType::Svcb,
            },
            scheme,
            policy,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        config: Arc<ClientConfig>,
        origin: DnsName<'static>,
        port: u16,
        identity: Option<ServiceIdentity>,
        query: Query<'_>,
        scheme: Scheme<'a>,
        policy: Policy<'a>,
    ) -> Result<Self, ResolutionError> {
        if port == 0
            || query.name.is_root()
            || scheme.protocols.iter().enumerate().any(|(i, protocol)| {
                protocol.id.is_empty()
                    || protocol.id.len() > 255
                    || scheme.protocols[..i].iter().any(|other| {
                        other.id == protocol.id && other.transport == protocol.transport
                    })
            })
        {
            return Err(ResolutionError::Configuration);
        }
        let origin_wire = origin_wire(&origin)?;
        let query_name = query.name.as_wire().to_vec();
        Ok(Self {
            config,
            origin,
            origin_wire,
            identity: identity.map(Arc::new),
            port,
            record_type: query.record_type,
            query_name,
            visited: Vec::new(),
            alias_hops: 0,
            scheme,
            policy,
            finished: false,
        })
    }

    /// The current DNS question, or `None` after a terminal outcome.
    pub fn query(&self) -> Option<Query<'_>> {
        if self.finished {
            return None;
        }
        Some(Query {
            name: DnsWireName(&self.query_name),
            record_type: self.record_type,
        })
    }

    /// Consume one complete lookup result.
    ///
    /// Copy the query name into the resolver request before calling this
    /// method. A protected lookup failure never supplies fallback attempts.
    pub fn advance(
        &mut self,
        query: Query<'_>,
        lookup: Lookup<'_>,
    ) -> Result<Progress, ResolutionError> {
        match self.query() {
            None => return Err(ResolutionError::Finished),
            Some(expected) if expected != query => {
                self.finished = true;
                return Err(ResolutionError::QueryMismatch);
            }
            Some(_) => {}
        }
        let result = self.consume(lookup);
        self.finished = !matches!(result, Ok(Progress::LookupAlias));
        result
    }

    fn consume(&mut self, lookup: Lookup<'_>) -> Result<Progress, ResolutionError> {
        let (owner, records) = match lookup {
            Lookup::Answer { owner, records } if !records.is_empty() => (owner, records),
            Lookup::Answer { owner, .. } | Lookup::NoData { owner } => {
                return if self.canonical_loops(owner) {
                    self.fallback(ResolutionError::AliasLimit, None)
                } else {
                    self.fallback(ResolutionError::NoEndpoint, Some(owner))
                };
            }
            Lookup::UnprotectedFailure => {
                let name = DnsWireName(&self.query_name);
                return self.fallback(ResolutionError::NoEndpoint, Some(name));
            }
            Lookup::ProtectedFailure => return Err(ResolutionError::ProtectedLookup),
        };
        if owner.is_root() {
            return Err(ResolutionError::QueryMismatch);
        }
        if self.canonical_loops(owner) {
            return self.fallback(ResolutionError::AliasLimit, None);
        }
        if records.len() > MAX_RECORDS
            || records
                .iter()
                .try_fold(0usize, |n, r| n.checked_add(r.len()))
                .is_none_or(|n| n > MAX_RDATA_BYTES)
        {
            return Err(ResolutionError::InputLimit);
        }
        let records = match records
            .iter()
            .map(|r| Record::from_rdata(r))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(records) => records,
            Err(err) => return self.fallback(ResolutionError::Malformed(err), None),
        };
        let aliases: Vec<_> = records
            .iter()
            .filter_map(|record| match record {
                Record::Alias(name) => Some(*name),
                Record::Service { .. } => None,
            })
            .collect();
        if !aliases.is_empty() {
            let index = random_index(self.config.crypto_provider().secure_random, aliases.len())?;
            let target = aliases[index];
            if target.is_root() {
                return self.fallback(ResolutionError::Unavailable, None);
            }
            if self.alias_hops == MAX_ALIASES
                || target == owner
                || target.as_wire().eq_ignore_ascii_case(&self.query_name)
                || self
                    .visited
                    .iter()
                    .any(|old| target.as_wire().eq_ignore_ascii_case(old))
            {
                return self.fallback(ResolutionError::AliasLimit, None);
            }
            self.visited.push(core::mem::replace(
                &mut self.query_name,
                target.as_wire().to_vec(),
            ));
            if !self
                .visited
                .last()
                .is_some_and(|old| owner.as_wire().eq_ignore_ascii_case(old))
            {
                self.visited.push(owner.as_wire().to_vec());
            }
            self.alias_hops += 1;
            return Ok(Progress::LookupAlias);
        }
        self.select(owner, records)
    }

    fn canonical_loops(&self, owner: DnsWireName<'_>) -> bool {
        self.visited
            .iter()
            .any(|old| owner.as_wire().eq_ignore_ascii_case(old))
    }

    fn select(
        &self,
        owner: DnsWireName<'_>,
        mut records: Vec<Record<'_>>,
    ) -> Result<Progress, ResolutionError> {
        let priority = |record: &Record<'_>| match record {
            Record::Service { priority, .. } => *priority,
            Record::Alias(_) => 0,
        };
        records.sort_by_key(priority);
        for same_priority in records.chunk_by_mut(|a, b| priority(a) == priority(b)) {
            for end in (2..=same_priority.len()).rev() {
                let index = random_index(self.config.crypto_provider().secure_random, end)?;
                same_priority.swap(index, end - 1);
            }
        }
        let mut alternatives = Vec::new();
        let mut compatible_ech = [false; 2];
        let mut usable_transport_ech = [false; 2];
        for record in records {
            let Record::Service {
                priority,
                target,
                params,
            } = record
            else {
                continue;
            };
            let fields = ServiceFields::new(&params);
            if !self.compatible(&params, &fields) {
                continue;
            }
            let advertises_ech = usize::from(fields.ech.is_some());
            compatible_ech[advertises_ech] = true;
            let target = if target.is_root() { owner } else { target };
            let port = fields.port.unwrap_or(self.port);
            let transports = self.transports(fields.alpn, fields.no_default);
            if transports.is_empty() {
                continue;
            }

            usable_transport_ech[advertises_ech] = true;

            let Some(ech) = self.ech_mode(fields.ech) else {
                continue;
            };
            for transport in transports {
                if !self.permits_transport(transport, ech.as_ref())
                    || port == 0
                    || !(self.policy.allow_destination)(target, port, transport)
                {
                    continue;
                }
                alternatives.push(self.attempt(
                    Endpoint {
                        name: target.as_wire().to_vec(),
                        port,
                        transport,
                        hints: self.hints(&params),
                        kind: EndpointKind::Service { priority },
                    },
                    ech.clone(),
                ));
            }
        }
        // RFC 9848 requires this for compatible alternatives. Keep the
        // same privacy policy when every otherwise compatible record has
        // ECH but the client has no matching ALPN or usable transport.
        let ech_required = self.policy.ech.enabled()
            && (usable_transport_ech == [false, true]
                || (usable_transport_ech == [false, false] && compatible_ech == [false, true]));
        if ech_required && alternatives.is_empty() {
            return Err(ResolutionError::EchRequired);
        }
        if alternatives.is_empty() {
            return self.fallback(ResolutionError::NoEndpoint, Some(owner));
        }
        let (alias_addresses, authority) = if ech_required {
            (Vec::new(), Vec::new())
        } else {
            self.fallback_attempts(Some(owner))
        };
        Ok(Progress::Complete(ConnectionPlan {
            alternatives,
            alias_addresses,
            authority,
            discovery_failure: None,
        }))
    }

    fn compatible(&self, params: &[SvcParam<'_>], fields: &ServiceFields<'_>) -> bool {
        if fields.no_default && fields.alpn.is_empty() {
            return false;
        }
        let present = |key| params.iter().any(|p| p.key() == key);
        let understood = |key| match key {
            0..=3 => true,
            4 | 6 => self.policy.use_address_hints,
            5 => self.policy.ech.enabled(),
            _ => false,
        };
        fields
            .mandatory
            .iter()
            .all(|key| present(*key) && understood(*key))
            && self
                .scheme
                .mandatory_keys
                .iter()
                .all(|key| !present(*key) || understood(*key))
    }

    /// The application protocols the client supports, in preference order.
    ///
    /// An HTTPS client without configured ALPN speaks HTTP/1.1, the HTTPS
    /// default ALPN ID (RFC 9460 §9), over TLS and sends no ALPN extension.
    /// It supports a record whose ALPN set (§7.1.2) contains "http/1.1",
    /// and its prepared attempts keep offering no ALPN.
    fn client_protocols(&self) -> Vec<&[u8]> {
        if self.config.alpn_protocols.is_empty() && self.record_type == RecordType::Https {
            return alloc::vec![HTTP_1_1];
        }
        self.config
            .alpn_protocols
            .iter()
            .map(Vec::as_slice)
            .collect()
    }

    fn transports(&self, additional: &[&[u8]], no_default: bool) -> Vec<Transport> {
        let mut transports = Vec::new();
        for id in self.client_protocols() {
            if !additional.contains(&id) && (no_default || !self.scheme.defaults.contains(&id)) {
                continue;
            }
            for mapping in self
                .scheme
                .protocols
                .iter()
                .filter(|mapping| mapping.id == id)
            {
                if self.permits_transport(mapping.transport, None)
                    && !transports.contains(&mapping.transport)
                {
                    transports.push(mapping.transport);
                }
            }
        }
        transports
    }

    fn permits_transport(&self, transport: Transport, ech: Option<&EchMode>) -> bool {
        use crate::enums::ProtocolVersion::{TLSv1_2, TLSv1_3};

        match transport {
            Transport::Tls => {
                !matches!(ech, Some(EchMode::Enable(_))) || self.config.supports_version(TLSv1_3)
            }
            Transport::Quic => {
                ech.is_none()
                    && self.config.supports_version(TLSv1_3)
                    && self
                        .config
                        .crypto_provider()
                        .cipher_suites
                        .iter()
                        .any(|cs| cs.usable_for_quic())
            }
            Transport::Dtls => self
                .config
                .crypto_provider()
                .cipher_suites
                .iter()
                .any(|cs| {
                    let version = cs.version().version;
                    cs.usable_for_dtls()
                        && self.config.supports_version(version)
                        && (version == TLSv1_3
                            || (!matches!(ech, Some(EchMode::Enable(_))) && version == TLSv1_2))
                }),
        }
    }

    fn ech_mode(&self, advertised: Option<&[u8]>) -> Option<Option<EchMode>> {
        let configured = &self.config.ech_mode;
        match (self.policy.ech, advertised) {
            (DnsEch::Disabled, _) | (_, None) => Some(configured.clone()),
            (DnsEch::PreserveConfigured(suites), Some(list)) => match configured {
                Some(EchMode::Enable(pinned)) => crate::ech::config::read_config_list(list)
                    .ok()?
                    .iter()
                    .any(|entry| entry.encoded == pinned.encoded)
                    .then(|| configured.clone()),
                Some(EchMode::Grease(_)) => None,
                None => EchConfig::new(list, suites)
                    .ok()
                    .map(|config| Some(config.into())),
            },
            (DnsEch::OverrideConfigured(suites), Some(list)) => EchConfig::new(list, suites)
                .ok()
                .map(|config| Some(config.into())),
        }
    }

    fn hints(&self, params: &[SvcParam<'_>]) -> Vec<IpAddr> {
        let mut hints = Vec::new();
        if self.policy.use_address_hints {
            for param in params {
                match param {
                    SvcParam::Ipv4Hint(addrs) => {
                        hints.extend(addrs.iter().copied().map(IpAddr::V4))
                    }
                    SvcParam::Ipv6Hint(addrs) => {
                        hints.extend(addrs.iter().copied().map(IpAddr::V6))
                    }
                    _ => {}
                }
            }
        }
        hints
    }

    fn attempt(&self, endpoint: Endpoint, ech: Option<EchMode>) -> PreparedAttempt {
        let mut config = (*self.config).clone();
        if endpoint.kind != EndpointKind::Authority {
            config.ech_mode = ech;
            config.resumption = crate::client::Resumption::disabled();
            config.enable_early_data = false;
        }
        config.alpn_protocols.retain(|id| {
            self.scheme
                .protocols
                .iter()
                .any(|protocol| protocol.id == id && protocol.transport == endpoint.transport)
        });
        let config = Arc::new(config);
        PreparedAttempt {
            endpoint,
            origin: self.origin.clone(),
            identity: self.identity.clone(),
            config,
        }
    }

    fn fallback(
        &self,
        reason: ResolutionError,
        alias: Option<DnsWireName<'_>>,
    ) -> Result<Progress, ResolutionError> {
        let (alias_addresses, authority) = self.fallback_attempts(alias);
        if alias_addresses.is_empty() && authority.is_empty() {
            return Err(reason);
        }
        Ok(Progress::Complete(ConnectionPlan {
            alternatives: Vec::new(),
            alias_addresses,
            authority,
            discovery_failure: Some(reason),
        }))
    }

    fn fallback_attempts(
        &self,
        alias: Option<DnsWireName<'_>>,
    ) -> (Vec<PreparedAttempt>, Vec<PreparedAttempt>) {
        if !self.policy.allow_fallback {
            return (Vec::new(), Vec::new());
        }
        let candidate = |name: DnsWireName<'_>, kind| {
            let mut transports = self.transports(&[], false);
            // HTTPS authority fallback is TLS over TCP (RFC 9460 §3), also
            // for a client whose ALPN list has only non-default IDs that
            // run over TLS, such as "h2", which ALPN negotiates with the
            // origin. A client with no such ID (only "h3", say) has no
            // TLS fallback: an attempt without ALPN would mean HTTP/1.1.
            if transports.is_empty()
                && self.record_type == RecordType::Https
                && self.config.alpn_protocols.iter().any(|id| {
                    self.scheme
                        .protocols
                        .iter()
                        .any(|protocol| protocol.id == id && protocol.transport == Transport::Tls)
                })
            {
                transports.push(Transport::Tls);
            }
            transports
                .into_iter()
                .filter(|transport| {
                    self.permits_transport(*transport, self.config.ech_mode.as_ref())
                        && (self.policy.allow_destination)(name, self.port, *transport)
                })
                .map(|transport| {
                    self.attempt(
                        Endpoint {
                            name: name.as_wire().to_vec(),
                            port: self.port,
                            transport,
                            hints: Vec::new(),
                            kind,
                        },
                        self.config.ech_mode.clone(),
                    )
                })
                .collect()
        };
        let origin = DnsWireName(&self.origin_wire);
        let alias_addresses = alias
            .filter(|name| self.alias_hops > 0 && !name.is_root() && *name != origin)
            .map(|name| candidate(name, EndpointKind::AliasAddress))
            .unwrap_or_default();
        (alias_addresses, candidate(origin, EndpointKind::Authority))
    }
}

#[derive(Default)]
struct ServiceFields<'a> {
    mandatory: &'a [u16],
    alpn: &'a [&'a [u8]],
    no_default: bool,
    port: Option<u16>,
    ech: Option<&'a [u8]>,
}

impl<'a> ServiceFields<'a> {
    fn new(params: &'a [SvcParam<'a>]) -> Self {
        let mut fields = Self::default();
        for param in params {
            match param {
                SvcParam::Mandatory(keys) => fields.mandatory = keys,
                SvcParam::Alpn(ids) => fields.alpn = ids,
                SvcParam::NoDefaultAlpn => fields.no_default = true,
                SvcParam::Port(port) => fields.port = Some(*port),
                SvcParam::Ech(list) => fields.ech = Some(list),
                _ => {}
            }
        }
        fields
    }
}

fn origin_wire(origin: &DnsName<'_>) -> Result<Vec<u8>, ResolutionError> {
    text_name(origin.as_ref())
}

fn text_name(name: &str) -> Result<Vec<u8>, ResolutionError> {
    let mut wire = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ResolutionError::Configuration);
        }
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    DnsWireName::from_wire(&wire).map_err(|_| ResolutionError::Configuration)?;
    Ok(wire)
}

fn random_index(rng: &dyn SecureRandom, upper: usize) -> Result<usize, ResolutionError> {
    if upper == 1 {
        return Ok(0);
    }
    // Use rejection sampling so each index has the same probability. Bound
    // the number of draws even if a custom provider returns constant bytes.
    let upper = upper as u16;
    let limit = (256 / upper) * upper;
    for _ in 0..16 {
        let mut byte = [0];
        rng.fill(&mut byte).map_err(|_| ResolutionError::Random)?;
        let value = u16::from(byte[0]);
        if value < limit {
            return Ok(usize::from(value % upper));
        }
    }
    Err(ResolutionError::Random)
}

#[cfg(all(test, feature = "std", any(feature = "native", feature = "rustcrypto")))]
#[path = "resolution_tests.rs"]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests;
