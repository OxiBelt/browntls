//! Caller-driven HTTPS and SVCB service binding (RFC 9460).
//!
//! DNS records describe where to connect. The application's original TLS
//! identity determines which peer to authenticate.
mod wire;

pub use wire::{DnsWireName, Record, SvcParam, WireError};

mod connect;
mod resolution;

pub use resolution::{
    Alpn, ConnectionPlan, DnsEch, Endpoint, EndpointKind, Lookup, Policy, PreparedAttempt,
    Progress, Query, RecordType, Resolution, ResolutionError, Scheme, Transport,
};
