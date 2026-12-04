//! Certificate policies: the policy extensions of RFC 5280 (§4.2.1.4,
//! §4.2.1.5, §4.2.1.11, §4.2.1.14) and the policy processing of path
//! validation (§6.1), with the policy graph of RFC 9618 in place of the
//! policy tree.
//!
//! Every path [`EndEntityCert::verify_for_usage`] accepts has passed policy
//! processing with the inputs of RFC 5280 §6.1.1 (c) and (e) to (g) that
//! [`PolicyOptions`] holds: by default any policy is acceptable and nothing
//! is required or inhibited, so a path fails only where its own
//! certificates require an explicit policy (`requireExplicitPolicy`) and
//! no policy is valid for it, or where an intermediate maps `anyPolicy`.
//! [`EndEntityCert::verify_for_usage_with_policies`] takes other inputs.
//! [`VerifiedPath::policies`] gives the result: the user-constrained policy
//! set of RFC 9618 §5.5.
//!
//! The policy graph of RFC 9618 grows linearly with the certificates'
//! policies and mappings, where the tree of RFC 5280 could grow
//! exponentially (CVE-2023-0464). Policy qualifiers are not kept (RFC 9618
//! §4.2 allows that). Processing runs only on a candidate path whose
//! signatures verified (RFC 9618 §6.1), at most once per verified
//! signature chain, so the signature budget bounds it too.
//!
//! The extensions are decoded and validated when a certificate is parsed:
//! a malformed value, an empty list, a policy listed twice in
//! `certificatePolicies` or an empty `policyConstraints` rejects the
//! certificate. Their values are available on [`Cert`]. A trust anchor's
//! policy extensions are ignored, as RFC 5280 §6.1.1 (d) has no place for
//! them.
//!
//! [`Cert`]: crate::Cert
//! [`EndEntityCert::verify_for_usage`]: crate::EndEntityCert::verify_for_usage
//! [`EndEntityCert::verify_for_usage_with_policies`]: crate::EndEntityCert::verify_for_usage_with_policies
//! [`VerifiedPath::policies`]: crate::VerifiedPath::policies

use alloc::vec::Vec;
use core::fmt;

use crate::der::{self, OidDebug, Reader, tag};
use crate::error::Error;

mod graph;

pub(crate) use graph::{PolicyInfo, process};

/// `anyPolicy` (2.5.29.32.0, RFC 5280 §4.2.1.4), encoded as `OBJECT
/// IDENTIFIER` contents.
pub const ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

/// The policy inputs of path validation (RFC 5280 §6.1.1 (c), (e), (f)
/// and (g)).
///
/// [`PolicyOptions::default`] is what [`verify_for_usage`] uses: any policy
/// is acceptable (`user-initial-policy-set` is `any-policy`), and
/// `initial-explicit-policy`, `initial-policy-mapping-inhibit` and
/// `initial-any-policy-inhibit` are all false.
///
/// [`verify_for_usage`]: crate::EndEntityCert::verify_for_usage
#[derive(Clone, Copy, Debug, Default)]
pub struct PolicyOptions<'a> {
    acceptable: Option<&'a [&'a [u8]]>,
    require_explicit_policy: bool,
    inhibit_policy_mapping: bool,
    inhibit_any_policy: bool,
}

impl<'a> PolicyOptions<'a> {
    /// The defaults: any policy, nothing required or inhibited.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            acceptable: None,
            require_explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
        }
    }

    /// Sets `user-initial-policy-set` (RFC 5280 §6.1.1 (c)): the policies
    /// acceptable to the caller, as encoded `OBJECT IDENTIFIER` contents.
    /// A set that contains [`ANY_POLICY`] means any policy, as the
    /// default does. An empty set accepts no policy: with
    /// [`Self::require_explicit_policy`] no path is valid.
    ///
    /// This alone does not refuse a path: without
    /// [`Self::require_explicit_policy`] (or a requirement in the path's
    /// certificates), a path valid for none of these policies is accepted
    /// with an empty [`PathPolicies`] (RFC 5280 §6.1.5). Require an
    /// explicit policy, or check [`PathPolicies::is_empty`], to insist on
    /// one of them.
    #[must_use]
    pub const fn with_acceptable_policies(mut self, policies: &'a [&'a [u8]]) -> Self {
        self.acceptable = Some(policies);
        self
    }

    /// Sets `initial-explicit-policy` (RFC 5280 §6.1.1 (f)): the path must
    /// be valid for at least one acceptable policy.
    #[must_use]
    pub const fn require_explicit_policy(mut self, require: bool) -> Self {
        self.require_explicit_policy = require;
        self
    }

    /// Sets `initial-policy-mapping-inhibit` (RFC 5280 §6.1.1 (e)): policy
    /// mappings are not followed.
    #[must_use]
    pub const fn inhibit_policy_mapping(mut self, inhibit: bool) -> Self {
        self.inhibit_policy_mapping = inhibit;
        self
    }

    /// Sets `initial-any-policy-inhibit` (RFC 5280 §6.1.1 (g)): `anyPolicy`
    /// in a certificate matches nothing (except in an intermediate
    /// self-issued certificate).
    #[must_use]
    pub const fn inhibit_any_policy(mut self, inhibit: bool) -> Self {
        self.inhibit_any_policy = inhibit;
        self
    }

    /// The acceptable policies, or `None` for any policy.
    fn acceptable(&self) -> Option<&'a [&'a [u8]]> {
        self.acceptable.filter(|set| !set.contains(&ANY_POLICY))
    }
}

/// The policies a verified path is valid for: the user-constrained policy
/// set of RFC 5280 §6.1.5 (g) as RFC 9618 §5.5 computes it, as encoded
/// `OBJECT IDENTIFIER` contents in ascending order of their encodings.
///
/// It contains [`ANY_POLICY`] only when any policy was acceptable and
/// every certificate of the path asserted `anyPolicy`. It is empty when no
/// policy is valid for the path, which path validation accepts unless an
/// explicit policy is required.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PathPolicies {
    oids: Vec<Vec<u8>>,
}

impl PathPolicies {
    /// The policies, in ascending order of their encodings.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.oids.iter().map(Vec::as_slice)
    }

    /// Whether `oid` (encoded contents) is in the set.
    #[must_use]
    pub fn contains(&self, oid: &[u8]) -> bool {
        self.oids.iter().any(|o| o == oid)
    }

    /// Whether no policy is valid for the path.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.oids.is_empty()
    }

    /// The number of policies.
    #[must_use]
    pub fn len(&self) -> usize {
        self.oids.len()
    }
}

impl fmt::Debug for PathPolicies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter().map(OidDebug)).finish()
    }
}

/// The policy identifiers of a `certificatePolicies` extension (RFC 5280
/// §4.2.1.4), in encoding order, as encoded `OBJECT IDENTIFIER` contents.
/// Validated when the certificate was parsed, so iteration cannot fail.
/// Policy qualifiers are skipped.
#[derive(Clone, Copy)]
pub struct CertificatePolicies<'a> {
    reader: Reader<'a>,
}

impl<'a> CertificatePolicies<'a> {
    pub(crate) fn new(contents: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(contents),
        }
    }
}

impl<'a> Iterator for CertificatePolicies<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.reader.at_end() {
            return None;
        }
        self.reader
            .nested(tag::SEQUENCE, |info| {
                let oid = info.oid()?;
                info.optional(tag::SEQUENCE)?;
                Ok(oid)
            })
            .ok()
    }
}

impl fmt::Debug for CertificatePolicies<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.map(OidDebug)).finish()
    }
}

/// The `(issuerDomainPolicy, subjectDomainPolicy)` pairs of a
/// `policyMappings` extension (RFC 5280 §4.2.1.5), in encoding order, as
/// encoded `OBJECT IDENTIFIER` contents. Validated when the certificate
/// was parsed, so iteration cannot fail.
#[derive(Clone, Copy)]
pub struct PolicyMappings<'a> {
    reader: Reader<'a>,
}

impl<'a> PolicyMappings<'a> {
    pub(crate) fn new(contents: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(contents),
        }
    }
}

impl<'a> Iterator for PolicyMappings<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.at_end() {
            return None;
        }
        self.reader
            .nested(tag::SEQUENCE, |m| Ok((m.oid()?, m.oid()?)))
            .ok()
    }
}

impl fmt::Debug for PolicyMappings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.map(|(i, s)| (OidDebug(i), OidDebug(s))))
            .finish()
    }
}

/// A `policyConstraints` extension (RFC 5280 §4.2.1.11). `SkipCerts`
/// values above 255 are read as 255, which no path of this crate's depth
/// limit can tell apart from larger values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyConstraints {
    /// `requireExplicitPolicy`.
    pub require_explicit_policy: Option<u8>,
    /// `inhibitPolicyMapping`.
    pub inhibit_policy_mapping: Option<u8>,
}

// ------------------------------------------------------ parsing

/// Validates the contents of a `certificatePolicies` `SEQUENCE`: one or
/// more `PolicyInformation`, each an `OBJECT IDENTIFIER` and optionally a
/// `SEQUENCE` of one or more `PolicyQualifierInfo` (an identifier and a
/// value, not interpreted), and no identifier twice.
pub(crate) fn validate_certificate_policies(contents: &[u8]) -> Result<(), Error> {
    if contents.is_empty() {
        return Err(Error::ExtensionValueInvalid);
    }
    let mut oids = Vec::new();
    der::read_all(contents, |r| {
        while !r.at_end() {
            r.nested(tag::SEQUENCE, |info| {
                oids.push(info.oid()?);
                if let Some(qualifiers) = info.optional(tag::SEQUENCE)? {
                    if qualifiers.is_empty() {
                        return Err(Error::BadDer);
                    }
                    der::read_all(qualifiers, |q| {
                        while !q.at_end() {
                            q.nested(tag::SEQUENCE, |qualifier| {
                                qualifier.oid()?;
                                qualifier.tlv()?;
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
        }
        Ok(())
    })
    .map_err(|_| Error::ExtensionValueInvalid)?;
    // RFC 5280 §4.2.1.4: "A certificate policy OID MUST NOT appear more
    // than once in a certificate policies extension."
    oids.sort_unstable();
    if oids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Error::ExtensionValueInvalid);
    }
    Ok(())
}

/// Validates the contents of a `policyMappings` `SEQUENCE`: one or more
/// pairs of `OBJECT IDENTIFIER`s. Mappings of `anyPolicy` are well formed
/// here; path validation refuses them in an intermediate (RFC 5280 §6.1.4
/// (a)).
pub(crate) fn validate_policy_mappings(contents: &[u8]) -> Result<(), Error> {
    if contents.is_empty() {
        return Err(Error::ExtensionValueInvalid);
    }
    der::read_all(contents, |r| {
        while !r.at_end() {
            r.nested(tag::SEQUENCE, |m| {
                m.oid()?;
                m.oid()?;
                Ok(())
            })?;
        }
        Ok(())
    })
    .map_err(|_| Error::ExtensionValueInvalid)
}

/// Reads a `PolicyConstraints` value; at least one field must be present
/// (RFC 5280 §4.2.1.11).
pub(crate) fn read_policy_constraints(r: &mut Reader<'_>) -> Result<PolicyConstraints, Error> {
    r.nested(tag::SEQUENCE, |pc| {
        let require_explicit_policy = pc.optional(tag::context(0))?.map(skip_certs).transpose()?;
        let inhibit_policy_mapping = pc.optional(tag::context(1))?.map(skip_certs).transpose()?;
        if require_explicit_policy.is_none() && inhibit_policy_mapping.is_none() {
            return Err(Error::BadDer);
        }
        Ok(PolicyConstraints {
            require_explicit_policy,
            inhibit_policy_mapping,
        })
    })
}

/// Reads an `InhibitAnyPolicy` value (`SkipCerts`, RFC 5280 §4.2.1.14).
pub(crate) fn read_inhibit_any_policy(r: &mut Reader<'_>) -> Result<u8, Error> {
    skip_certs(r.expect(tag::INTEGER)?)
}

/// `SkipCerts ::= INTEGER (0..MAX)` contents, saturated at 255.
fn skip_certs(v: &[u8]) -> Result<u8, Error> {
    der::check_integer(v)?;
    match der::nonnegative_magnitude(v)? {
        [b] => Ok(*b),
        _ => Ok(u8::MAX),
    }
}

#[cfg(test)]
mod tests;
