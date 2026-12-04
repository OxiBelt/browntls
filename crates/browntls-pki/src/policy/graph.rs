//! The policy processing of RFC 5280 §6.1 with the valid policy graph of
//! RFC 9618 (§4.1, §5) in place of the valid policy tree.
//!
//! Each level of the graph holds at most one node per policy, and a
//! node's parents are the nodes of the level above whose expected policy
//! sets contain its policy (RFC 9618 §5.3). A level never has more nodes
//! than the certificate's policies plus the mappings of the certificate
//! above, and a node never has more parents than the level above has
//! expected policies, so the graph stays linear in the size of the path's
//! policy extensions.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use super::{
    ANY_POLICY, CertificatePolicies, PathPolicies, PolicyConstraints, PolicyMappings, PolicyOptions,
};
use crate::cert::Cert;
use crate::error::Error;

/// What policy processing reads of one certificate of the path.
#[derive(Clone, Copy)]
pub(crate) struct PolicyInfo<'a> {
    /// Whether the issuer and subject names are equal (RFC 5280 §6.1),
    /// compared as encoded.
    pub(crate) self_issued: bool,
    pub(crate) policies: Option<CertificatePolicies<'a>>,
    pub(crate) mappings: Option<PolicyMappings<'a>>,
    pub(crate) constraints: Option<PolicyConstraints>,
    pub(crate) inhibit_any_policy: Option<u8>,
}

impl<'a> From<&Cert<'a>> for PolicyInfo<'a> {
    fn from(cert: &Cert<'a>) -> Self {
        Self {
            self_issued: cert.issuer == cert.subject,
            policies: cert.certificate_policies(),
            mappings: cert.policy_mappings(),
            constraints: cert.policy_constraints(),
            inhibit_any_policy: cert.inhibit_any_policy(),
        }
    }
}

/// A node of the valid policy graph (RFC 9618 §5.2), qualifiers left out
/// (§4.2).
#[derive(Debug)]
struct Node<'a> {
    /// `valid_policy`.
    policy: &'a [u8],
    /// `expected_policy_set`, sorted and without repetitions.
    expected: Vec<&'a [u8]>,
    /// Indices of the parent nodes in the level above, ascending.
    parents: Vec<usize>,
}

impl<'a> Node<'a> {
    fn new(policy: &'a [u8], parents: Vec<usize>) -> Self {
        Self {
            policy,
            expected: vec![policy],
            parents,
        }
    }

    fn is_any(&self) -> bool {
        self.policy == ANY_POLICY
    }
}

/// The valid policy graph: `levels[d]` holds the nodes of depth `d`.
/// `None` is the NULL graph.
type Graph<'a> = Option<Vec<Vec<Node<'a>>>>;

/// The `SkipCerts` counters of RFC 5280 §6.1.2 (d) to (f).
struct Counters {
    explicit_policy: usize,
    inhibit_any_policy: usize,
    policy_mapping: usize,
}

impl Counters {
    fn new(n: usize, options: &PolicyOptions<'_>) -> Self {
        let initial = |inhibit: bool| if inhibit { 0 } else { n + 1 };
        Self {
            explicit_policy: initial(options.require_explicit_policy),
            inhibit_any_policy: initial(options.inhibit_any_policy),
            policy_mapping: initial(options.inhibit_policy_mapping),
        }
    }
}

/// Runs policy processing over `path`, ordered from the certificate the
/// trust anchor issued (certificate 1 of RFC 5280 §6.1) to the end entity
/// (certificate n), and returns the user-constrained policy set.
///
/// # Errors
///
/// [`Error::InvalidPolicyMapping`] when an intermediate maps `anyPolicy`
/// (RFC 5280 §6.1.4 (a)), [`Error::RequiredPolicyNotFound`] when an
/// explicit policy is required and none is valid (§6.1.3 (f), §6.1.5).
pub(crate) fn process(
    path: &[PolicyInfo<'_>],
    options: &PolicyOptions<'_>,
) -> Result<PathPolicies, Error> {
    let n = path.len();
    let mut counters = Counters::new(n, options);
    // RFC 5280 §6.1.2 (a): the graph starts as one `anyPolicy` node.
    let mut graph: Graph<'_> = Some(vec![vec![Node::new(ANY_POLICY, Vec::new())]]);

    for (index, cert) in path.iter().enumerate() {
        let i = index + 1;
        let self_issued = cert.self_issued;
        match cert.policies {
            // §6.1.3 (d).
            Some(policies) => {
                if let Some(levels) = graph.as_mut() {
                    let any_allowed = counters.inhibit_any_policy > 0 || (i < n && self_issued);
                    add_level(levels, policies, any_allowed);
                    graph = prune(graph);
                }
            }
            // §6.1.3 (e).
            None => graph = None,
        }
        // §6.1.3 (f).
        if counters.explicit_policy == 0 && graph.is_none() {
            return Err(Error::RequiredPolicyNotFound);
        }
        if i == n {
            break;
        }

        // §6.1.4 (a) and (b).
        if let Some(mappings) = cert.mappings {
            let mappings = group_mappings(mappings)?;
            if let Some(levels) = graph.as_mut() {
                if counters.policy_mapping > 0 {
                    apply_mappings(levels, &mappings);
                } else {
                    delete_mapped(levels, &mappings);
                    graph = prune(graph);
                }
            }
        }
        // §6.1.4 (h): self-issued certificates other than the end entity
        // do not count.
        if !self_issued {
            for counter in [
                &mut counters.explicit_policy,
                &mut counters.policy_mapping,
                &mut counters.inhibit_any_policy,
            ] {
                *counter = counter.saturating_sub(1);
            }
        }
        // §6.1.4 (i) and (j).
        if let Some(constraints) = cert.constraints {
            if let Some(skip) = constraints.require_explicit_policy {
                lower(&mut counters.explicit_policy, skip);
            }
            if let Some(skip) = constraints.inhibit_policy_mapping {
                lower(&mut counters.policy_mapping, skip);
            }
        }
        if let Some(skip) = cert.inhibit_any_policy {
            lower(&mut counters.inhibit_any_policy, skip);
        }
    }

    // §6.1.5 (a) and (b).
    counters.explicit_policy = counters.explicit_policy.saturating_sub(1);
    if path
        .last()
        .and_then(|cert| cert.constraints)
        .and_then(|constraints| constraints.require_explicit_policy)
        == Some(0)
    {
        counters.explicit_policy = 0;
    }

    // §6.1.5 (g) and its final test, as RFC 9618 §5.5 updates them.
    let user = user_constrained_policies(graph.as_deref(), options);
    if counters.explicit_policy == 0 && user.is_empty() {
        return Err(Error::RequiredPolicyNotFound);
    }
    Ok(PathPolicies {
        oids: user.into_iter().collect(),
    })
}

/// Lowers a counter to a `SkipCerts` value (§6.1.4 (i) and (j)).
fn lower(counter: &mut usize, skip: u8) {
    *counter = (*counter).min(usize::from(skip));
}

/// Adds the level of certificate `i` (§6.1.3 (d) (1) and (2)).
fn add_level<'a>(
    levels: &mut Vec<Vec<Node<'a>>>,
    policies: CertificatePolicies<'a>,
    any_allowed: bool,
) {
    let Some(above) = levels.last() else {
        return;
    };
    // Expected policy → the nodes above that expect it.
    let mut expecting: BTreeMap<&'a [u8], Vec<usize>> = BTreeMap::new();
    for (index, node) in above.iter().enumerate() {
        for &policy in &node.expected {
            expecting.entry(policy).or_default().push(index);
        }
    }
    let above_any = above.iter().position(Node::is_any);

    let mut level: Vec<Node<'a>> = Vec::new();
    let mut asserts_any = false;
    for policy in policies {
        if policy == ANY_POLICY {
            asserts_any = true;
            continue;
        }
        // (1) (i): the nodes above that expect the policy; (1) (ii): the
        // `anyPolicy` node above when none does.
        let parents = match expecting.get(policy) {
            Some(parents) => parents.clone(),
            None => match above_any {
                Some(any) => vec![any],
                None => continue,
            },
        };
        level.push(Node::new(policy, parents));
    }
    // (2): `anyPolicy` matches every expected policy (`anyPolicy`
    // included) that no node of this level has yet.
    if asserts_any && any_allowed {
        let present: BTreeSet<&[u8]> = level.iter().map(|node| node.policy).collect();
        for (policy, parents) in &expecting {
            if !present.contains(policy) {
                level.push(Node::new(policy, parents.clone()));
            }
        }
    }
    levels.push(level);
}

/// The mappings of a `policyMappings` extension grouped by issuer domain
/// policy, refusing `anyPolicy` on either side (§6.1.4 (a)).
fn group_mappings<'a>(
    mappings: PolicyMappings<'a>,
) -> Result<BTreeMap<&'a [u8], Vec<&'a [u8]>>, Error> {
    let mut grouped: BTreeMap<&'a [u8], Vec<&'a [u8]>> = BTreeMap::new();
    for (issuer, subject) in mappings {
        if issuer == ANY_POLICY || subject == ANY_POLICY {
            return Err(Error::InvalidPolicyMapping);
        }
        grouped.entry(issuer).or_default().push(subject);
    }
    for subjects in grouped.values_mut() {
        subjects.sort_unstable();
        subjects.dedup();
    }
    Ok(grouped)
}

/// §6.1.4 (b) (1): mapped nodes expect the subject domain policies; a
/// mapped policy without a node but under an `anyPolicy` node gets one.
fn apply_mappings<'a>(levels: &mut [Vec<Node<'a>>], mappings: &BTreeMap<&'a [u8], Vec<&'a [u8]>>) {
    let Some(level) = levels.last_mut() else {
        return;
    };
    let any = level
        .iter()
        .find(|node| node.is_any())
        .and_then(|node| node.parents.first().copied());
    for (&issuer, subjects) in mappings {
        if let Some(node) = level.iter_mut().find(|node| node.policy == issuer) {
            node.expected.clone_from(subjects);
        } else if let Some(parent) = any {
            level.push(Node {
                policy: issuer,
                expected: subjects.clone(),
                parents: vec![parent],
            });
        }
    }
}

/// §6.1.4 (b) (2): with mapping inhibited, mapped policies are deleted.
fn delete_mapped(levels: &mut [Vec<Node<'_>>], mappings: &BTreeMap<&[u8], Vec<&[u8]>>) {
    if let Some(level) = levels.last_mut() {
        level.retain(|node| !mappings.contains_key(node.policy));
    }
}

/// Deletes every node above the deepest level without a child, repeatedly
/// (§6.1.3 (d) (3), §6.1.4 (b) (2)); an empty level makes the graph NULL.
fn prune(graph: Graph<'_>) -> Graph<'_> {
    let mut levels = graph?;
    for depth in (1..levels.len()).rev() {
        let (upper, lower) = levels.split_at_mut(depth);
        let (Some(above), Some(below)) = (upper.last_mut(), lower.first_mut()) else {
            return None;
        };
        let mut has_child = vec![false; above.len()];
        for node in below.iter() {
            for &parent in &node.parents {
                if let Some(flag) = has_child.get_mut(parent) {
                    *flag = true;
                }
            }
        }
        if has_child.iter().all(|&flag| flag) {
            continue;
        }
        // New indices of the kept nodes above.
        let mut renumbered = Vec::with_capacity(above.len());
        let mut next = 0;
        for &kept in &has_child {
            renumbered.push(next);
            next += usize::from(kept);
        }
        let mut index = 0;
        above.retain(|_| {
            let kept = has_child.get(index).copied().unwrap_or(false);
            index += 1;
            kept
        });
        for node in below.iter_mut() {
            for parent in &mut node.parents {
                *parent = renumbered.get(*parent).copied().unwrap_or(0);
            }
        }
    }
    if levels.iter().any(Vec::is_empty) {
        None
    } else {
        Some(levels)
    }
}

/// The user-constrained policy set (RFC 9618 §5.5).
fn user_constrained_policies(
    levels: Option<&[Vec<Node<'_>>]>,
    options: &PolicyOptions<'_>,
) -> BTreeSet<Vec<u8>> {
    let mut authority: BTreeSet<&[u8]> = BTreeSet::new();
    if let Some(levels) = levels {
        // Nodes other than `anyPolicy` whose only parent is `anyPolicy`.
        for pair in levels.windows(2) {
            let [above, below] = pair else { continue };
            for node in below {
                if !node.is_any()
                    && let [parent] = node.parents.as_slice()
                    && above.get(*parent).is_some_and(Node::is_any)
                {
                    authority.insert(node.policy);
                }
            }
        }
        // The `anyPolicy` node of depth n.
        if levels.len() > 1
            && levels
                .last()
                .is_some_and(|level| level.iter().any(Node::is_any))
        {
            authority.insert(ANY_POLICY);
        }
    }
    match options.acceptable() {
        None => authority.into_iter().map(<[u8]>::to_vec).collect(),
        Some(acceptable) => acceptable
            .iter()
            .filter(|policy| authority.contains(**policy) || authority.contains(ANY_POLICY))
            .map(|policy| policy.to_vec())
            .collect(),
    }
}
