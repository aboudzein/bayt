//! Grant, scope, principal, and epoch revocations.
//!
//! Revocations always dominate active grants: a matching entry in [`RevocationSet`] invalidates
//! matching grants immediately regardless of remaining uses or unexpired time windows.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::effect::ScopeId;
use crate::grant::{CapabilityGrant, GrantId, ScopeConstraint};
use crate::principal::PrincipalId;

/// Why a principal, scope, or [`CapabilityGrant`] was disqualified by a [`RevocationSet`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RevocationReason {
    /// The grant's own [`GrantId`] was explicitly revoked.
    GrantRevoked(GrantId),
    /// An ancestor grant in the `parent_grant_id` chain was revoked.
    AncestorRevoked(GrantId),
    /// The grant's or request's [`ScopeId`] was revoked.
    ScopeRevoked(ScopeId),
    /// The acting, subject, or issuing [`PrincipalId`] was revoked.
    PrincipalRevoked(PrincipalId),
    /// The grant's `issued_at` timestamp precedes the global `issued_before` cutoff.
    IssuedBeforeEpoch {
        /// Grant creation timestamp (Unix seconds).
        issued_at: u64,
        /// Minimum accepted issuance epoch (Unix seconds).
        revoked_before: u64,
    },
}

impl fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GrantRevoked(id) => write!(f, "grant `{id}` was revoked"),
            Self::AncestorRevoked(id) => write!(f, "ancestor grant `{id}` was revoked"),
            Self::ScopeRevoked(scope) => write!(f, "scope `{scope}` was revoked"),
            Self::PrincipalRevoked(principal) => write!(f, "principal `{principal}` was revoked"),
            Self::IssuedBeforeEpoch {
                issued_at,
                revoked_before,
            } => write!(
                f,
                "grant issued at {issued_at} precedes revocation cutoff {revoked_before}"
            ),
        }
    }
}

/// Deterministic set of grant, scope, principal, and issuance-epoch revocations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationSet {
    grants: BTreeSet<GrantId>,
    scopes: BTreeSet<ScopeId>,
    principals: BTreeSet<PrincipalId>,
    issued_before: Option<u64>,
}

impl RevocationSet {
    /// Creates an empty [`RevocationSet`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grants: BTreeSet::new(),
            scopes: BTreeSet::new(),
            principals: BTreeSet::new(),
            issued_before: None,
        }
    }

    /// Revokes a specific [`GrantId`] (and, when evaluated in a lineage chain, all descendants).
    pub fn revoke_grant(&mut self, grant_id: GrantId) {
        self.grants.insert(grant_id);
    }

    /// Revokes an entire [`ScopeId`] (all job-scoped requests and grants referencing it).
    pub fn revoke_scope(&mut self, scope_id: ScopeId) {
        self.scopes.insert(scope_id);
    }

    /// Revokes a [`PrincipalId`] (blocking both requests from that actor and grants issued by or
    /// granted to it).
    pub fn revoke_principal(&mut self, principal: PrincipalId) {
        self.principals.insert(principal);
    }

    /// Monotonically advances the global issuance cutoff so any grant with `issued_at < epoch` is
    /// treated as revoked.
    pub fn revoke_issued_before(&mut self, epoch: u64) {
        self.issued_before = Some(self.issued_before.map_or(epoch, |cur| cur.max(epoch)));
    }

    /// Returns `true` if `grant_id` is explicitly in the revoked-grant set.
    #[must_use]
    pub fn is_grant_revoked(&self, grant_id: &GrantId) -> bool {
        self.grants.contains(grant_id)
    }

    /// Returns `true` if `scope_id` is revoked.
    #[must_use]
    pub fn is_scope_revoked(&self, scope_id: &ScopeId) -> bool {
        self.scopes.contains(scope_id)
    }

    /// Returns `true` if `principal` is revoked.
    #[must_use]
    pub fn is_principal_revoked(&self, principal: &PrincipalId) -> bool {
        self.principals.contains(principal)
    }

    /// Returns the monotonic `issued_before` cutoff epoch, if set.
    #[must_use]
    pub const fn issued_before(&self) -> Option<u64> {
        self.issued_before
    }

    /// Returns all explicitly revoked grant IDs.
    #[must_use]
    pub const fn revoked_grants(&self) -> &BTreeSet<GrantId> {
        &self.grants
    }

    /// Returns all revoked scope IDs.
    #[must_use]
    pub const fn revoked_scopes(&self) -> &BTreeSet<ScopeId> {
        &self.scopes
    }

    /// Returns all revoked principal IDs.
    #[must_use]
    pub const fn revoked_principals(&self) -> &BTreeSet<PrincipalId> {
        &self.principals
    }

    /// Checks direct revocation rules for `grant` (including its direct `parent_grant_id`,
    /// subject/issuer principals, job scope, and `issued_at` epoch).
    #[must_use]
    pub fn revocation_reason(&self, grant: &CapabilityGrant) -> Option<RevocationReason> {
        if self.grants.contains(&grant.id) {
            return Some(RevocationReason::GrantRevoked(grant.id.clone()));
        }
        if let Some(parent_id) = &grant.parent_grant_id
            && self.grants.contains(parent_id)
        {
            return Some(RevocationReason::AncestorRevoked(parent_id.clone()));
        }
        if self.principals.contains(&grant.subject) {
            return Some(RevocationReason::PrincipalRevoked(grant.subject.clone()));
        }
        if let Some(issuer_id) = grant.issuer.issuer_id()
            && self.principals.contains(issuer_id)
        {
            return Some(RevocationReason::PrincipalRevoked(issuer_id.clone()));
        }
        if let ScopeConstraint::JobScope { scope_id, .. } = &grant.scope
            && self.scopes.contains(scope_id)
        {
            return Some(RevocationReason::ScopeRevoked(scope_id.clone()));
        }
        if let Some(cutoff) = self.issued_before
            && grant.issued_at < cutoff
        {
            return Some(RevocationReason::IssuedBeforeEpoch {
                issued_at: grant.issued_at,
                revoked_before: cutoff,
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect::PayloadDigest;
    use crate::grant::{ScopeConstraint, UseLimit};
    use crate::principal::Authority;

    #[test]
    fn revocation_checks_all_axes_and_epoch_is_monotonic() {
        let mut set = RevocationSet::new();
        set.revoke_issued_before(200);
        set.revoke_issued_before(100);
        assert_eq!(set.issued_before(), Some(200));

        let g = CapabilityGrant::new(
            GrantId::new("g-1").unwrap(),
            PrincipalId::new("worker-a").unwrap(),
            Authority::Owner,
            150,
            500,
            ScopeConstraint::ExactPayload(PayloadDigest::sha256_raw(b"x")),
            UseLimit::SingleUse,
            None,
        )
        .unwrap();

        assert_eq!(
            set.revocation_reason(&g),
            Some(RevocationReason::IssuedBeforeEpoch {
                issued_at: 150,
                revoked_before: 200,
            })
        );

        let child = CapabilityGrant::new(
            GrantId::new("g-2").unwrap(),
            PrincipalId::new("worker-a").unwrap(),
            Authority::Owner,
            250,
            500,
            ScopeConstraint::ExactPayload(PayloadDigest::sha256_raw(b"x")),
            UseLimit::SingleUse,
            Some(g.id.clone()),
        )
        .unwrap();
        assert_eq!(set.revocation_reason(&child), None);
        set.revoke_grant(g.id);
        assert!(matches!(
            set.revocation_reason(&child),
            Some(RevocationReason::AncestorRevoked(_))
        ));
    }
}
