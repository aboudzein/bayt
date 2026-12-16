//! Pure reference monitor evaluation and [`ElevationLifecycle`] state machine.
//!
//! Instead of performing I/O to ask a user mid-decision, [`ReferenceMonitor::evaluate`] yields an
//! explicit algebraic-effect [`Decision`]:
//! - [`Decision::Allow`], with a commit handle ([`Authorization`]);
//! - [`Decision::Deny`], when invalidated by malformed inputs, revocations, a policy rule set to
//!   [`PolicyAction::Deny`] ("never"), or spend caps; or
//! - [`Decision::Elevate`], yielding an [`ElevationRequest`] for the host runtime to handle and
//!   later feed back via [`ElevationLifecycle::grant`] and [`ReferenceMonitor::add_grant`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::budget::{BudgetLedger, PeriodKey};
use crate::display::CanonicalDisplay;
use crate::effect::{EffectClass, EffectRequest, PayloadDigest};
use crate::error::{BudgetError, CapabilityError, ElevationError, PolicyError};
use crate::fixed_core::{PolicyAction, PolicyDenial, PolicyScope, PolicyTable};
use crate::grant::{CapabilityGrant, GrantId, ScopeConstraint, UseLimit};
use crate::principal::{Authority, PrincipalId};
use crate::revocation::{RevocationReason, RevocationSet};

/// Default waiting TTL for pending elevation requests (`72` hours in seconds).
pub const DEFAULT_PENDING_TTL_SECS: u64 = 72 * 3_600;

/// Default validity TTL for newly granted single-use elevation grants (`24` hours in seconds).
pub const DEFAULT_GRANTED_TTL_SECS: u64 = 24 * 3_600;

/// Lifecycle states of an elevated approval request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ElevationState {
    /// Awaiting a decision from the required authority.
    Pending,
    /// Approved by an authorized decider and awaiting single-use consumption.
    Granted,
    /// Explicitly denied by an authorized decider (terminal).
    Denied,
    /// Expired before being granted or consumed (terminal).
    Expired,
    /// Withdrawn or revoked prior to consumption (terminal).
    Revoked,
    /// Consumed once against its exact canonical payload digest (terminal).
    Consumed,
}

impl ElevationState {
    /// Every lifecycle state in canonical order.
    pub const ALL: [Self; 6] = [
        Self::Pending,
        Self::Granted,
        Self::Denied,
        Self::Expired,
        Self::Revoked,
        Self::Consumed,
    ];

    /// Returns `true` if transitioning from `self` to `next` is permitted by the FSM.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Pending,
                Self::Granted | Self::Denied | Self::Expired | Self::Revoked
            ) | (
                Self::Granted,
                Self::Consumed | Self::Expired | Self::Revoked
            )
        )
    }

    /// Returns `true` if no further state transitions are permitted from `self`.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Denied | Self::Expired | Self::Revoked | Self::Consumed
        )
    }
}

impl fmt::Display for ElevationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Pending => "pending",
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Consumed => "consumed",
        };
        f.write_str(name)
    }
}

/// Diagnostic note describing why an existing grant owned by the actor was not accepted.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DisqualifiedGrant {
    /// Grant identifier inspected during evaluation.
    pub grant_id: GrantId,
    /// Reason this grant could not authorize the request.
    pub reason: String,
}

/// Pure algebraic-effect payload emitted when [`ReferenceMonitor::evaluate`] requires out-of-band
/// elevation from a higher [`Authority`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ElevationRequest {
    /// Acting principal whose request requires elevation.
    pub actor: PrincipalId,
    /// Minimum authority required to decide this elevation.
    pub required_authority: Authority,
    /// Effective class after fixed-core classification.
    pub effective_class: EffectClass,
    /// Original declared class if [`raise_effect`](crate::fixed_core::raise_effect) raised it.
    pub raised_from: Option<EffectClass>,
    /// Canonical SHA-256 digest of the exact request payload.
    pub payload_digest: PayloadDigest,
    /// Honest display with invisible characters escaped as `[U+XXXX]`.
    pub display: CanonicalDisplay,
    /// Whether any resulting grant must be [`ScopeConstraint::ExactPayload`].
    pub requires_exact_payload: bool,
    /// Whether any resulting grant must be [`UseLimit::SingleUse`].
    pub requires_single_use: bool,
    /// Candidate grants for this actor that were disqualified during evaluation.
    pub disqualified_grants: Vec<DisqualifiedGrant>,
}

/// Finite state machine governing an [`ElevationRequest`] from `Pending` through decision and
/// single-use consumption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationLifecycle {
    elevation_id: String,
    request: ElevationRequest,
    state: ElevationState,
    created_at: u64,
    pending_expires_at: u64,
    decided_at: Option<u64>,
    decided_by: Option<Authority>,
    granted_expires_at: Option<u64>,
    grant_id: Option<GrantId>,
    consumed_at: Option<u64>,
}

impl ElevationLifecycle {
    /// Creates a new `Pending` elevation lifecycle expiring at `created_at + pending_ttl_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationError::InvalidTtl`] if `elevation_id` is blank, `pending_ttl_secs == 0`,
    /// or `created_at + pending_ttl_secs` overflows `u64`.
    pub fn new(
        elevation_id: impl Into<String>,
        request: ElevationRequest,
        created_at: u64,
        pending_ttl_secs: u64,
    ) -> Result<Self, ElevationError> {
        let elevation_id = elevation_id.into();
        if elevation_id.trim().is_empty() || pending_ttl_secs == 0 {
            return Err(ElevationError::InvalidTtl);
        }
        let pending_expires_at = created_at
            .checked_add(pending_ttl_secs)
            .ok_or(ElevationError::InvalidTtl)?;
        Ok(Self {
            elevation_id,
            request,
            state: ElevationState::Pending,
            created_at,
            pending_expires_at,
            decided_at: None,
            decided_by: None,
            granted_expires_at: None,
            grant_id: None,
            consumed_at: None,
        })
    }

    /// Returns the elevation identifier.
    #[must_use]
    pub fn elevation_id(&self) -> &str {
        &self.elevation_id
    }

    /// Returns the underlying [`ElevationRequest`].
    #[must_use]
    pub const fn request(&self) -> &ElevationRequest {
        &self.request
    }

    /// Returns the current [`ElevationState`].
    #[must_use]
    pub const fn state(&self) -> ElevationState {
        self.state
    }

    /// Returns the creation timestamp (Unix seconds).
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Returns when the `Pending` window expires (Unix seconds).
    #[must_use]
    pub const fn pending_expires_at(&self) -> u64 {
        self.pending_expires_at
    }

    /// Returns when the `Granted` window expires, if decided affirmatively.
    #[must_use]
    pub const fn granted_expires_at(&self) -> Option<u64> {
        self.granted_expires_at
    }

    /// Returns the synthesized [`GrantId`] once granted.
    #[must_use]
    pub const fn grant_id(&self) -> Option<&GrantId> {
        self.grant_id.as_ref()
    }

    /// Returns the decision timestamp, if decided.
    #[must_use]
    pub const fn decided_at(&self) -> Option<u64> {
        self.decided_at
    }

    /// Returns the authority that decided this elevation, if decided.
    #[must_use]
    pub const fn decided_by(&self) -> Option<&Authority> {
        self.decided_by.as_ref()
    }

    /// Returns the consumption timestamp, if consumed.
    #[must_use]
    pub const fn consumed_at(&self) -> Option<u64> {
        self.consumed_at
    }

    /// Returns `true` if the current non-terminal state has reached its expiration timestamp at
    /// `now` (`now >= expires_at`).
    #[must_use]
    pub const fn is_expired_at(&self, now: u64) -> bool {
        match self.state {
            ElevationState::Pending => now >= self.pending_expires_at,
            ElevationState::Granted => match self.granted_expires_at {
                Some(exp) => now >= exp,
                None => false,
            },
            ElevationState::Denied
            | ElevationState::Expired
            | ElevationState::Revoked
            | ElevationState::Consumed => false,
        }
    }

    /// Transitions `Pending -> Granted` when decided by an authorized decider before expiry,
    /// returning a synthesized single-use, exact-payload [`CapabilityGrant`].
    ///
    /// # Errors
    ///
    /// Returns [`ElevationError`] if the FSM state is not `Pending`, the request has expired,
    /// `decider` lacks `request.required_authority`, or `grant_ttl_secs` is zero/overflowing.
    pub fn grant(
        &mut self,
        decider: Authority,
        grant_id: GrantId,
        now: u64,
        grant_ttl_secs: u64,
    ) -> Result<CapabilityGrant, ElevationError> {
        if !self.state.can_transition_to(ElevationState::Granted) {
            return Err(ElevationError::InvalidTransition {
                from: self.state,
                to: ElevationState::Granted,
            });
        }
        if self.is_expired_at(now) {
            return Err(ElevationError::Expired {
                elevation_id: self.elevation_id.clone(),
                expires_at: self.pending_expires_at,
                now,
            });
        }
        if !decider.satisfies(&self.request.required_authority) {
            return Err(ElevationError::UnauthorizedDecider {
                expected: self.request.required_authority.clone(),
                actual: decider,
            });
        }
        if grant_ttl_secs == 0 {
            return Err(ElevationError::InvalidTtl);
        }
        let expires_at = now
            .checked_add(grant_ttl_secs)
            .ok_or(ElevationError::InvalidTtl)?;

        let grant = CapabilityGrant {
            id: grant_id.clone(),
            subject: self.request.actor.clone(),
            issuer: decider.clone(),
            issued_at: now,
            expires_at,
            scope: ScopeConstraint::ExactPayload(self.request.payload_digest),
            uses: UseLimit::SingleUse,
            uses_consumed: 0,
            parent_grant_id: None,
        };

        self.state = ElevationState::Granted;
        self.decided_at = Some(now);
        self.decided_by = Some(decider);
        self.granted_expires_at = Some(expires_at);
        self.grant_id = Some(grant_id);
        Ok(grant)
    }

    /// Transitions `Pending -> Denied` when rejected by an authorized decider before expiry.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationError`] if not `Pending`, already expired, or `decider` lacks authority.
    pub fn deny(&mut self, decider: Authority, now: u64) -> Result<(), ElevationError> {
        if !self.state.can_transition_to(ElevationState::Denied) {
            return Err(ElevationError::InvalidTransition {
                from: self.state,
                to: ElevationState::Denied,
            });
        }
        if self.is_expired_at(now) {
            return Err(ElevationError::Expired {
                elevation_id: self.elevation_id.clone(),
                expires_at: self.pending_expires_at,
                now,
            });
        }
        if !decider.satisfies(&self.request.required_authority) {
            return Err(ElevationError::UnauthorizedDecider {
                expected: self.request.required_authority.clone(),
                actual: decider,
            });
        }
        self.state = ElevationState::Denied;
        self.decided_at = Some(now);
        self.decided_by = Some(decider);
        Ok(())
    }

    /// Transitions `Pending | Granted -> Revoked`.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationError::InvalidTransition`] if already in a terminal state.
    pub fn revoke(&mut self) -> Result<(), ElevationError> {
        if !self.state.can_transition_to(ElevationState::Revoked) {
            return Err(ElevationError::InvalidTransition {
                from: self.state,
                to: ElevationState::Revoked,
            });
        }
        self.state = ElevationState::Revoked;
        Ok(())
    }

    /// Transitions `Pending | Granted -> Expired` once `now` reaches the active expiration instant.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationError::InvalidTransition`] if the lifecycle is terminal or has not yet
    /// reached its expiration timestamp at `now`.
    pub fn expire(&mut self, now: u64) -> Result<(), ElevationError> {
        if !self.state.can_transition_to(ElevationState::Expired) || !self.is_expired_at(now) {
            return Err(ElevationError::InvalidTransition {
                from: self.state,
                to: ElevationState::Expired,
            });
        }
        self.state = ElevationState::Expired;
        Ok(())
    }

    /// Transitions `Granted -> Consumed` after verifying expiration and exact canonical
    /// [`PayloadDigest`] equality (in constant time).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationError`] if not `Granted`, expired at `now`, or `digest` does not match.
    pub fn consume(&mut self, digest: &PayloadDigest, now: u64) -> Result<(), ElevationError> {
        if !self.state.can_transition_to(ElevationState::Consumed) {
            return Err(ElevationError::InvalidTransition {
                from: self.state,
                to: ElevationState::Consumed,
            });
        }
        if self.is_expired_at(now) {
            return Err(ElevationError::Expired {
                elevation_id: self.elevation_id.clone(),
                expires_at: self.granted_expires_at.unwrap_or(0),
                now,
            });
        }
        if *digest != self.request.payload_digest {
            return Err(ElevationError::PayloadMismatch {
                expected: self.request.payload_digest,
                actual: *digest,
            });
        }
        self.state = ElevationState::Consumed;
        self.consumed_at = Some(now);
        Ok(())
    }
}

/// Proof of authorization emitted inside [`Decision::Allow`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Authorization {
    /// Authorized by a registered, unrevoked, unexpired [`CapabilityGrant`].
    Grant {
        /// Identifier of the authorizing grant.
        grant_id: GrantId,
        /// Effective effect class evaluated for the request.
        effective_class: EffectClass,
        /// Canonical SHA-256 digest of the authorized request.
        payload_digest: PayloadDigest,
    },
    /// Authorized autonomously by policy (never issued for fixed-core classes).
    Autonomous {
        /// Effective effect class evaluated for the request.
        effective_class: EffectClass,
        /// Canonical SHA-256 digest of the authorized request.
        payload_digest: PayloadDigest,
    },
}

/// Reason a request was unconditionally denied by the [`ReferenceMonitor`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DenyReason {
    /// The request failed structural validation (blank target/summary, unsafe attachment name).
    InvalidRequest(String),
    /// The acting principal or request scope was revoked.
    Revoked(RevocationReason),
    /// A structured spend request failed the spend cap check.
    BudgetExceeded(BudgetError),
    /// A global or scoped policy rule is [`PolicyAction::Deny`]: the effect is never allowed, and
    /// no grant or elevation can authorize it.
    Never(PolicyDenial),
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(reason) => write!(f, "invalid request: {reason}"),
            Self::Revoked(reason) => write!(f, "revoked: {reason}"),
            Self::BudgetExceeded(err) => write!(f, "budget exceeded: {err}"),
            Self::Never(denial) => write!(f, "never allowed by policy: {denial}"),
        }
    }
}

/// Total evaluation result of [`ReferenceMonitor::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::large_enum_variant,
    reason = "Elevate carries the complete canonical display inline without heap boxing"
)]
pub enum Decision {
    /// The request is permitted under [`Authorization`]; call [`ReferenceMonitor::commit_use`] or
    /// [`ReferenceMonitor::commit_authorized_effect`] when executing.
    Allow(Authorization),
    /// The request is unconditionally refused.
    Deny(DenyReason),
    /// No active grant or autonomous policy covers the request; out-of-band elevation is needed.
    Elevate(ElevationRequest),
}

/// Complete, zero-I/O, deterministic reference monitor mediating all [`EffectRequest`] calls
/// (Anderson 1972).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceMonitor {
    policy: PolicyTable,
    grants: BTreeMap<GrantId, CapabilityGrant>,
    revocations: RevocationSet,
    budget: BudgetLedger,
}

impl ReferenceMonitor {
    /// Constructs a [`ReferenceMonitor`] from a validated [`PolicyTable`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if `policy` fails fixed-core validation.
    pub fn new(policy: PolicyTable) -> Result<Self, PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            grants: BTreeMap::new(),
            revocations: RevocationSet::new(),
            budget: BudgetLedger::new(),
        })
    }

    /// Constructs a [`ReferenceMonitor`] with pre-populated policy, revocations, and budget ledger.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if `policy` fails validation.
    pub fn with_components(
        policy: PolicyTable,
        revocations: RevocationSet,
        budget: BudgetLedger,
    ) -> Result<Self, PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            grants: BTreeMap::new(),
            revocations,
            budget,
        })
    }

    /// Returns the active [`PolicyTable`].
    #[must_use]
    pub const fn policy(&self) -> &PolicyTable {
        &self.policy
    }

    /// Replaces the active [`PolicyTable`] after validating fixed-core invariants.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the replacement loosens fixed-core invariants.
    pub fn set_policy(&mut self, policy: PolicyTable) -> Result<(), PolicyError> {
        policy.validate()?;
        self.policy = policy;
        Ok(())
    }

    /// Sets a single rule on the monitor's [`PolicyTable`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the rule weakens a fixed-core class.
    pub fn set_policy_rule(
        &mut self,
        effect: EffectClass,
        authority: Authority,
    ) -> Result<(), PolicyError> {
        self.policy.set_rule(effect, authority)
    }

    /// Sets the global [`PolicyAction`] for `effect` on the monitor's [`PolicyTable`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the action weakens a fixed-core class.
    pub fn set_policy_action(
        &mut self,
        effect: EffectClass,
        action: PolicyAction,
    ) -> Result<(), PolicyError> {
        self.policy.set_action(effect, action)
    }

    /// Sets a scoped rule on the monitor's [`PolicyTable`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the scope is empty or the rule weakens a fixed-core class.
    pub fn set_scoped_policy_rule(
        &mut self,
        scope: PolicyScope,
        action: PolicyAction,
    ) -> Result<(), PolicyError> {
        self.policy.set_scoped_rule(scope, action)
    }

    /// Locks `principal` to [`Authority::Owner`] in the monitor's policy table.
    pub fn lock_principal_to_owner(&mut self, principal: PrincipalId) {
        self.policy.lock_principal_to_owner(principal);
    }

    /// Returns a read-only view of the [`RevocationSet`].
    #[must_use]
    pub const fn revocations(&self) -> &RevocationSet {
        &self.revocations
    }

    /// Returns a mutable reference to the [`RevocationSet`].
    pub fn revocations_mut(&mut self) -> &mut RevocationSet {
        &mut self.revocations
    }

    /// Returns a read-only view of the [`BudgetLedger`].
    #[must_use]
    pub const fn budget(&self) -> &BudgetLedger {
        &self.budget
    }

    /// Returns a mutable reference to the [`BudgetLedger`].
    pub fn budget_mut(&mut self) -> &mut BudgetLedger {
        &mut self.budget
    }

    /// Returns the registered grants map.
    #[must_use]
    pub const fn grants(&self) -> &BTreeMap<GrantId, CapabilityGrant> {
        &self.grants
    }

    /// Looks up a registered grant by [`GrantId`].
    #[must_use]
    pub fn get_grant(&self, id: &GrantId) -> Option<&CapabilityGrant> {
        self.grants.get(id)
    }

    /// Validates and registers a [`CapabilityGrant`].
    ///
    /// If `grant.parent_grant_id` names a grant already registered in this monitor, parent-child
    /// monotonicity (subject, issuer, time window, scope, and use limit) is also re-verified.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] if `grant` is invalid, its ID already exists, or it violates
    /// monotonic attenuation against a registered parent.
    pub fn add_grant(&mut self, grant: CapabilityGrant) -> Result<(), CapabilityError> {
        grant.validate()?;
        if self.grants.contains_key(&grant.id) {
            return Err(CapabilityError::DuplicateGrantId(grant.id));
        }
        if let Some(parent_id) = &grant.parent_grant_id
            && let Some(parent) = self.grants.get(parent_id)
        {
            verify_monotonic_link(parent, &grant)?;
        }
        self.grants.insert(grant.id.clone(), grant);
        Ok(())
    }

    /// Evaluates `req` at timestamp `now` using the UTC month derived from `now` for any spend
    /// checks.
    #[must_use]
    pub fn evaluate(&self, req: &EffectRequest, now: u64) -> Decision {
        if req.money.is_some() {
            match PeriodKey::month_utc(now) {
                Ok(period) => self.evaluate_with_period_opt(req, now, Some(&period)),
                Err(err) => Decision::Deny(DenyReason::BudgetExceeded(err)),
            }
        } else {
            self.evaluate_with_period_opt(req, now, None)
        }
    }

    /// Evaluates `req` at `now` against an explicit accounting `period` for spend checks.
    #[must_use]
    pub fn evaluate_in_period(
        &self,
        req: &EffectRequest,
        now: u64,
        period: &PeriodKey,
    ) -> Decision {
        self.evaluate_with_period_opt(req, now, Some(period))
    }

    fn evaluate_with_period_opt(
        &self,
        req: &EffectRequest,
        now: u64,
        period: Option<&PeriodKey>,
    ) -> Decision {
        if let Err(err) = req.validate() {
            return Decision::Deny(DenyReason::InvalidRequest(err.to_string()));
        }

        let effective_class = req.effective_class();
        let payload_digest = req.payload_digest();

        if self.revocations.is_principal_revoked(&req.actor) {
            return Decision::Deny(DenyReason::Revoked(RevocationReason::PrincipalRevoked(
                req.actor.clone(),
            )));
        }
        if let Some(scope) = &req.scope_id
            && self.revocations.is_scope_revoked(scope)
        {
            return Decision::Deny(DenyReason::Revoked(RevocationReason::ScopeRevoked(
                scope.clone(),
            )));
        }

        // A `Deny` rule is checked before any grant is consulted, so nothing can bypass it.
        let required_authority = match self.policy.resolve(
            &req.actor,
            &effective_class,
            req.resource.as_ref(),
            req.action_group.as_ref(),
        ) {
            Ok(authority) => authority,
            Err(denial) => return Decision::Deny(DenyReason::Never(denial)),
        };

        if let Some(amount) = &req.money {
            let period_result = match period {
                Some(p) => Ok(p.clone()),
                None => PeriodKey::month_utc(now),
            };
            match period_result {
                Ok(active_period) => {
                    if let Err(err) = self.budget.check(&req.actor, &active_period, amount) {
                        return Decision::Deny(DenyReason::BudgetExceeded(err));
                    }
                }
                Err(err) => return Decision::Deny(DenyReason::BudgetExceeded(err)),
            }
        }

        let mut candidates: Vec<&CapabilityGrant> = self
            .grants
            .values()
            .filter(|g| g.subject == req.actor)
            .collect();
        candidates
            .sort_by(|a, b| (scope_rank(&a.scope), &a.id).cmp(&(scope_rank(&b.scope), &b.id)));

        let mut disqualified_grants = Vec::new();
        for grant in candidates {
            if let Err(reason) = self.check_grant_lineage(grant, now) {
                disqualified_grants.push(DisqualifiedGrant {
                    grant_id: grant.id.clone(),
                    reason,
                });
                continue;
            }
            if !grant.issuer.satisfies(&required_authority) {
                disqualified_grants.push(DisqualifiedGrant {
                    grant_id: grant.id.clone(),
                    reason: format!(
                        "issuer `{}` does not satisfy required `{}`",
                        grant.issuer, required_authority
                    ),
                });
                continue;
            }
            if let Err(reason) = grant.check_request_coverage(req, now) {
                disqualified_grants.push(DisqualifiedGrant {
                    grant_id: grant.id.clone(),
                    reason,
                });
                continue;
            }
            return Decision::Allow(Authorization::Grant {
                grant_id: grant.id.clone(),
                effective_class,
                payload_digest,
            });
        }

        if required_authority == Authority::Autonomous {
            return Decision::Allow(Authorization::Autonomous {
                effective_class,
                payload_digest,
            });
        }

        let raised_from =
            (effective_class != req.declared_class).then(|| req.declared_class.clone());
        Decision::Elevate(ElevationRequest {
            actor: req.actor.clone(),
            required_authority,
            effective_class: effective_class.clone(),
            raised_from,
            payload_digest,
            display: req.canonical_display(),
            requires_exact_payload: effective_class.is_fixed_core(),
            requires_single_use: effective_class.is_fixed_core(),
            disqualified_grants,
        })
    }

    /// Atomically validates and consumes one invocation of `grant_id` and every registered
    /// ancestor grant along its `parent_grant_id` chain at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] if the grant is missing, revoked (directly or via ancestor,
    /// scope, principal, or epoch), inactive at `now`, exhausted, or contains a lineage cycle. On
    /// error, no counters are modified.
    pub fn commit_use(&mut self, grant_id: &GrantId, now: u64) -> Result<(), CapabilityError> {
        let chain = self.collect_verified_lineage(grant_id, now)?;
        for id in chain {
            if let Some(grant) = self.grants.get_mut(&id) {
                grant.uses_consumed = grant.uses_consumed.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Commits both grant consumption (when `Authorization::Grant`) and budget spend (when
    /// `req.money.is_some()`) atomically for `req` at `now` under the UTC month period.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] if validation fails, `auth` does not match `req`, revocations
    /// apply, grant consumption fails, or spend budget checks fail.
    pub fn commit_authorized_effect(
        &mut self,
        req: &EffectRequest,
        auth: &Authorization,
        now: u64,
    ) -> Result<(), CapabilityError> {
        let period = req
            .money
            .as_ref()
            .map(|_| PeriodKey::month_utc(now))
            .transpose()?;
        self.commit_authorized_effect_in_period(req, auth, now, period.as_ref())
    }

    /// Same as [`Self::commit_authorized_effect`], using an explicit [`PeriodKey`] when `req.money`
    /// is present.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] on request, authorization, revocation, grant, or budget failure.
    pub fn commit_authorized_effect_in_period(
        &mut self,
        req: &EffectRequest,
        auth: &Authorization,
        now: u64,
        period: Option<&PeriodKey>,
    ) -> Result<(), CapabilityError> {
        req.validate()?;
        let effective_class = req.effective_class();
        let payload_digest = req.payload_digest();

        if self.revocations.is_principal_revoked(&req.actor) {
            return Err(CapabilityError::InvalidRequest {
                reason: RevocationReason::PrincipalRevoked(req.actor.clone()).to_string(),
            });
        }
        if let Some(scope) = &req.scope_id
            && self.revocations.is_scope_revoked(scope)
        {
            return Err(CapabilityError::InvalidRequest {
                reason: RevocationReason::ScopeRevoked(scope.clone()).to_string(),
            });
        }

        let required = self
            .policy
            .resolve(
                &req.actor,
                &effective_class,
                req.resource.as_ref(),
                req.action_group.as_ref(),
            )
            .map_err(CapabilityError::PolicyDenied)?;

        let active_period = if req.money.is_some() {
            Some(match period {
                Some(p) => p.clone(),
                None => PeriodKey::month_utc(now)?,
            })
        } else {
            None
        };

        if let (Some(amount), Some(active_p)) = (&req.money, &active_period) {
            let _remaining = self.budget.check(&req.actor, active_p, amount)?;
        }

        match auth {
            Authorization::Grant {
                grant_id,
                effective_class: auth_class,
                payload_digest: auth_digest,
            } => {
                if *auth_class != effective_class || *auth_digest != payload_digest {
                    return Err(CapabilityError::InvalidRequest {
                        reason: "authorization does not match effect class or payload digest"
                            .to_owned(),
                    });
                }
                let grant = self
                    .grants
                    .get(grant_id)
                    .ok_or_else(|| CapabilityError::GrantNotFound(grant_id.clone()))?;
                if !grant.issuer.satisfies(&required) {
                    return Err(CapabilityError::GrantUnusable {
                        grant_id: grant_id.clone(),
                        reason: format!(
                            "issuer `{}` does not satisfy required `{required}`",
                            grant.issuer
                        ),
                    });
                }
                if let Err(reason) = grant.check_request_coverage(req, now) {
                    return Err(CapabilityError::GrantUnusable {
                        grant_id: grant_id.clone(),
                        reason,
                    });
                }
                self.commit_use(grant_id, now)?;
            }
            Authorization::Autonomous {
                effective_class: auth_class,
                payload_digest: auth_digest,
            } => {
                if *auth_class != effective_class || *auth_digest != payload_digest {
                    return Err(CapabilityError::InvalidRequest {
                        reason: "authorization does not match effect class or payload digest"
                            .to_owned(),
                    });
                }
                if required != Authority::Autonomous {
                    return Err(CapabilityError::InvalidRequest {
                        reason: format!(
                            "autonomous authorization invalid; policy requires `{required}`"
                        ),
                    });
                }
            }
        }

        if let (Some(amount), Some(active_p)) = (&req.money, &active_period) {
            let _remaining = self.budget.record_spend(&req.actor, active_p, amount)?;
        }
        Ok(())
    }

    fn collect_verified_lineage(
        &self,
        grant_id: &GrantId,
        now: u64,
    ) -> Result<Vec<GrantId>, CapabilityError> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut current_id = grant_id.clone();

        loop {
            if !visited.insert(current_id.clone()) {
                return Err(CapabilityError::GrantLineageCycle {
                    grant_id: current_id,
                });
            }
            let Some(grant) = self.grants.get(&current_id) else {
                if chain.is_empty() {
                    return Err(CapabilityError::GrantNotFound(current_id));
                }
                if self.revocations.is_grant_revoked(&current_id) {
                    return Err(CapabilityError::GrantUnusable {
                        grant_id: grant_id.clone(),
                        reason: RevocationReason::AncestorRevoked(current_id).to_string(),
                    });
                }
                break;
            };

            if let Some(reason) = self.revocations.revocation_reason(grant) {
                let effective_reason = if current_id == *grant_id {
                    reason
                } else {
                    match reason {
                        RevocationReason::GrantRevoked(id) => RevocationReason::AncestorRevoked(id),
                        other => other,
                    }
                };
                return Err(CapabilityError::GrantUnusable {
                    grant_id: grant_id.clone(),
                    reason: effective_reason.to_string(),
                });
            }
            if !grant.is_active_at(now) {
                return Err(CapabilityError::GrantUnusable {
                    grant_id: grant_id.clone(),
                    reason: format!(
                        "grant `{}` inactive at {now} (window {}..{})",
                        grant.id, grant.issued_at, grant.expires_at
                    ),
                });
            }
            if grant.is_exhausted() {
                return Err(CapabilityError::GrantUnusable {
                    grant_id: grant_id.clone(),
                    reason: format!("grant `{}` uses exhausted", grant.id),
                });
            }

            chain.push(current_id.clone());

            match &grant.parent_grant_id {
                Some(parent_id) => {
                    if self.revocations.is_grant_revoked(parent_id) {
                        return Err(CapabilityError::GrantUnusable {
                            grant_id: grant_id.clone(),
                            reason: RevocationReason::AncestorRevoked(parent_id.clone())
                                .to_string(),
                        });
                    }
                    if let Some(parent) = self.grants.get(parent_id) {
                        verify_monotonic_link(parent, grant)?;
                    }
                    current_id = parent_id.clone();
                }
                None => break,
            }
        }
        Ok(chain)
    }

    fn check_grant_lineage(&self, grant: &CapabilityGrant, now: u64) -> Result<(), String> {
        self.collect_verified_lineage(&grant.id, now)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

const fn scope_rank(scope: &ScopeConstraint) -> u8 {
    match scope {
        ScopeConstraint::ExactPayload(_) => 0,
        ScopeConstraint::JobScope { .. } => 1,
        ScopeConstraint::Standing { .. } => 2,
    }
}

fn verify_monotonic_link(
    parent: &CapabilityGrant,
    child: &CapabilityGrant,
) -> Result<(), CapabilityError> {
    if child.subject != parent.subject {
        return Err(CapabilityError::InvalidGrant {
            reason: format!(
                "child grant `{}` subject `{}` widens parent `{}` subject `{}`",
                child.id, child.subject, parent.id, parent.subject
            ),
        });
    }
    if !parent.issuer.satisfies(&child.issuer) {
        return Err(CapabilityError::InvalidGrant {
            reason: format!(
                "child grant `{}` issuer `{}` exceeds parent `{}` issuer `{}`",
                child.id, child.issuer, parent.id, parent.issuer
            ),
        });
    }
    if child.issued_at < parent.issued_at || child.expires_at > parent.expires_at {
        return Err(CapabilityError::InvalidGrant {
            reason: format!(
                "child grant `{}` window {}..{} widens parent `{}` window {}..{}",
                child.id,
                child.issued_at,
                child.expires_at,
                parent.id,
                parent.issued_at,
                parent.expires_at
            ),
        });
    }
    if !child
        .uses
        .is_narrower_or_equal(parent.uses, parent.uses_consumed)
    {
        return Err(CapabilityError::InvalidGrant {
            reason: format!(
                "child grant `{}` use limit exceeds parent `{}` remaining uses",
                child.id, parent.id
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::BudgetCap;
    use crate::effect::{CurrencyCode, MoneyAmount, ScopeId};

    fn worker() -> PrincipalId {
        PrincipalId::new("worker-a").unwrap()
    }

    fn base_policy() -> PolicyTable {
        let mut policy = PolicyTable::new();
        policy
            .set_rule(EffectClass::LocalCompute, Authority::Autonomous)
            .unwrap();
        policy
            .set_rule(
                EffectClass::PublicPublish,
                Authority::Issuer(PrincipalId::new("reviewer").unwrap()),
            )
            .unwrap();
        policy
    }

    #[test]
    fn elevation_lifecycle_enforces_exact_fsm_and_expiry() {
        let allowed = [
            (ElevationState::Pending, ElevationState::Granted),
            (ElevationState::Pending, ElevationState::Denied),
            (ElevationState::Pending, ElevationState::Expired),
            (ElevationState::Pending, ElevationState::Revoked),
            (ElevationState::Granted, ElevationState::Consumed),
            (ElevationState::Granted, ElevationState::Expired),
            (ElevationState::Granted, ElevationState::Revoked),
        ];
        for from in ElevationState::ALL {
            for to in ElevationState::ALL {
                assert_eq!(
                    from.can_transition_to(to),
                    allowed.contains(&(from, to)),
                    "{from} -> {to}"
                );
            }
        }

        let monitor = ReferenceMonitor::new(base_policy()).unwrap();
        let req = EffectRequest {
            actor: worker(),
            declared_class: EffectClass::Payment,
            target: "vendor.example/checkout".to_owned(),
            summary: "pay invoice".to_owned(),
            text: None,
            scope_id: None,
            money: Some(MoneyAmount::new(1_500, CurrencyCode::new("USD").unwrap())),
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };
        let mut monitor = monitor;
        monitor.budget_mut().set_cap(
            worker(),
            BudgetCap::new(5_000, CurrencyCode::new("USD").unwrap()),
        );
        let elev = match monitor.evaluate(&req, 1_800_000_000) {
            Decision::Elevate(e) => e,
            other => panic!("expected Elevate, got {other:?}"),
        };
        assert_eq!(elev.required_authority, Authority::Owner);

        let mut life =
            ElevationLifecycle::new("elev-1", elev, 1_800_000_000, DEFAULT_PENDING_TTL_SECS)
                .unwrap();

        // Non-owner cannot grant Owner elevation.
        let reviewer = Authority::Issuer(PrincipalId::new("reviewer").unwrap());
        assert!(matches!(
            life.grant(
                reviewer,
                GrantId::new("g-elev").unwrap(),
                1_800_000_010,
                DEFAULT_GRANTED_TTL_SECS
            ),
            Err(ElevationError::UnauthorizedDecider { .. })
        ));

        let grant = life
            .grant(
                Authority::Owner,
                GrantId::new("g-elev").unwrap(),
                1_800_000_010,
                DEFAULT_GRANTED_TTL_SECS,
            )
            .unwrap();
        monitor.add_grant(grant).unwrap();

        let auth = match monitor.evaluate(&req, 1_800_000_020) {
            Decision::Allow(a) => a,
            other => panic!("expected Allow, got {other:?}"),
        };
        monitor
            .commit_authorized_effect(&req, &auth, 1_800_000_020)
            .unwrap();
        life.consume(&req.payload_digest(), 1_800_000_020).unwrap();
        assert_eq!(life.state(), ElevationState::Consumed);
        assert!(life.state().is_terminal());

        // Single-use replay fails on both FSM and ReferenceMonitor.
        assert!(matches!(
            life.consume(&req.payload_digest(), 1_800_000_021),
            Err(ElevationError::InvalidTransition { .. })
        ));
        assert!(matches!(
            monitor.evaluate(&req, 1_800_000_021),
            Decision::Elevate(_)
        ));
    }

    #[test]
    fn lineage_consumption_and_revocation_dominate_grants() {
        let mut monitor = ReferenceMonitor::new(base_policy()).unwrap();
        let parent = CapabilityGrant::new(
            GrantId::new("g-parent").unwrap(),
            worker(),
            Authority::Owner,
            100,
            1_000,
            ScopeConstraint::JobScope {
                scope_id: ScopeId::new("job:9").unwrap(),
                allowed_classes: BTreeSet::from([EffectClass::ExternalSend]),
            },
            UseLimit::Bounded(2),
            None,
        )
        .unwrap();

        let req = EffectRequest {
            actor: worker(),
            declared_class: EffectClass::ExternalSend,
            target: "team@example.com".to_owned(),
            summary: "status ping".to_owned(),
            text: Some("Build green.".to_owned()),
            scope_id: Some(ScopeId::new("job:9").unwrap()),
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };
        let child = parent
            .attenuate_to_request(
                GrantId::new("g-child").unwrap(),
                &req,
                150,
                900,
                UseLimit::SingleUse,
            )
            .unwrap();
        let parent_id = parent.id.clone();
        let child_id = child.id.clone();
        monitor.add_grant(parent).unwrap();
        monitor.add_grant(child).unwrap();

        // Committing child increments both child (1/1) and parent (1/2).
        monitor.commit_use(&child_id, 200).unwrap();
        assert!(monitor.get_grant(&child_id).unwrap().is_exhausted());
        assert_eq!(
            monitor.get_grant(&parent_id).unwrap().remaining_uses(),
            Some(1)
        );

        // Revoking parent immediately blocks further parent uses.
        monitor.revocations_mut().revoke_grant(parent_id);
        assert!(matches!(monitor.evaluate(&req, 250), Decision::Elevate(_)));

        // Authorization forged for a tampered request is refused by commit_authorized_effect.
        let local_req = EffectRequest {
            actor: worker(),
            declared_class: EffectClass::LocalCompute,
            target: "workspace".to_owned(),
            summary: "lint".to_owned(),
            text: None,
            scope_id: None,
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };
        let local_auth = match monitor.evaluate(&local_req, 250) {
            Decision::Allow(a) => a,
            other => panic!("expected Allow, got {other:?}"),
        };
        let mut altered_req = local_req;
        altered_req.summary = "lint2".to_owned();
        assert!(
            monitor
                .commit_authorized_effect(&altered_req, &local_auth, 250)
                .is_err()
        );
    }
}
