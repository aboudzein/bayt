//! Typed errors returned by identifier validation, policy checks, monotonic grant attenuation,
//! elevation lifecycle transitions, spend budgets, and reference monitor enforcement.

use serde::{Deserialize, Serialize};

use crate::budget::PeriodKey;
use crate::effect::{EffectClass, PayloadDigest};
use crate::fixed_core::{PolicyDenial, PolicyScope};
use crate::grant::GrantId;
use crate::monitor::ElevationState;
use crate::principal::{Authority, PrincipalId};

/// Why a string is not a valid canonical identifier, scope, or SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    /// The input string is empty.
    #[error("identifier must not be empty")]
    Empty,
    /// The input exceeds the maximum byte length for this type.
    #[error("identifier length {found} exceeds maximum {max} bytes")]
    TooLong {
        /// Maximum allowed length in bytes.
        max: usize,
        /// Observed length in bytes.
        found: usize,
    },
    /// The leading character does not match the allowed starting alphabet.
    #[error("invalid leading character {ch:?}")]
    LeadingCharacter {
        /// The disallowed leading character.
        ch: char,
    },
    /// A character outside the allowed ASCII alphabet appeared.
    #[error("invalid character {ch:?} at byte {position}")]
    InvalidCharacter {
        /// The disallowed character.
        ch: char,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// An invisible Unicode format or control character appeared.
    #[error("invisible or control character U+{codepoint:04X} forbidden at byte {position}")]
    InvisibleCharacter {
        /// Unicode scalar value of the rejected character.
        codepoint: u32,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// The identifier uses a name reserved for built-in variants.
    #[error("identifier {value:?} is reserved")]
    Reserved {
        /// The reserved identifier value.
        value: String,
    },
    /// A SHA-256 hex digest is not 64 bytes long.
    #[error("expected 64 lowercase hex characters, found {found}")]
    InvalidDigestLength {
        /// Observed byte length.
        found: usize,
    },
    /// A SHA-256 hex digest contains an uppercase or non-hex character.
    #[error("invalid lowercase hex character at byte {position}")]
    InvalidDigestHex {
        /// Zero-based byte offset of the invalid character.
        position: usize,
    },
    /// A scope or identifier contains `..` path traversal.
    #[error("traversal segment `..` is forbidden")]
    TraversalForbidden,
    /// A string did not parse as a known [`EffectClass`].
    #[error("unknown effect class {value:?}")]
    UnknownEffectClass {
        /// The rejected string.
        value: String,
    },
}

/// Why a [`PolicyTable`](crate::fixed_core::PolicyTable) entry or table is invalid.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// A policy attempted to assign a fixed-core effect to an authority weaker than `Owner`.
    #[error("fixed-core effect `{effect}` cannot be loosened to `{attempted}`; owner is required")]
    FixedCoreLoosening {
        /// The fixed-core effect class.
        effect: EffectClass,
        /// The attempted non-owner authority.
        attempted: Authority,
    },
    /// Two rules were supplied for the same [`EffectClass`].
    #[error("duplicate policy rule for effect `{0}`")]
    DuplicateEffect(EffectClass),
    /// A protected principal cannot be given looser effective authority.
    #[error("principal `{principal}` is protected and locked to owner authority")]
    ProtectedPrincipal {
        /// The protected principal.
        principal: PrincipalId,
    },
    /// An effect class inside a rule failed identifier validation.
    #[error("invalid custom effect class in policy rule: {0}")]
    InvalidEffectClass(#[from] IdError),
    /// A scoped rule named neither a resource nor an action group.
    #[error("scoped policy rule must name a resource or an action group")]
    UnscopedRule,
    /// Two scoped rules were supplied for the same [`PolicyScope`].
    #[error("duplicate scoped policy rule for {0}")]
    DuplicateScope(PolicyScope),
}

/// Why [`CapabilityGrant::attenuate`](crate::grant::CapabilityGrant::attenuate) rejected a
/// derived grant.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum AttenuationError {
    /// The derived grant attempted to widen a constraint relative to its parent.
    #[error("grant attenuation cannot widen `{field}`: {detail}")]
    WideningForbidden {
        /// Name of the field whose constraint was widened.
        field: &'static str,
        /// Human-readable explanation of the violation.
        detail: String,
    },
    /// The derived grant's validity window has `issued_at >= expires_at`.
    #[error("invalid grant time window: issued_at ({issued_at}) >= expires_at ({expires_at})")]
    InvalidWindow {
        /// Grant start timestamp (Unix seconds).
        issued_at: u64,
        /// Grant expiration timestamp (Unix seconds).
        expires_at: u64,
    },
    /// A child grant reused its parent's [`GrantId`].
    #[error("attenuated grant must have a distinct id from parent `{0}`")]
    SameGrantId(GrantId),
    /// A scope constraint inside an attenuated grant failed validation.
    #[error("invalid scope during attenuation: {0}")]
    InvalidScope(String),
}

/// Why an [`ElevationLifecycle`](crate::monitor::ElevationLifecycle) state transition failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ElevationError {
    /// The requested transition is illegal from the current [`ElevationState`].
    #[error("illegal elevation state transition from `{from}` to `{to}`")]
    InvalidTransition {
        /// Current lifecycle state.
        from: ElevationState,
        /// Requested next lifecycle state.
        to: ElevationState,
    },
    /// The elevation request or approved grant expired before the operation completed.
    #[error("elevation `{elevation_id}` expired at {expires_at} (now={now})")]
    Expired {
        /// Elevation identifier.
        elevation_id: String,
        /// Expiration timestamp (Unix seconds).
        expires_at: u64,
        /// Evaluation timestamp (Unix seconds).
        now: u64,
    },
    /// The decider lacks sufficient [`Authority`] to grant or deny this elevation.
    #[error("unauthorized elevation decider: required `{expected}`, got `{actual}`")]
    UnauthorizedDecider {
        /// Authority required by policy and the fixed core.
        expected: Authority,
        /// Authority presented by the decider.
        actual: Authority,
    },
    /// The payload presented at consumption time does not match the approved [`PayloadDigest`].
    #[error("elevation payload digest mismatch: expected {expected}, got {actual}")]
    PayloadMismatch {
        /// Digest originally approved.
        expected: PayloadDigest,
        /// Digest presented on consumption.
        actual: PayloadDigest,
    },
    /// A zero or overflowing TTL or blank elevation identifier was supplied.
    #[error("invalid elevation TTL or identifier")]
    InvalidTtl,
}

/// Why a budget period, currency, cap configuration, or spend check failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum BudgetError {
    /// A period key does not match `YYYY-MM` or `YYYY-MM-DD` with a valid calendar date.
    #[error("invalid budget period key {value:?}; expected YYYY-MM or YYYY-MM-DD")]
    InvalidPeriod {
        /// The rejected period string.
        value: String,
    },
    /// A currency code is not three uppercase ASCII letters.
    #[error("invalid ISO-4217-style currency code {value:?}; expected 3 uppercase ASCII letters")]
    InvalidCurrency {
        /// The rejected currency string.
        value: String,
    },
    /// A request currency does not match the principal's configured cap currency.
    #[error("currency mismatch: cap is in {cap_currency}, request is in {request_currency}")]
    CurrencyMismatch {
        /// Configured cap currency.
        cap_currency: String,
        /// Requested spend currency.
        request_currency: String,
    },
    /// Fail-closed: no cap is configured for this principal, so spending is forbidden.
    #[error("no spend cap configured for principal `{principal}` in period `{period}`")]
    NoCapConfigured {
        /// Principal attempting spend.
        principal: PrincipalId,
        /// Accounting period.
        period: PeriodKey,
    },
    /// Adding the requested amount would exceed the configured cap.
    #[error(
        "spend cap exceeded: spent {spent} + requested {requested} > cap {cap} ({currency} minor units)"
    )]
    CapExceeded {
        /// Amount already recorded in this period.
        spent: u64,
        /// Amount requested now.
        requested: u64,
        /// Configured cap ceiling.
        cap: u64,
        /// Cap currency.
        currency: String,
    },
    /// Integer addition overflowed `u64` while accumulating minor units.
    #[error("spend overflow adding {requested} to {spent}")]
    Overflow {
        /// Amount already recorded.
        spent: u64,
        /// Requested increment.
        requested: u64,
    },
}

/// Top-level crate error unifying all validation, grant, monitor, and execution failures.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum CapabilityError {
    /// Identifier or digest parsing failure.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Policy validation failure.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// Grant attenuation failure.
    #[error(transparent)]
    Attenuation(#[from] AttenuationError),
    /// Elevation lifecycle failure.
    #[error(transparent)]
    Elevation(#[from] ElevationError),
    /// Budget validation or spend-cap failure.
    #[error(transparent)]
    Budget(#[from] BudgetError),
    /// A grant violated fixed-core constraints.
    #[error("fixed-core effect `{effect}` grant rejected: {reason}")]
    FixedCoreGrantForbidden {
        /// The fixed-core effect class.
        effect: EffectClass,
        /// Explanation of which fixed-core invariant was violated.
        reason: String,
    },
    /// A [`CapabilityGrant`](crate::grant::CapabilityGrant) is structurally invalid.
    #[error("invalid capability grant: {reason}")]
    InvalidGrant {
        /// Description of the violated invariant.
        reason: String,
    },
    /// An [`EffectRequest`](crate::effect::EffectRequest) failed structural validation.
    #[error("invalid effect request: {reason}")]
    InvalidRequest {
        /// Description of the violated invariant.
        reason: String,
    },
    /// A grant with the same [`GrantId`] is already registered in the monitor.
    #[error("duplicate grant id `{0}`")]
    DuplicateGrantId(GrantId),
    /// Referenced [`GrantId`] is not present in the monitor.
    #[error("grant `{0}` not found")]
    GrantNotFound(GrantId),
    /// Grant cannot be committed because it is revoked, expired, exhausted, or mismatched.
    #[error("grant `{grant_id}` is unusable: {reason}")]
    GrantUnusable {
        /// The unusable grant identifier.
        grant_id: GrantId,
        /// Why the grant cannot be used.
        reason: String,
    },
    /// Policy never allows the effect, so no grant or approval can commit it.
    #[error("policy denied: {0}")]
    PolicyDenied(PolicyDenial),
    /// Parent lineage formed a cycle.
    #[error("cycle detected in parent lineage at grant `{grant_id}`")]
    GrantLineageCycle {
        /// Grant identifier where the cycle was encountered.
        grant_id: GrantId,
    },
}
