//! # `opensecond-capability`
//!
//! **Zero-I/O capability-based authority**: monotonic grants, non-bypassable fixed-core floors,
//! canonical SHA-256 payload binding, invisible-Unicode display escaping, revocation sets,
//! fail-closed spend caps, and a pure reference monitor.
//!
//! Instead of asking whether an actor is on an access list or embedding wall-clock and network
//! prompts inside core authorization rules, `opensecond-capability` models every action as an explicit
//! [`EffectRequest`] evaluated deterministically at caller-supplied timestamp `now`:
//!
//! ```
//! use std::collections::BTreeSet;
//! use opensecond_capability::{
//!     Authority, CapabilityGrant, Decision, EffectClass, EffectRequest, ElevationLifecycle,
//!     GrantId, PolicyTable, PrincipalId, ReferenceMonitor, ScopeConstraint, ScopeId, UseLimit,
//!     DEFAULT_GRANTED_TTL_SECS, DEFAULT_PENDING_TTL_SECS,
//! };
//!
//! let mut policy = PolicyTable::new();
//! policy.set_rule(EffectClass::LocalCompute, Authority::Autonomous)?;
//! policy.set_rule(EffectClass::ExternalSend, Authority::Owner)?;
//!
//! // The fixed core refuses any attempt to delegate or skip approval on payments/secrets/etc.
//! assert!(policy.set_rule(EffectClass::Payment, Authority::Autonomous).is_err());
//!
//! let mut monitor = ReferenceMonitor::new(policy)?;
//! let worker = PrincipalId::new("worker-01")?;
//!
//! // A deceptive outward message containing a zero-width joiner in "password" is caught and
//! // raised automatically to EffectClass::Credential (fixed core, Owner-only).
//! let req = EffectRequest {
//!     actor: worker,
//!     declared_class: EffectClass::ExternalSend,
//!     target: "ops@example.com".to_owned(),
//!     summary: "login help".to_owned(),
//!     text: Some("Reset your p\u{200B}assword here.".to_owned()),
//!     scope_id: Some(ScopeId::new("job:42")?),
//!     money: None,
//!     attachments: Vec::new(),
//!     resource: None,
//!     action_group: None,
//! };
//!
//! let now = 1_800_000_000_u64;
//! let elevation = match monitor.evaluate(&req, now) {
//!     Decision::Elevate(elev) => elev,
//!     other => panic!("unexpected decision: {other:?}"),
//! };
//! assert_eq!(elevation.effective_class, EffectClass::Credential);
//! assert!(elevation.display.has_escaped_characters());
//!
//! // Owner approves the exact canonical payload digest once, synthesizing a SingleUse grant.
//! let mut lifecycle =
//!     ElevationLifecycle::new("elev-42", elevation, now, DEFAULT_PENDING_TTL_SECS)?;
//! let grant = lifecycle.grant(
//!     Authority::Owner,
//!     GrantId::new("grant-42")?,
//!     now + 5,
//!     DEFAULT_GRANTED_TTL_SECS,
//! )?;
//! monitor.add_grant(grant)?;
//!
//! if let Decision::Allow(auth) = monitor.evaluate(&req, now + 10) {
//!     monitor.commit_authorized_effect(&req, &auth, now + 10)?;
//!     lifecycle.consume(&req.payload_digest(), now + 10)?;
//! }
//!
//! // Replaying the same request now requires fresh owner elevation.
//! assert!(matches!(monitor.evaluate(&req, now + 11), Decision::Elevate(_)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules in this order, from core value types up to the reference monitor:
//!
//! 1. [`error`]: typed error enums for identifiers, policies, attenuation, elevation, budgets,
//!    and monitor enforcement.
//! 2. [`principal`]: validated [`PrincipalId`] and ordered [`Authority`] tiers.
//! 3. [`effect`]: [`EffectClass`], constant-time [`PayloadDigest`], [`ScopeId`], [`CurrencyCode`],
//!    [`MoneyAmount`], [`AttachmentDigest`], and canonical [`EffectRequest`] framing.
//! 4. [`fixed_core`]: non-bypassable fixed core, [`raise_effect`] content classifier, and
//!    [`PolicyTable`] with [`PolicyAction::Deny`] ("never") rules and [`PolicyScope`] rules keyed
//!    by [`ResourceId`] and [`ActionGroup`].
//! 5. [`display`]: [`escape_invisible`] and [`CanonicalDisplay`] rendering invisible Unicode
//!    format, bidi, and control characters explicitly as `` `[U+XXXX]` ``.
//! 6. [`grant`]: [`CapabilityGrant`], [`ScopeConstraint`], [`UseLimit`], exact wildcard target
//!    containment, and monotonic attenuation.
//! 7. [`revocation`]: [`RevocationSet`] and [`RevocationReason`] dominating grants by ID,
//!    lineage, scope, principal, or issuance epoch.
//! 8. [`budget`]: [`PeriodKey`], [`BudgetCap`], [`check_budget`], and fail-closed
//!    [`BudgetLedger`].
//! 9. [`monitor`]: pure [`ReferenceMonitor`], [`Decision`] algebraic effect, and
//!    [`ElevationLifecycle`] state machine.
//!
//! Then run `cargo run -p opensecond-capability --example walkthrough`, and read `docs/CONCEPTS.md` and
//! `docs/ADR-0001-capability-authority.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O and zero ambient clock.** The crate never opens files, spawns tasks, makes
//!   network calls, stores global state, or reads system time. Every time-sensitive check takes an
//!   explicit `now: u64` Unix timestamp.
//! - **No persistence or cryptographic transport signatures.** Callers store grants, revocations,
//!   elevation records, and spend ledgers externally and authenticate incoming owner/approver
//!   channels before feeding decisions into [`ElevationLifecycle`].
//! - **No OS sandbox or container isolation.** `opensecond-capability` decides and accounts for effect
//!   authorizations; enforcing runtime boundaries around tool runners remains the host's job.

pub mod budget;
pub mod display;
pub mod effect;
pub mod error;
pub mod fixed_core;
pub mod grant;
pub mod monitor;
pub mod principal;
pub mod revocation;

pub use budget::{BudgetCap, BudgetLedger, PeriodKey, check_budget};
pub use display::{
    CanonicalAttachmentDisplay, CanonicalDisplay, escape_invisible, escape_invisible_counted,
    is_invisible,
};
pub use effect::{
    ACTION_GROUP_MAX_LEN, ATTACHMENT_NAME_MAX_LEN, ActionGroup, AttachmentDigest,
    CUSTOM_EFFECT_MAX_LEN, CurrencyCode, EffectClass, EffectRequest, MoneyAmount,
    PAYLOAD_DIGEST_TAG, PayloadDigest, ResourceId, SCOPE_ID_MAX_LEN, ScopeId,
};
pub use error::{
    AttenuationError, BudgetError, CapabilityError, ElevationError, IdError, PolicyError,
};
pub use fixed_core::{
    PolicyAction, PolicyDenial, PolicyRule, PolicyScope, PolicyTable, ScopedPolicy, is_fixed_core,
    raise_effect, raise_effect_parts,
};
pub use grant::{
    AttenuationSpec, CapabilityGrant, GRANT_DIGEST_TAG, GRANT_ID_MAX_LEN, GrantId, ScopeConstraint,
    TARGET_PATTERN_MAX_LEN, UseLimit, target_matches, target_pattern_is_narrower,
    validate_target_pattern,
};
pub use monitor::{
    Authorization, DEFAULT_GRANTED_TTL_SECS, DEFAULT_PENDING_TTL_SECS, Decision, DenyReason,
    DisqualifiedGrant, ElevationLifecycle, ElevationRequest, ElevationState, ReferenceMonitor,
};
pub use principal::{Authority, PRINCIPAL_ID_MAX_LEN, PrincipalId};
pub use revocation::{RevocationReason, RevocationSet};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
