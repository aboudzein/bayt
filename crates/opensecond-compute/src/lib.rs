//! # `opensecond-compute`
//!
//! **Zero-I/O compute routing, Space-scoped compute grants, quota hysteresis scoring,
//! deterministic swarm gating, and lossless cross-engine handoff directives.**
//!
//! All compute consumers — persistent Space-scoped Team Leads (`TeamLead`) and stateless
//! workload-profiled Task Workers (`TaskWorker`) — resolve through one pure routing core. Every
//! function accepts explicit inputs and a caller-supplied timestamp `now_ms`, performs zero I/O,
//! reads no clock, and produces identical decisions for identical inputs.
//!
//! ```
//! use std::collections::BTreeMap;
//! use opensecond_compute::{
//!     AccountHealthState, ActorKind, ComputePolicy, ComputeRequest, ComputeTarget, CostClass,
//!     DriverKind, HysteresisConfig, PolicyTier, SpaceComputeGrant, SwarmCaps, TargetUsageSnapshot,
//!     WorkerProfile, select_compute,
//! };
//!
//! let claude = ComputeTarget {
//!     device: "workstation".to_owned(),
//!     instance_id: "claude-team".to_owned(),
//!     driver: DriverKind::Claude,
//!     continuation_family: "claude".to_owned(),
//!     model: "claude-opus-4-6".to_owned(),
//!     options: BTreeMap::new(),
//!     cost_class: CostClass::IncludedQuota,
//!     supports_native_swarm: true,
//!     supports_guarded_gate: true,
//! };
//! let acp = ComputeTarget {
//!     device: "workstation".to_owned(),
//!     instance_id: "acp".to_owned(),
//!     driver: DriverKind::Acp,
//!     continuation_family: "acp-gemini".to_owned(),
//!     model: "gemini-pro".to_owned(),
//!     options: BTreeMap::new(),
//!     cost_class: CostClass::IncludedQuota,
//!     supports_native_swarm: false,
//!     supports_guarded_gate: true,
//! };
//!
//! let decision = select_compute(&ComputeRequest {
//!     space_id: 2,
//!     actor: ActorKind::TaskWorker { profile: WorkerProfile::Coding, task_id: 412 },
//!     policy: ComputePolicy {
//!         id: "coding-cross-provider".to_owned(),
//!         label: "Coding cross-provider".to_owned(),
//!         tiers: vec![
//!             PolicyTier { priority: 0, target: claude, opt_in_only: false },
//!             PolicyTier { priority: 1, target: acp, opt_in_only: false },
//!         ],
//!         max_cooldown_ms: 3_600_000,
//!         allow_cross_provider_handoff: true,
//!     },
//!     grants: vec![
//!         SpaceComputeGrant {
//!             space_id: 2,
//!             device: "workstation".to_owned(),
//!             instance_id: "claude-team".to_owned(),
//!         },
//!         SpaceComputeGrant {
//!             space_id: 2,
//!             device: "workstation".to_owned(),
//!             instance_id: "acp".to_owned(),
//!         },
//!     ],
//!     snapshots: vec![TargetUsageSnapshot {
//!         device: "workstation".to_owned(),
//!         instance_id: "claude-team".to_owned(),
//!         used_5h_pct: Some(25.0),
//!         used_7d_pct: Some(20.0),
//!         resets_5h_ms: None,
//!         resets_7d_ms: None,
//!         active_sessions: 0,
//!         health: AccountHealthState::Healthy,
//!     }],
//!     current_target: None,
//!     exclude_targets: vec![],
//!     prefer_low_cost: false,
//!     swarm_demand: None,
//!     swarm_caps: SwarmCaps::default(),
//!     hysteresis: HysteresisConfig::default(),
//!     now_ms: 1_000_000,
//! })?;
//!
//! assert_eq!(decision.selected.instance_id, "claude-team");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! 1. [`error`](mod@error): [`RoutingError`].
//! 2. [`types`](mod@types): [`ActorKind`], [`WorkerProfile`], [`PrincipalKind`], [`DriverKind`],
//!    [`CostClass`], [`ComputeTarget`], [`PolicyTier`], [`ComputePolicy`], [`SpaceComputeGrant`],
//!    and [`ComputeDirective`].
//! 3. [`hysteresis`](mod@hysteresis): [`AccountHealthState`], [`HysteresisConfig`], [`TargetUsageSnapshot`],
//!    [`QuotaHit`], and [`advance_health_state`].
//! 4. [`swarm`](mod@swarm): [`SwarmDemand`], [`PoolHeadroomSummary`], [`SwarmCaps`], [`DowngradeReason`],
//!    [`SwarmMode`], [`SwarmDecision`], [`SwarmBudget`], and [`decide_swarm_mode`].
//! 5. [`router`](mod@router): [`ComputeRequest`], [`ComputeDecision`], and [`select_compute`].
//! 6. [`handoff`](mod@handoff): [`GitWorktreeSnapshot`], [`PlanStepSnapshot`], [`HandoffContext`],
//!    [`HandoffDirective`], [`scrub_secrets`], and [`build_handoff_directive`].
//!
//! Then run `cargo run -p opensecond-compute --example walkthrough`, and read
//! `docs/CONCEPTS.md` and `docs/ADR-0001-compute-routing.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O, zero ambient clock, zero global state.** The coordinator hydrates Space grants,
//!   live usage snapshots, and git worktree metadata before calling into the crate.
//! - **No `ReBAC` tuple store.** Callers hydrate permitted [`SpaceComputeGrant`] records from
//!   `opensecond-rebac`; missing grants fail closed with [`RoutingError::NoPermittedTargetsInSpace`].
//! - **No child process execution.** Runners execute the resulting [`ComputeDirective`] as thin
//!   stateless executors without local fallback.

pub mod error;
pub mod handoff;
pub mod hysteresis;
pub mod router;
pub mod swarm;
pub mod types;

pub use error::RoutingError;
pub use handoff::{
    GitWorktreeSnapshot, HandoffContext, HandoffDirective, MAX_HANDOFF_CHARS, PlanStepSnapshot,
    build_handoff_directive, scrub_secrets,
};
pub use hysteresis::{
    AccountHealthState, DEFAULT_MAX_COOLDOWN_MS, HysteresisConfig, QuotaHit, TargetUsageSnapshot,
    advance_health_state, advance_health_state_with_cap, effective_headroom_pct,
    effective_used_pct,
};
pub use router::{ComputeDecision, ComputeRequest, select_compute};
pub use swarm::{
    DowngradeReason, PoolHeadroomSummary, SwarmBudget, SwarmCaps, SwarmDecision, SwarmDemand,
    SwarmMode, decide_swarm_mode,
};
pub use types::{
    ActorKind, AgentPrincipalKind, ComputeDirective, ComputePolicy, ComputeTarget, CostClass,
    DriverKind, PolicyTier, PrincipalKind, SpaceComputeGrant, WorkerProfile,
};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
