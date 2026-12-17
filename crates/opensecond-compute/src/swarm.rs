//! Deterministic quota-aware swarm topology gating (`Single`, `NativeSwarm`, or `MacroDag`).

use serde::{Deserialize, Serialize};

/// Decomposition and parallelism characteristics of a requested task.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SwarmDemand {
    /// Whether the task breaks down into independent work items.
    pub decomposable: bool,
    /// Whether the caller explicitly requested parallel execution.
    pub ultra_requested: bool,
    /// Estimated number of parallel sub-tasks or lanes.
    pub estimated_parts: u32,
    /// Estimated total tokens needed across the run (`0` uses [`SwarmCaps::max_run_tokens`]).
    pub estimated_tokens: u64,
    /// Whether the parts require distinct [`WorkerProfile`](crate::types::WorkerProfile) capabilities.
    pub requires_heterogeneous_profiles: bool,
}

/// Live quota and concurrency headroom across the Space-filtered compute pool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolHeadroomSummary {
    /// Whether the selected primary target supports native in-session subagent swarming.
    pub primary_supports_native_swarm: bool,
    /// Effective 5-hour quota headroom (`0.0..=100.0`) on the selected primary target.
    pub primary_headroom_5h_pct: f32,
    /// Effective 7-day quota headroom (`0.0..=100.0`) on the selected primary target.
    pub primary_headroom_7d_pct: f32,
    /// Sum of 5-hour headroom percentages across all healthy targets in the pool.
    pub aggregate_headroom_5h_pct: f32,
    /// Count of healthy targets below hard stop in the Space-filtered pool.
    pub healthy_targets: u32,
    /// Available concurrent worker slots across healthy targets.
    pub available_concurrency_slots: u32,
}

/// Safety and owner-approval bounds for parallel execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmCaps {
    /// Upper bound on concurrent subagents or parallel lanes (`4` by default).
    pub max_parallel: u32,
    /// Maximum token budget allocated to a single swarm run (`3_000_000` by default).
    pub max_run_tokens: u64,
    /// Token threshold above which owner approval is required (`1_500_000` by default).
    pub ask_owner_token_threshold: u64,
    /// Agent/lane count threshold above which owner approval is required (`12` by default).
    pub ask_owner_agent_threshold: u32,
}

impl Default for SwarmCaps {
    fn default() -> Self {
        Self {
            max_parallel: 4,
            max_run_tokens: 3_000_000,
            ask_owner_token_threshold: 1_500_000,
            ask_owner_agent_threshold: 12,
        }
    }
}

/// Reason a requested parallel execution downgraded to [`SwarmMode::Single`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DowngradeReason {
    /// The task is not decomposable or has only one part.
    NotDecomposable,
    /// Pool quota headroom cannot safely sustain multi-agent fan-out.
    LowQuotaHeadroom,
    /// Concurrency caps or active sessions leave fewer than two slots.
    ConcurrencySaturated,
    /// Primary target lacks native swarm support and `MacroDag` criteria are not met.
    NativeSwarmUnsupported,
}

/// Selected swarm execution topology.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum SwarmMode {
    /// Sequential execution in a single session.
    Single {
        /// Reason parallel execution was downgraded, if applicable.
        downgrade_reason: Option<DowngradeReason>,
    },
    /// Native in-harness subagent fan-out on the selected primary target.
    NativeSwarm {
        /// Maximum simultaneous subagents.
        max_parallel: u32,
        /// Total token budget scaled by remaining headroom.
        token_budget: u64,
        /// Whether subagents should step down to lighter models (`primary_headroom_5h_pct < 60%`).
        allow_subagent_model_downgrade: bool,
    },
    /// Cross-provider parallel worker DAG orchestrated across multiple targets.
    MacroDag {
        /// Maximum concurrent cross-provider worker lanes.
        max_parallel_lanes: u32,
        /// Token budget allocated to each lane.
        per_lane_token_budget: u64,
        /// Whether lanes may span distinct engine drivers/providers.
        allow_cross_provider_lanes: bool,
    },
}

/// Full swarm gating decision including owner approval and human-readable rationale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmDecision {
    /// Chosen execution topology and concrete concurrency/token budget.
    pub mode: SwarmMode,
    /// Whether the coordinator must wait for explicit owner approval before launching.
    pub requires_owner_approval: bool,
    /// Deterministic explanation suitable for UI telemetry and `[Swarm Budget]` headers.
    pub reason: String,
}

/// Concrete swarm budget embedded inside a [`ComputeDirective`](crate::types::ComputeDirective).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmBudget {
    /// Selected topology.
    pub mode: SwarmMode,
    /// Maximum simultaneous lanes or subagents (`1` for `Single`).
    pub max_parallel: u32,
    /// Total token ceiling enforced across the directive.
    pub token_budget: u64,
    /// Whether owner confirmation is required prior to fan-out.
    pub requires_owner_approval: bool,
}

impl SwarmBudget {
    /// Builds a [`SwarmBudget`] from a [`SwarmDecision`].
    pub fn from_decision(decision: &SwarmDecision, single_token_budget: u64) -> Self {
        match &decision.mode {
            SwarmMode::Single { .. } => Self {
                mode: decision.mode.clone(),
                max_parallel: 1,
                token_budget: single_token_budget,
                requires_owner_approval: decision.requires_owner_approval,
            },
            SwarmMode::NativeSwarm {
                max_parallel,
                token_budget,
                ..
            } => Self {
                mode: decision.mode.clone(),
                max_parallel: *max_parallel,
                token_budget: *token_budget,
                requires_owner_approval: decision.requires_owner_approval,
            },
            SwarmMode::MacroDag {
                max_parallel_lanes,
                per_lane_token_budget,
                ..
            } => Self {
                mode: decision.mode.clone(),
                max_parallel: *max_parallel_lanes,
                token_budget: per_lane_token_budget.saturating_mul(u64::from(*max_parallel_lanes)),
                requires_owner_approval: decision.requires_owner_approval,
            },
        }
    }
}

/// Selects `Single`, `NativeSwarm`, or `MacroDag` deterministically from task demand, live pool
/// headroom, and safety caps.
pub fn decide_swarm_mode(
    demand: &SwarmDemand,
    pool: &PoolHeadroomSummary,
    caps: &SwarmCaps,
) -> SwarmDecision {
    if !demand.decomposable || demand.estimated_parts <= 1 {
        let downgrade_reason = demand
            .ultra_requested
            .then_some(DowngradeReason::NotDecomposable);
        return SwarmDecision {
            mode: SwarmMode::Single { downgrade_reason },
            requires_owner_approval: false,
            reason: if demand.ultra_requested {
                "Task is not decomposable into parallel parts; downgraded to single worker"
                    .to_owned()
            } else {
                "Task has single-step demand; running as single worker".to_owned()
            },
        };
    }

    if caps.max_parallel <= 1 {
        return SwarmDecision {
            mode: SwarmMode::Single {
                downgrade_reason: Some(DowngradeReason::ConcurrencySaturated),
            },
            requires_owner_approval: false,
            reason: format!(
                "Swarm concurrency cap max_parallel={} prevents fan-out; running as single worker",
                caps.max_parallel
            ),
        };
    }

    let five_h_primary = sanitize_pct(pool.primary_headroom_5h_pct);
    let seven_d_primary = sanitize_pct(pool.primary_headroom_7d_pct);
    let aggregate_5h = if pool.aggregate_headroom_5h_pct.is_finite() {
        pool.aggregate_headroom_5h_pct.max(0.0)
    } else {
        0.0
    };

    if pool.healthy_targets == 0 || (five_h_primary < 15.0 && pool.healthy_targets <= 1) {
        return single_decision(
            Some(DowngradeReason::LowQuotaHeadroom),
            format!(
                "Primary 5h headroom ({five_h_primary:.1}%) and healthy target count ({}) cannot sustain fan-out; downgraded to single worker",
                pool.healthy_targets
            ),
        );
    }

    if pool.available_concurrency_slots < 2 {
        return single_decision(
            Some(DowngradeReason::ConcurrencySaturated),
            format!(
                "Only {} concurrency slots available (< 2 required); downgraded to single worker",
                pool.available_concurrency_slots
            ),
        );
    }

    let can_macro_dag = demand.estimated_parts >= 3
        && (demand.requires_heterogeneous_profiles
            || !pool.primary_supports_native_swarm
            || five_h_primary < 35.0)
        && pool.healthy_targets >= 2
        && aggregate_5h >= 60.0;

    let can_native_swarm =
        pool.primary_supports_native_swarm && five_h_primary >= 35.0 && seven_d_primary >= 25.0;

    if demand.requires_heterogeneous_profiles && can_macro_dag {
        return build_macro_dag(
            demand,
            pool,
            caps,
            aggregate_5h,
            "heterogeneous worker profiles",
        );
    }

    if can_native_swarm {
        return build_native_swarm(demand, pool, caps, five_h_primary, seven_d_primary);
    }

    if can_macro_dag {
        let trigger = if pool.primary_supports_native_swarm {
            "primary 5h headroom below 35%"
        } else {
            "primary lacks native swarm support"
        };
        return build_macro_dag(demand, pool, caps, aggregate_5h, trigger);
    }

    let downgrade_reason =
        if !pool.primary_supports_native_swarm && five_h_primary >= 35.0 && seven_d_primary >= 25.0
        {
            DowngradeReason::NativeSwarmUnsupported
        } else {
            DowngradeReason::LowQuotaHeadroom
        };

    let reason = match downgrade_reason {
        DowngradeReason::NativeSwarmUnsupported => format!(
            "Primary target does not support native swarm and pool lacks MacroDag eligibility (parts={}, healthy_targets={}, aggregate_5h={aggregate_5h:.1}%)",
            demand.estimated_parts, pool.healthy_targets
        ),
        DowngradeReason::LowQuotaHeadroom
        | DowngradeReason::NotDecomposable
        | DowngradeReason::ConcurrencySaturated => format!(
            "Primary headroom (5h={five_h_primary:.1}%, 7d={seven_d_primary:.1}%) and pool aggregate ({aggregate_5h:.1}% across {} healthy targets) fell below swarm thresholds; downgraded to single worker",
            pool.healthy_targets
        ),
    };
    single_decision(Some(downgrade_reason), reason)
}

fn single_decision(downgrade_reason: Option<DowngradeReason>, reason: String) -> SwarmDecision {
    SwarmDecision {
        mode: SwarmMode::Single { downgrade_reason },
        requires_owner_approval: false,
        reason,
    }
}

fn build_native_swarm(
    demand: &SwarmDemand,
    pool: &PoolHeadroomSummary,
    caps: &SwarmCaps,
    five_h_primary: f32,
    seven_d_primary: f32,
) -> SwarmDecision {
    let max_parallel = caps
        .max_parallel
        .min(demand.estimated_parts)
        .min(pool.available_concurrency_slots)
        .max(2);
    let base_tokens = base_run_tokens(demand.estimated_tokens, caps.max_run_tokens);
    let min_headroom = five_h_primary.min(seven_d_primary);
    let headroom_ratio = ((min_headroom - 25.0) / 75.0).clamp(0.0, 1.0);
    let scale_factor = 0.5 + 0.5 * headroom_ratio;
    let token_budget = scale_budget(base_tokens, scale_factor).min(caps.max_run_tokens);
    let allow_subagent_model_downgrade = five_h_primary < 60.0;
    let requires_owner_approval = token_budget > caps.ask_owner_token_threshold
        || demand.estimated_parts > caps.ask_owner_agent_threshold
        || max_parallel > caps.ask_owner_agent_threshold;
    SwarmDecision {
        mode: SwarmMode::NativeSwarm {
            max_parallel,
            token_budget,
            allow_subagent_model_downgrade,
        },
        requires_owner_approval,
        reason: format!(
            "NativeSwarm selected: max_parallel={max_parallel}, primary 5h={five_h_primary:.1}%, 7d={seven_d_primary:.1}%, downgrade_subagents={allow_subagent_model_downgrade}"
        ),
    }
}

fn build_macro_dag(
    demand: &SwarmDemand,
    pool: &PoolHeadroomSummary,
    caps: &SwarmCaps,
    aggregate_5h: f32,
    trigger: &str,
) -> SwarmDecision {
    let max_parallel_lanes = caps
        .max_parallel
        .min(pool.healthy_targets)
        .min(demand.estimated_parts)
        .min(pool.available_concurrency_slots)
        .max(2);
    let total_budget = base_run_tokens(demand.estimated_tokens, caps.max_run_tokens);
    let per_lane_token_budget = total_budget / u64::from(max_parallel_lanes);
    let requires_owner_approval = total_budget > caps.ask_owner_token_threshold
        || demand.estimated_parts > caps.ask_owner_agent_threshold
        || max_parallel_lanes > caps.ask_owner_agent_threshold;
    SwarmDecision {
        mode: SwarmMode::MacroDag {
            max_parallel_lanes,
            per_lane_token_budget,
            allow_cross_provider_lanes: true,
        },
        requires_owner_approval,
        reason: format!(
            "MacroDag selected ({trigger}): lanes={max_parallel_lanes}, healthy_targets={}, aggregate_5h={aggregate_5h:.1}%",
            pool.healthy_targets
        ),
    }
}

fn base_run_tokens(estimated_tokens: u64, max_run_tokens: u64) -> u64 {
    if estimated_tokens == 0 {
        max_run_tokens
    } else {
        estimated_tokens.min(max_run_tokens)
    }
}

fn sanitize_pct(value: f32) -> f32 {
    if value.is_finite() {
        value.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "token budgets up to billions fit comfortably within 2^53 mantissa bits of f64 after scaling in [0.5, 1.0]"
)]
fn scale_budget(base_tokens: u64, scale: f32) -> u64 {
    let clamped_scale = f64::from(scale.clamp(0.5, 1.0));
    let scaled = (base_tokens as f64) * clamped_scale;
    scaled.round().clamp(0.0, base_tokens as f64) as u64
}
