//! Space-filtered compute routing and deterministic hysteresis scoring.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::RoutingError;
use crate::hysteresis::{
    AccountHealthState, HysteresisConfig, TargetUsageSnapshot, advance_health_state_with_cap,
    effective_headroom_pct, effective_used_pct,
};
use crate::swarm::{PoolHeadroomSummary, SwarmCaps, SwarmDecision, SwarmDemand, decide_swarm_mode};
use crate::types::{
    ActorKind, ComputePolicy, ComputeTarget, CostClass, PolicyTier, SpaceComputeGrant,
};

const RESET_PROXIMITY_HORIZON_MS: i64 = 3_600_000;

/// Full zero-I/O routing input supplied by the server coordinator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ComputeRequest {
    /// Requesting Space identifier. Only targets explicitly granted to this Space are eligible.
    pub space_id: i64,
    /// Team Lead or stateless Task Worker requesting execution.
    pub actor: ActorKind,
    /// Ordered cross-provider fallback policy.
    pub policy: ComputePolicy,
    /// Explicit `ReBAC` grants hydrated for the workspace.
    pub grants: Vec<SpaceComputeGrant>,
    /// Latest usage, health, and active-session snapshots per `(device, instance_id)`.
    pub snapshots: Vec<TargetUsageSnapshot>,
    /// Active `(device, instance_id)` target for an ongoing session or turn, if any.
    pub current_target: Option<(String, String)>,
    /// Targets explicitly excluded for this turn (for example, after an unrecoverable error).
    pub exclude_targets: Vec<(String, String)>,
    /// Increases cost penalty on metered and included-quota targets relative to local models.
    pub prefer_low_cost: bool,
    /// Optional task decomposition demand triggering swarm topology gating.
    pub swarm_demand: Option<SwarmDemand>,
    /// Safety caps applied when `swarm_demand` is present.
    pub swarm_caps: SwarmCaps,
    /// Quota hysteresis thresholds and sticky cache bonus.
    pub hysteresis: HysteresisConfig,
    /// Caller-supplied deterministic Unix timestamp in milliseconds.
    pub now_ms: i64,
}

/// Selected compute target, deterministic score, handoff flags, and optional swarm decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ComputeDecision {
    /// Winning target selected by scoring and tie-breaking.
    pub selected: ComputeTarget,
    /// Deterministic score awarded to `selected`.
    pub score: f32,
    /// Whether `selected` shares the `continuation_family` of `current_target`.
    pub same_family_as_current: bool,
    /// Whether moving from `current_target` to `selected` crosses incompatible engine families.
    pub requires_cross_engine_handoff: bool,
    /// Computed swarm topology when `ComputeRequest::swarm_demand` was supplied.
    pub swarm: Option<SwarmDecision>,
}

#[derive(Clone)]
struct EvaluatedCandidate<'a> {
    tier: &'a PolicyTier,
    is_current: bool,
    five_h_headroom: f32,
    seven_d_headroom: f32,
    score: f32,
}

enum CandidateBucket<'a> {
    Primary(EvaluatedCandidate<'a>),
    DrainingFallback(EvaluatedCandidate<'a>),
}

/// Selects the highest-scoring Space-permitted target from `req.policy` using quota hysteresis,
/// sticky prompt-cache weighting, and optional swarm topology gating.
///
/// # Errors
/// - [`RoutingError::InvalidPolicy`] if `req.policy` or `req.hysteresis` violates structural rules.
/// - [`RoutingError::NoPermittedTargetsInSpace`] if zero tiers in `req.policy` match a grant for
///   `req.space_id`.
/// - [`RoutingError::AllPermittedTargetsExhausted`] if permitted tiers exist, but every candidate
///   is excluded, unavailable, cooling down, probing at capacity, or at/above `hard_stop_pct`.
pub fn select_compute(req: &ComputeRequest) -> Result<ComputeDecision, RoutingError> {
    validate_policy(&req.policy)?;
    req.hysteresis.validate()?;

    let permitted_keys: BTreeSet<(&str, &str)> = req
        .grants
        .iter()
        .filter(|grant| grant.space_id == req.space_id)
        .map(|grant| (grant.device.as_str(), grant.instance_id.as_str()))
        .collect();

    let permitted_tiers: Vec<&PolicyTier> = req
        .policy
        .tiers
        .iter()
        .filter(|tier| permitted_keys.contains(&tier.target.target_key()))
        .collect();

    if permitted_tiers.is_empty() {
        return Err(RoutingError::NoPermittedTargetsInSpace {
            space_id: req.space_id,
        });
    }

    let snapshot_map: BTreeMap<(&str, &str), &TargetUsageSnapshot> = req
        .snapshots
        .iter()
        .map(|snap| ((snap.device.as_str(), snap.instance_id.as_str()), snap))
        .collect();

    let excluded_keys: BTreeSet<(&str, &str)> = req
        .exclude_targets
        .iter()
        .map(|(device, instance)| (device.as_str(), instance.as_str()))
        .collect();

    let current_key = req
        .current_target
        .as_ref()
        .map(|(device, instance)| (device.as_str(), instance.as_str()));

    let current_family = current_key.and_then(|key| {
        req.policy
            .tiers
            .iter()
            .find(|tier| tier.target.target_key() == key)
            .map(|tier| tier.target.continuation_family.as_str())
    });

    let mut earliest_recovery_ms: Option<i64> = None;
    let mut primary_candidates: Vec<EvaluatedCandidate<'_>> = Vec::new();
    let mut draining_fallbacks: Vec<EvaluatedCandidate<'_>> = Vec::new();
    let mut healthy_pool_by_key: BTreeMap<(&str, &str), (f32, u32)> = BTreeMap::new();

    for &tier in &permitted_tiers {
        if let Some(bucket) = evaluate_tier(
            tier,
            current_key,
            current_family,
            &excluded_keys,
            &snapshot_map,
            req,
            &mut earliest_recovery_ms,
            &mut healthy_pool_by_key,
        ) {
            match bucket {
                CandidateBucket::Primary(candidate) => primary_candidates.push(candidate),
                CandidateBucket::DrainingFallback(candidate) => draining_fallbacks.push(candidate),
            }
        }
    }

    let pool = if primary_candidates.is_empty() {
        &mut draining_fallbacks
    } else {
        &mut primary_candidates
    };
    let winner = select_winner(pool, earliest_recovery_ms)?;
    let (same_family_as_current, requires_cross_engine_handoff) =
        compute_family_flags(current_key, current_family, winner);

    let swarm = req
        .swarm_demand
        .as_ref()
        .map(|demand| build_swarm_decision(demand, winner, &healthy_pool_by_key, &req.swarm_caps));

    Ok(ComputeDecision {
        selected: winner.tier.target.clone(),
        score: winner.score,
        same_family_as_current,
        requires_cross_engine_handoff,
        swarm,
    })
}

fn select_winner<'a>(
    pool: &'a mut [EvaluatedCandidate<'a>],
    earliest_recovery_ms: Option<i64>,
) -> Result<&'a EvaluatedCandidate<'a>, RoutingError> {
    if pool.is_empty() {
        return Err(RoutingError::AllPermittedTargetsExhausted {
            earliest_recovery_ms,
        });
    }
    pool.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.tier.priority.cmp(&right.tier.priority))
            .then_with(|| left.tier.target.device.cmp(&right.tier.target.device))
            .then_with(|| {
                left.tier
                    .target
                    .instance_id
                    .cmp(&right.tier.target.instance_id)
            })
    });
    Ok(&pool[0])
}

fn compute_family_flags(
    current_key: Option<(&str, &str)>,
    current_family: Option<&str>,
    winner: &EvaluatedCandidate<'_>,
) -> (bool, bool) {
    match current_key {
        None => (false, false),
        Some(_) if winner.is_current => (true, false),
        Some(_) => {
            let same = current_family
                .is_some_and(|family| family == winner.tier.target.continuation_family);
            (same, !same)
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "evaluates one candidate tier against Space exclusions, snapshots, and pool accumulators"
)]
fn evaluate_tier<'a>(
    tier: &'a PolicyTier,
    current_key: Option<(&str, &str)>,
    current_family: Option<&str>,
    excluded_keys: &BTreeSet<(&str, &str)>,
    snapshot_map: &BTreeMap<(&str, &str), &TargetUsageSnapshot>,
    req: &ComputeRequest,
    earliest_recovery_ms: &mut Option<i64>,
    healthy_pool_by_key: &mut BTreeMap<(&'a str, &'a str), (f32, u32)>,
) -> Option<CandidateBucket<'a>> {
    let key = tier.target.target_key();
    let is_current = current_key == Some(key);

    if excluded_keys.contains(&key) {
        return None;
    }
    if tier.opt_in_only && !is_current {
        return None;
    }
    if matches!(req.actor, ActorKind::TaskWorker { .. }) && !tier.target.supports_guarded_gate {
        return None;
    }
    if !req.policy.allow_cross_provider_handoff
        && !is_current
        && let Some(family) = current_family
        && tier.target.continuation_family != family
    {
        return None;
    }

    let default_snapshot;
    let snapshot = if let Some(&snap) = snapshot_map.get(&key) {
        snap
    } else {
        default_snapshot = default_snapshot_for(&tier.target);
        &default_snapshot
    };

    let effective_health = advance_health_state_with_cap(
        &snapshot.health,
        snapshot,
        None,
        &req.hysteresis,
        req.now_ms,
        req.policy.max_cooldown_ms,
    );

    let five_h_used = effective_used_pct(snapshot.used_5h_pct, snapshot.resets_5h_ms, req.now_ms);
    let seven_d_used = effective_used_pct(snapshot.used_7d_pct, snapshot.resets_7d_ms, req.now_ms);
    let five_h_headroom =
        effective_headroom_pct(snapshot.used_5h_pct, snapshot.resets_5h_ms, req.now_ms);
    let seven_d_headroom =
        effective_headroom_pct(snapshot.used_7d_pct, snapshot.resets_7d_ms, req.now_ms);

    if !is_candidate_eligible(
        &effective_health,
        snapshot,
        is_current,
        five_h_used,
        seven_d_used,
        req,
        earliest_recovery_ms,
    ) {
        return None;
    }

    if matches!(effective_health, AccountHealthState::Healthy) {
        healthy_pool_by_key
            .entry(key)
            .or_insert((five_h_headroom, snapshot.active_sessions));
    }

    let score = compute_score(
        tier,
        &effective_health,
        five_h_headroom,
        seven_d_headroom,
        snapshot.resets_5h_ms,
        snapshot.active_sessions,
        is_current,
        req,
    );

    let candidate = EvaluatedCandidate {
        tier,
        is_current,
        five_h_headroom,
        seven_d_headroom,
        score,
    };

    match effective_health {
        AccountHealthState::Healthy | AccountHealthState::Recovering { .. } => {
            Some(CandidateBucket::Primary(candidate))
        }
        AccountHealthState::Draining { .. } if is_current => {
            Some(CandidateBucket::Primary(candidate))
        }
        AccountHealthState::Draining { .. } => {
            record_future_reset(earliest_recovery_ms, snapshot.resets_5h_ms, req.now_ms);
            record_future_reset(earliest_recovery_ms, snapshot.resets_7d_ms, req.now_ms);
            Some(CandidateBucket::DrainingFallback(candidate))
        }
        AccountHealthState::CoolingDown { .. } | AccountHealthState::Unavailable { .. } => None,
    }
}

fn default_snapshot_for(target: &ComputeTarget) -> TargetUsageSnapshot {
    TargetUsageSnapshot {
        device: target.device.clone(),
        instance_id: target.instance_id.clone(),
        used_5h_pct: None,
        used_7d_pct: None,
        resets_5h_ms: None,
        resets_7d_ms: None,
        active_sessions: 0,
        health: AccountHealthState::Healthy,
    }
}

fn is_candidate_eligible(
    effective_health: &AccountHealthState,
    snapshot: &TargetUsageSnapshot,
    is_current: bool,
    five_h_used: f32,
    seven_d_used: f32,
    req: &ComputeRequest,
    earliest_recovery_ms: &mut Option<i64>,
) -> bool {
    match effective_health {
        AccountHealthState::Unavailable { .. } => return false,
        AccountHealthState::CoolingDown { until_ms, .. } => {
            if *until_ms > req.now_ms {
                record_recovery(earliest_recovery_ms, *until_ms);
            }
            return false;
        }
        AccountHealthState::Recovering { until_ms }
            if !is_current && snapshot.active_sessions >= req.hysteresis.max_probe_concurrency =>
        {
            if *until_ms > req.now_ms {
                record_recovery(earliest_recovery_ms, *until_ms);
            }
            return false;
        }
        AccountHealthState::Healthy
        | AccountHealthState::Draining { .. }
        | AccountHealthState::Recovering { .. } => {}
    }

    if five_h_used >= req.hysteresis.hard_stop_pct || seven_d_used >= req.hysteresis.hard_stop_pct {
        record_future_reset(earliest_recovery_ms, snapshot.resets_5h_ms, req.now_ms);
        record_future_reset(earliest_recovery_ms, snapshot.resets_7d_ms, req.now_ms);
        return false;
    }

    true
}

fn build_swarm_decision(
    demand: &SwarmDemand,
    winner: &EvaluatedCandidate<'_>,
    healthy_pool_by_key: &BTreeMap<(&str, &str), (f32, u32)>,
    caps: &SwarmCaps,
) -> SwarmDecision {
    let healthy_targets = u32::try_from(healthy_pool_by_key.len()).unwrap_or(u32::MAX);
    let aggregate_headroom_5h_pct: f32 = healthy_pool_by_key
        .values()
        .map(|(headroom, _)| *headroom)
        .sum();
    let available_concurrency_slots: u32 = healthy_pool_by_key
        .values()
        .map(|(_, active)| caps.max_parallel.saturating_sub(*active))
        .fold(0_u32, u32::saturating_add);

    let summary = PoolHeadroomSummary {
        primary_supports_native_swarm: winner.tier.target.supports_native_swarm,
        primary_headroom_5h_pct: winner.five_h_headroom,
        primary_headroom_7d_pct: winner.seven_d_headroom,
        aggregate_headroom_5h_pct,
        healthy_targets,
        available_concurrency_slots,
    };
    decide_swarm_mode(demand, &summary, caps)
}

fn validate_policy(policy: &ComputePolicy) -> Result<(), RoutingError> {
    if policy.id.trim().is_empty() {
        return Err(RoutingError::InvalidPolicy {
            reason: "policy.id must not be empty".to_owned(),
        });
    }
    if policy.tiers.is_empty() {
        return Err(RoutingError::InvalidPolicy {
            reason: "policy.tiers must contain at least one tier".to_owned(),
        });
    }
    if policy.max_cooldown_ms <= 0 {
        return Err(RoutingError::InvalidPolicy {
            reason: "policy.max_cooldown_ms must be positive".to_owned(),
        });
    }
    for (idx, tier) in policy.tiers.iter().enumerate() {
        if tier.target.device.trim().is_empty()
            || tier.target.instance_id.trim().is_empty()
            || tier.target.model.trim().is_empty()
            || tier.target.continuation_family.trim().is_empty()
        {
            return Err(RoutingError::InvalidPolicy {
                reason: format!(
                    "policy tier {idx} must specify non-empty device, instance_id, model, and continuation_family"
                ),
            });
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    clippy::cast_precision_loss,
    reason = "scoring formula mirrors the compute routing ADR and operates on small bounded counts and millisecond deltas"
)]
fn compute_score(
    tier: &PolicyTier,
    health: &AccountHealthState,
    five_h_headroom: f32,
    seven_d_headroom: f32,
    resets_5h_ms: Option<i64>,
    active_sessions: u32,
    is_current: bool,
    req: &ComputeRequest,
) -> f32 {
    let tier_weight = 200.0 - f32::from(tier.priority) * 65.0;
    let state_weight = match health {
        AccountHealthState::Healthy => 10.0,
        AccountHealthState::Recovering { .. } => -10.0,
        AccountHealthState::Draining { .. } => -25.0,
        AccountHealthState::CoolingDown { .. } | AccountHealthState::Unavailable { .. } => -100.0,
    };
    let headroom_bonus = five_h_headroom.min(seven_d_headroom) * 0.40;
    let reset_proximity = if five_h_headroom > 0.0
        && let Some(reset_at) = resets_5h_ms
        && reset_at > req.now_ms
    {
        let remaining_ms = reset_at - req.now_ms;
        if remaining_ms < RESET_PROXIMITY_HORIZON_MS {
            let ratio = 1.0 - (remaining_ms as f32 / RESET_PROXIMITY_HORIZON_MS as f32);
            (8.0 * ratio).clamp(0.0, 8.0)
        } else {
            0.0
        }
    } else {
        0.0
    };
    let sticky_bonus = if is_current
        && matches!(
            health,
            AccountHealthState::Healthy | AccountHealthState::Draining { .. }
        ) {
        req.hysteresis.sticky_bonus
    } else {
        0.0
    };
    let concurrency_penalty = (active_sessions as f32) * 4.0;
    let cost_penalty = match (tier.target.cost_class, req.prefer_low_cost) {
        (CostClass::LocalFree, _) | (CostClass::IncludedQuota, false) => 0.0,
        (CostClass::IncludedQuota, true) => 4.0,
        (CostClass::MeteredApi, false) => 6.0,
        (CostClass::MeteredApi, true) => 18.0,
    };

    tier_weight + state_weight + headroom_bonus + reset_proximity + sticky_bonus
        - concurrency_penalty
        - cost_penalty
}

fn record_future_reset(slot: &mut Option<i64>, reset_ms: Option<i64>, now_ms: i64) {
    if let Some(ts) = reset_ms
        && ts > now_ms
    {
        record_recovery(slot, ts);
    }
}

fn record_recovery(slot: &mut Option<i64>, candidate_ms: i64) {
    *slot = Some(slot.map_or(candidate_ms, |existing| existing.min(candidate_ms)));
}
