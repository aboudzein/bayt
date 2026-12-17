//! Property-based (`proptest`) invariants for `opensecond-compute`:
//! 1. Fail-closed Space isolation: no returned target lacks an explicit grant in `req.space_id`.
//! 2. Hysteresis deadband stability: telemetry strictly inside `(exit, enter)` never flips `Healthy`
//!    or `Draining`.
//! 3. Permutation invariance and determinism across grant, snapshot, and same-priority tier order.
//! 4. Swarm gating safety bounds and owner-approval thresholds.
//! 5. Handoff directive character limit and secret scrubbing.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]
#![allow(clippy::panic, reason = "a panic is a failed test")]

use std::collections::{BTreeMap, BTreeSet};

use opensecond_compute::{
    AccountHealthState, ActorKind, ComputePolicy, ComputeRequest, ComputeTarget, CostClass,
    DriverKind, GitWorktreeSnapshot, HandoffContext, HysteresisConfig, PlanStepSnapshot,
    PolicyTier, PoolHeadroomSummary, QuotaHit, RoutingError, SpaceComputeGrant, SwarmCaps,
    SwarmDemand, SwarmMode, TargetUsageSnapshot, WorkerProfile, advance_health_state,
    build_handoff_directive, decide_swarm_mode, select_compute,
};
use proptest::prelude::*;

fn make_target(idx: usize, driver: DriverKind, supports_native_swarm: bool) -> ComputeTarget {
    ComputeTarget {
        device: format!("node-{}", idx / 2),
        instance_id: format!("inst-{idx}"),
        driver,
        continuation_family: format!("fam-{}", idx % 3),
        model: format!("model-{idx}"),
        options: BTreeMap::new(),
        cost_class: match idx % 3 {
            0 => CostClass::IncludedQuota,
            1 => CostClass::MeteredApi,
            _ => CostClass::LocalFree,
        },
        supports_native_swarm,
        supports_guarded_gate: true,
    }
}

fn driver_strategy() -> impl Strategy<Value = DriverKind> {
    prop_oneof![
        Just(DriverKind::Claude),
        Just(DriverKind::Acp),
        Just(DriverKind::Codex),
        Just(DriverKind::OpenCode),
        Just(DriverKind::Http),
    ]
}

fn rotate_vec<T: Clone>(items: &[T], shift: usize) -> Vec<T> {
    if items.is_empty() {
        return Vec::new();
    }
    let offset = shift % items.len();
    let mut out = items[offset..].to_vec();
    out.extend_from_slice(&items[..offset]);
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn law_1_fail_closed_space_isolation(
        target_space in 1_i64..=4,
        grant_masks in prop::collection::vec((1_i64..=4, 0_usize..4), 0..10),
        u5h in prop::collection::vec(0_u8..=100, 4),
        u7d in prop::collection::vec(0_u8..=100, 4),
        drivers in prop::collection::vec(driver_strategy(), 4),
    ) {
        let tiers: Vec<PolicyTier> = (0..4)
            .map(|i| PolicyTier {
                priority: u16::try_from(i).unwrap(),
                target: make_target(i, drivers[i], i == 0),
                opt_in_only: false,
            })
            .collect();

        let grants: Vec<SpaceComputeGrant> = grant_masks
            .iter()
            .map(|&(space_id, idx)| SpaceComputeGrant {
                space_id,
                device: format!("node-{}", idx / 2),
                instance_id: format!("inst-{idx}"),
            })
            .collect();

        let snapshots: Vec<TargetUsageSnapshot> = (0..4)
            .map(|i| TargetUsageSnapshot {
                device: format!("node-{}", i / 2),
                instance_id: format!("inst-{i}"),
                used_5h_pct: Some(f32::from(u5h[i])),
                used_7d_pct: Some(f32::from(u7d[i])),
                resets_5h_ms: None,
                resets_7d_ms: None,
                active_sessions: 0,
                health: AccountHealthState::Healthy,
            })
            .collect();

        let permitted_in_space: BTreeSet<(String, String)> = grants
            .iter()
            .filter(|g| g.space_id == target_space)
            .map(|g| (g.device.clone(), g.instance_id.clone()))
            .collect();

        let result = select_compute(&ComputeRequest {
            space_id: target_space,
            actor: ActorKind::TaskWorker {
                profile: WorkerProfile::Coding,
                task_id: 77,
            },
            policy: ComputePolicy {
                id: "prop-policy".to_owned(),
                label: "Property policy".to_owned(),
                tiers,
                max_cooldown_ms: 3_600_000,
                allow_cross_provider_handoff: true,
            },
            grants,
            snapshots,
            current_target: None,
            exclude_targets: vec![],
            prefer_low_cost: false,
            swarm_demand: None,
            swarm_caps: SwarmCaps::default(),
            hysteresis: HysteresisConfig::default(),
            now_ms: 1_000_000,
        });

        match result {
            Ok(decision) => {
                let key = (decision.selected.device, decision.selected.instance_id);
                prop_assert!(
                    permitted_in_space.contains(&key),
                    "selected target {:?} lacks SpaceComputeGrant in space {}",
                    key,
                    target_space
                );
            }
            Err(RoutingError::NoPermittedTargetsInSpace { space_id }) => {
                prop_assert_eq!(space_id, target_space);
                prop_assert!(permitted_in_space.is_empty());
            }
            Err(RoutingError::AllPermittedTargetsExhausted { .. }) => {
                prop_assert!(!permitted_in_space.is_empty());
            }
            Err(RoutingError::InvalidPolicy { reason }) => {
                prop_assert!(false, "unexpected InvalidPolicy: {reason}");
            }
        }
    }

    #[test]
    fn law_2_hysteresis_deadband_stability(
        u5h_in_band in 70.1_f32..84.9_f32,
        u7d_in_band in 80.1_f32..89.9_f32,
        now_ms in 10_000_i64..10_000_000,
    ) {
        let cfg = HysteresisConfig::default();
        let snap = TargetUsageSnapshot {
            device: "workstation".to_owned(),
            instance_id: "claude-team".to_owned(),
            used_5h_pct: Some(u5h_in_band),
            used_7d_pct: Some(u7d_in_band),
            resets_5h_ms: Some(now_ms + 1_000_000),
            resets_7d_ms: Some(now_ms + 2_000_000),
            active_sessions: 1,
            health: AccountHealthState::Healthy,
        };

        let next_from_healthy =
            advance_health_state(&AccountHealthState::Healthy, &snap, None, &cfg, now_ms);
        prop_assert_eq!(next_from_healthy, AccountHealthState::Healthy);

        let draining = AccountHealthState::Draining { entered_at_ms: 5_000 };
        let next_from_draining = advance_health_state(&draining, &snap, None, &cfg, now_ms);
        prop_assert_eq!(next_from_draining, draining);
    }

    #[test]
    fn law_3_permutation_invariance_and_determinism(
        shift_grants in 0_usize..10,
        shift_snaps in 0_usize..10,
        shift_tiers in 0_usize..10,
        u5h in prop::collection::vec(0_u8..=94, 4),
    ) {
        let tiers: Vec<PolicyTier> = (0..4)
            .map(|i| PolicyTier {
                priority: 0,
                target: make_target(i, DriverKind::Http, false),
                opt_in_only: false,
            })
            .collect();
        let grants: Vec<SpaceComputeGrant> = (0..4)
            .map(|i| SpaceComputeGrant {
                space_id: 2,
                device: format!("node-{}", i / 2),
                instance_id: format!("inst-{i}"),
            })
            .collect();
        let snapshots: Vec<TargetUsageSnapshot> = (0..4)
            .map(|i| TargetUsageSnapshot {
                device: format!("node-{}", i / 2),
                instance_id: format!("inst-{i}"),
                used_5h_pct: Some(f32::from(u5h[i])),
                used_7d_pct: Some(20.0),
                resets_5h_ms: None,
                resets_7d_ms: None,
                active_sessions: 0,
                health: AccountHealthState::Healthy,
            })
            .collect();

        let base_req = ComputeRequest {
            space_id: 2,
            actor: ActorKind::TeamLead {
                agent_id: "eng-lead".to_owned(),
            },
            policy: ComputePolicy {
                id: "perm-test".to_owned(),
                label: "Permutation".to_owned(),
                tiers: tiers.clone(),
                max_cooldown_ms: 3_600_000,
                allow_cross_provider_handoff: true,
            },
            grants: grants.clone(),
            snapshots: snapshots.clone(),
            current_target: None,
            exclude_targets: vec![],
            prefer_low_cost: false,
            swarm_demand: None,
            swarm_caps: SwarmCaps::default(),
            hysteresis: HysteresisConfig::default(),
            now_ms: 500_000,
        };

        let mut permuted_req = base_req.clone();
        permuted_req.policy.tiers = rotate_vec(&tiers, shift_tiers);
        permuted_req.grants = rotate_vec(&grants, shift_grants);
        permuted_req.snapshots = rotate_vec(&snapshots, shift_snaps);

        let a = select_compute(&base_req);
        let b = select_compute(&permuted_req);
        prop_assert_eq!(a, b);
    }

    #[test]
    fn law_4_swarm_caps_and_approval_invariants(
        decomposable in any::<bool>(),
        ultra_requested in any::<bool>(),
        hetero in any::<bool>(),
        parts in 1_u32..=20,
        est_tokens in 0_u64..=5_000_000,
        native_swarm in any::<bool>(),
        h5 in 0.0_f32..=100.0,
        h7 in 0.0_f32..=100.0,
        healthy in 0_u32..=5,
        slots in 0_u32..=10,
    ) {
        let caps = SwarmCaps::default();
        let demand = SwarmDemand {
            decomposable,
            ultra_requested,
            estimated_parts: parts,
            estimated_tokens: est_tokens,
            requires_heterogeneous_profiles: hetero,
        };
        let pool = PoolHeadroomSummary {
            primary_supports_native_swarm: native_swarm,
            primary_headroom_5h_pct: h5,
            primary_headroom_7d_pct: h7,
            aggregate_headroom_5h_pct: h5 * f32::from(u8::try_from(healthy.max(1)).unwrap()),
            healthy_targets: healthy,
            available_concurrency_slots: slots,
        };

        let dec = decide_swarm_mode(&demand, &pool, &caps);
        match dec.mode {
            SwarmMode::Single { .. } => {
                prop_assert!(!dec.requires_owner_approval);
            }
            SwarmMode::NativeSwarm {
                max_parallel,
                token_budget,
                ..
            } => {
                prop_assert!(decomposable && parts >= 2);
                prop_assert!(max_parallel >= 2 && max_parallel <= caps.max_parallel);
                prop_assert!(token_budget <= caps.max_run_tokens);
                let expected_approval = token_budget > caps.ask_owner_token_threshold
                    || parts > caps.ask_owner_agent_threshold
                    || max_parallel > caps.ask_owner_agent_threshold;
                prop_assert_eq!(dec.requires_owner_approval, expected_approval);
            }
            SwarmMode::MacroDag {
                max_parallel_lanes,
                per_lane_token_budget,
                allow_cross_provider_lanes,
            } => {
                prop_assert!(decomposable && parts >= 3);
                prop_assert!(allow_cross_provider_lanes);
                prop_assert!(max_parallel_lanes >= 2 && max_parallel_lanes <= caps.max_parallel);
                let total = per_lane_token_budget.saturating_mul(u64::from(max_parallel_lanes));
                prop_assert!(total <= caps.max_run_tokens);
            }
        }
    }

    #[test]
    fn law_5_handoff_bound_and_secret_scrubbing(
        max_chars in 600_usize..=14_000,
        note_count in 0_usize..45,
        suffix in "[a-zA-Z0-9]{16,24}",
    ) {
        let dyn_secret = format!("{}{}{}", "sk-", "ant-", suffix);
        let from_target = make_target(0, DriverKind::Claude, true);
        let to_target = make_target(1, DriverKind::Acp, false);

        let notes: Vec<String> = (0..note_count)
            .map(|i| format!("note {i}: key={dyn_secret} {}", "detail ".repeat(20)))
            .collect();

        let directive = build_handoff_directive(&HandoffContext {
            task_id: 500,
            task_title: format!("Task using {dyn_secret}"),
            from_target,
            to_target,
            fence_token: 3,
            quota_hit: QuotaHit {
                kind: "five_hour".to_owned(),
                retry_after_ms: None,
                reset_at_ms: None,
                message: format!("hit {dyn_secret}"),
            },
            worktree: Some(GitWorktreeSnapshot {
                worktree_path: "/var/work/task-500".to_owned(),
                branch: "task/500".to_owned(),
                base_sha: "abc1234".to_owned(),
                head_sha: "def5678".to_owned(),
                staged_files: vec!["src/lib.rs".to_owned()],
                unstaged_diff_stat: " src/lib.rs | 12 +++".repeat(25),
                untracked_files: vec![],
            }),
            plan_steps: vec![PlanStepSnapshot {
                step_id: 1,
                title: "Keep worktree".to_owned(),
                status: "doing".to_owned(),
            }],
            recent_notes: notes,
            max_chars,
        });

        prop_assert!(directive.user_turn_envelope.chars().count() <= max_chars);
        prop_assert!(!directive.user_turn_envelope.contains(&dyn_secret));
    }
}
