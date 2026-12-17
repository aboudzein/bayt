//! Step-by-step walkthrough of `opensecond-compute`:
//!
//! 1. Fail-closed Space compute grants across `space:engineering` (id 2) and
//!    `space:client-northwind` (id 3).
//! 2. Cross-provider fallback selection (`Claude -> ACP -> Codex -> Local`) and sticky cache bonus.
//! 3. Five-state quota hysteresis deadband (`85% -> 70%`) and cooldown recovery (`15m -> 30m -> 60m`).
//! 4. Quota-aware swarm gating (`NativeSwarm`, `MacroDag`, `Single` downgrade, owner approval).
//! 5. Lossless cross-engine `HandoffDirective` preserving worktree and plan state without leaking keys.
//!
//! Run with `cargo run -p opensecond-compute --example walkthrough`.

use std::collections::BTreeMap;
use std::error::Error;

use opensecond_compute::{
    AccountHealthState, ActorKind, ComputeDirective, ComputePolicy, ComputeRequest, ComputeTarget,
    CostClass, DriverKind, GitWorktreeSnapshot, HandoffContext, HysteresisConfig, PlanStepSnapshot,
    PolicyTier, QuotaHit, RoutingError, SpaceComputeGrant, SwarmCaps, SwarmDemand,
    TargetUsageSnapshot, WorkerProfile, advance_health_state, build_handoff_directive,
    select_compute,
};

type Res<T> = Result<T, Box<dyn Error>>;

fn target(
    device: &str,
    instance_id: &str,
    driver: DriverKind,
    family: &str,
    model: &str,
    cost_class: CostClass,
    supports_native_swarm: bool,
) -> ComputeTarget {
    ComputeTarget {
        device: device.to_owned(),
        instance_id: instance_id.to_owned(),
        driver,
        continuation_family: family.to_owned(),
        model: model.to_owned(),
        options: BTreeMap::new(),
        cost_class,
        supports_native_swarm,
        supports_guarded_gate: true,
    }
}

fn demo_policy() -> ComputePolicy {
    ComputePolicy {
        id: "coding-cross-provider".to_owned(),
        label: "Coding cross-provider".to_owned(),
        tiers: vec![
            PolicyTier {
                priority: 0,
                target: target(
                    "workstation",
                    "claude-team",
                    DriverKind::Claude,
                    "claude",
                    "claude-opus-4-6",
                    CostClass::IncludedQuota,
                    true,
                ),
                opt_in_only: false,
            },
            PolicyTier {
                priority: 1,
                target: target(
                    "workstation",
                    "acp",
                    DriverKind::Acp,
                    "acp-gemini",
                    "gemini-pro",
                    CostClass::IncludedQuota,
                    false,
                ),
                opt_in_only: false,
            },
            PolicyTier {
                priority: 2,
                target: target(
                    "workstation",
                    "codex-pro",
                    DriverKind::Codex,
                    "codex",
                    "gpt-5-codex",
                    CostClass::MeteredApi,
                    false,
                ),
                opt_in_only: false,
            },
            PolicyTier {
                priority: 3,
                target: target(
                    "workstation",
                    "local-coder",
                    DriverKind::OpenCode,
                    "local-opencode",
                    "qwen3-coder-32b",
                    CostClass::LocalFree,
                    false,
                ),
                opt_in_only: false,
            },
        ],
        max_cooldown_ms: 3_600_000,
        allow_cross_provider_handoff: true,
    }
}

fn engineering_grants() -> Vec<SpaceComputeGrant> {
    ["claude-team", "acp", "codex-pro", "local-coder"]
        .into_iter()
        .map(|instance_id| SpaceComputeGrant {
            space_id: 2,
            device: "workstation".to_owned(),
            instance_id: instance_id.to_owned(),
        })
        .collect()
}

fn snapshot(
    instance_id: &str,
    five_h_used_pct: f32,
    seven_d_used_pct: f32,
    active_sessions: u32,
    health: AccountHealthState,
) -> TargetUsageSnapshot {
    TargetUsageSnapshot {
        device: "workstation".to_owned(),
        instance_id: instance_id.to_owned(),
        used_5h_pct: Some(five_h_used_pct),
        used_7d_pct: Some(seven_d_used_pct),
        resets_5h_ms: None,
        resets_7d_ms: None,
        active_sessions,
        health,
    }
}

fn act_1_space_isolation(policy: &ComputePolicy) -> Res<()> {
    println!("\n-- 1. Space isolation (fail-closed) --");
    let client_request = ComputeRequest {
        space_id: 3,
        actor: ActorKind::TeamLead {
            agent_id: "northwind-liaison".to_owned(),
        },
        policy: policy.clone(),
        grants: engineering_grants(),
        snapshots: vec![],
        current_target: None,
        exclude_targets: vec![],
        prefer_low_cost: false,
        swarm_demand: None,
        swarm_caps: SwarmCaps::default(),
        hysteresis: HysteresisConfig::default(),
        now_ms: 1_000_000,
    };

    let err = select_compute(&client_request)
        .err()
        .ok_or("expected Space 3 with no grants to fail closed")?;
    assert_eq!(err, RoutingError::NoPermittedTargetsInSpace { space_id: 3 });
    println!("space 3 (no grants) -> {err}");
    Ok(())
}

fn act_2_hysteresis_walk() {
    println!("\n-- 2. Quota hysteresis deadband & cooldown progression --");
    let cfg = HysteresisConfig::default();
    let base = snapshot("claude-team", 84.0, 40.0, 0, AccountHealthState::Healthy);

    let s1 = advance_health_state(&AccountHealthState::Healthy, &base, None, &cfg, 100_000);
    println!("5h=84.0% from Healthy  -> {s1:?}");

    let u85 = snapshot("claude-team", 85.0, 40.0, 0, s1.clone());
    let s2 = advance_health_state(&s1, &u85, None, &cfg, 200_000);
    println!("5h=85.0% (enter)       -> {s2:?}");

    let u76 = snapshot("claude-team", 76.0, 40.0, 0, s2.clone());
    let s3 = advance_health_state(&s2, &u76, None, &cfg, 300_000);
    println!("5h=76.0% (in deadband) -> {s3:?}");

    let u70 = snapshot("claude-team", 70.0, 40.0, 0, s3.clone());
    let s4 = advance_health_state(&s3, &u70, None, &cfg, 400_000);
    println!("5h=70.0% (exit)        -> {s4:?}");

    let hit = QuotaHit {
        kind: "five_hour".to_owned(),
        retry_after_ms: None,
        reset_at_ms: None,
        message: "5h window exhausted".to_owned(),
    };
    let c1 = advance_health_state(&s4, &u70, Some(&hit), &cfg, 1_000_000);
    let c2 = advance_health_state(&c1, &u70, Some(&hit), &cfg, 1_000_000);
    let c3 = advance_health_state(&c2, &u70, Some(&hit), &cfg, 1_000_000);
    println!("hit #1 until_ms={} (15m)", cooldown_until(&c1));
    println!("hit #2 until_ms={} (30m)", cooldown_until(&c2));
    println!("hit #3 until_ms={} (60m)", cooldown_until(&c3));

    let recovering = advance_health_state(&c1, &u70, None, &cfg, 1_900_000);
    println!("at 1_900_000ms         -> {recovering:?}");
    let recovered = advance_health_state(&recovering, &u70, None, &cfg, 2_200_000);
    println!("at 2_200_000ms (+5m)   -> {recovered:?}");
}

fn cooldown_until(state: &AccountHealthState) -> i64 {
    match state {
        AccountHealthState::CoolingDown { until_ms, .. } => *until_ms,
        _ => 0,
    }
}

fn act_3_routing_and_swarm(policy: &ComputePolicy) -> Res<()> {
    println!("\n-- 3. Routing + quota-aware swarm gating --");
    let grants = engineering_grants();

    // Case A: Healthy primary -> NativeSwarm.
    let healthy_snaps = vec![
        snapshot("claude-team", 25.0, 20.0, 0, AccountHealthState::Healthy),
        snapshot("acp", 10.0, 10.0, 0, AccountHealthState::Healthy),
        snapshot("codex-pro", 15.0, 15.0, 0, AccountHealthState::Healthy),
        snapshot("local-coder", 0.0, 0.0, 0, AccountHealthState::Healthy),
    ];
    let dec_a = select_compute(&ComputeRequest {
        space_id: 2,
        actor: ActorKind::TaskWorker {
            profile: WorkerProfile::Coding,
            task_id: 412,
        },
        policy: policy.clone(),
        grants: grants.clone(),
        snapshots: healthy_snaps,
        current_target: None,
        exclude_targets: vec![],
        prefer_low_cost: false,
        swarm_demand: Some(SwarmDemand {
            decomposable: true,
            ultra_requested: true,
            estimated_parts: 3,
            estimated_tokens: 900_000,
            requires_heterogeneous_profiles: false,
        }),
        swarm_caps: SwarmCaps::default(),
        hysteresis: HysteresisConfig::default(),
        now_ms: 5_000_000,
    })?;
    println!(
        "healthy pool -> selected={} ({:?}), score={:.2}, swarm={:?}",
        dec_a.selected.instance_id, dec_a.selected.driver, dec_a.score, dec_a.swarm
    );

    // Case B: Claude hits 5h cooldown -> failover to ACP with MacroDag across remaining pool.
    let degraded_snaps = vec![
        snapshot(
            "claude-team",
            100.0,
            40.0,
            0,
            AccountHealthState::CoolingDown {
                until_ms: 5_900_000,
                reason: "five_hour".to_owned(),
                consecutive_hits: 1,
            },
        ),
        snapshot("acp", 20.0, 15.0, 0, AccountHealthState::Healthy),
        snapshot("codex-pro", 25.0, 20.0, 0, AccountHealthState::Healthy),
        snapshot("local-coder", 0.0, 0.0, 0, AccountHealthState::Healthy),
    ];
    let dec_b = select_compute(&ComputeRequest {
        space_id: 2,
        actor: ActorKind::TaskWorker {
            profile: WorkerProfile::Coding,
            task_id: 412,
        },
        policy: policy.clone(),
        grants,
        snapshots: degraded_snaps,
        current_target: Some(("workstation".to_owned(), "claude-team".to_owned())),
        exclude_targets: vec![],
        prefer_low_cost: false,
        swarm_demand: Some(SwarmDemand {
            decomposable: true,
            ultra_requested: true,
            estimated_parts: 3,
            estimated_tokens: 1_200_000,
            requires_heterogeneous_profiles: false,
        }),
        swarm_caps: SwarmCaps::default(),
        hysteresis: HysteresisConfig::default(),
        now_ms: 5_000_000,
    })?;
    let directive = ComputeDirective::from_decision(
        "dir-01j9k8",
        2,
        ActorKind::TaskWorker {
            profile: WorkerProfile::Coding,
            task_id: 412,
        },
        &dec_b,
        Some(7),
        400_000,
        true,
    );
    println!(
        "failover     -> selected={} ({:?}), cross_engine={}, swarm={:?}",
        directive.target.instance_id,
        directive.target.driver,
        dec_b.requires_cross_engine_handoff,
        directive.swarm_budget
    );
    Ok(())
}

fn act_4_cross_engine_handoff(policy: &ComputePolicy) {
    println!("\n-- 4. Lossless cross-engine handoff --");
    let demo_token = ["sk-ant-", "demo0123456789abcdef"].concat();
    let claude = policy.tiers[0].target.clone();
    let acp = policy.tiers[1].target.clone();

    let handoff = build_handoff_directive(&HandoffContext {
        task_id: 412,
        task_title: "Migrate compute router".to_owned(),
        from_target: claude,
        to_target: acp,
        fence_token: 7,
        quota_hit: QuotaHit {
            kind: "five_hour".to_owned(),
            retry_after_ms: None,
            reset_at_ms: Some(5_900_000),
            message: format!("API error using token {demo_token}"),
        },
        worktree: Some(GitWorktreeSnapshot {
            worktree_path: "/var/work/task-412".to_owned(),
            branch: "task/412-compute-cutover".to_owned(),
            base_sha: "97bca58".to_owned(),
            head_sha: "a1b2c3d".to_owned(),
            staged_files: vec!["src/router.rs".to_owned()],
            unstaged_diff_stat: " src/hysteresis.rs | 42 ++++++++".to_owned(),
            untracked_files: vec!["tests/scenarios.rs".to_owned()],
        }),
        plan_steps: vec![
            PlanStepSnapshot {
                step_id: 1,
                title: "Implement hysteresis scorer".to_owned(),
                status: "done".to_owned(),
            },
            PlanStepSnapshot {
                step_id: 2,
                title: "Wire swarm gating".to_owned(),
                status: "doing".to_owned(),
            },
            PlanStepSnapshot {
                step_id: 3,
                title: "Run full test suite".to_owned(),
                status: "todo".to_owned(),
            },
        ],
        recent_notes: vec![format!("Checked auth header Bearer {demo_token}")],
        max_chars: 12_000,
    });

    assert!(!handoff.user_turn_envelope.contains(&demo_token));
    println!(
        "handoff {} -> {} fence={} chars={}",
        handoff.from_target.1,
        handoff.to_target.1,
        handoff.fence_token,
        handoff.user_turn_envelope.chars().count()
    );
    println!("{}", handoff.user_turn_envelope);
}

fn main() -> Res<()> {
    println!("=== opensecond-compute walkthrough ===");
    let policy = demo_policy();
    act_1_space_isolation(&policy)?;
    act_2_hysteresis_walk();
    act_3_routing_and_swarm(&policy)?;
    act_4_cross_engine_handoff(&policy);
    Ok(())
}
