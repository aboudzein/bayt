# `opensecond-compute`

**Zero-I/O compute routing, Space-scoped compute grants, quota hysteresis scoring, deterministic swarm gating, and lossless cross-engine handoff directives.**

All compute consumers — persistent Space-scoped Team Leads (`TeamLead`) and stateless Task Workers (`TaskWorker`) — resolve through one pure decision engine. Channels hold no model binding; Spaces grant explicit `(device, instance_id)` access; accounts transition through a five-state hysteresis machine instead of thrashing around hard percentage cutoffs; parallel fan-out scales with live quota headroom; and cross-engine quota hits carry git worktrees and task plan checklists across provider boundaries without losing progress.

## Input -> what happens -> output

- **Input.** A [`ComputeRequest`](src/router.rs): the requesting `space_id`, the [`ActorKind`](src/types.rs), an ordered cross-provider [`ComputePolicy`](src/types.rs), explicit [`SpaceComputeGrant`](src/types.rs) entries hydrated from `opensecond-rebac`, [`TargetUsageSnapshot`](src/hysteresis.rs) telemetry, optional [`SwarmDemand`](src/swarm.rs) + [`SwarmCaps`](src/swarm.rs), [`HysteresisConfig`](src/hysteresis.rs), and an explicit caller timestamp `now_ms`.
- **What happens.** [`select_compute`](src/router.rs) validates the policy, discards every tier lacking an explicit grant for `space_id` (failing closed with `NoPermittedTargetsInSpace`), advances account health through [`advance_health_state`](src/hysteresis.rs), scores eligible candidates with sticky prompt-cache weighting (`+12.0`) and concurrency/cost penalties, and calls [`decide_swarm_mode`](src/swarm.rs) (`Single`, `NativeSwarm`, or `MacroDag`) when parallel decomposition is requested. On a mid-task cross-engine failover, [`build_handoff_directive`](src/handoff.rs) renders a secret-scrubbed, character-bounded `[Handoff]` first user turn preserving worktree state and checklist steps.
- **Output.** A [`ComputeDecision`](src/router.rs) (convertible into an authoritative [`ComputeDirective`](src/types.rs)) or a [`HandoffDirective`](src/handoff.rs).

## Use it

```rust
use std::collections::BTreeMap;
use opensecond_compute::{
    AccountHealthState, ActorKind, ComputeDirective, ComputePolicy, ComputeRequest,
    ComputeTarget, CostClass, DriverKind, HysteresisConfig, PolicyTier, SpaceComputeGrant,
    SwarmCaps, SwarmDemand, SwarmMode, TargetUsageSnapshot, WorkerProfile, select_compute,
};

let claude = ComputeTarget {
    device: "workstation".to_owned(),
    instance_id: "claude-team".to_owned(),
    driver: DriverKind::Claude,
    continuation_family: "claude".to_owned(),
    model: "claude-opus-4-6".to_owned(),
    options: BTreeMap::new(),
    cost_class: CostClass::IncludedQuota,
    supports_native_swarm: true,
    supports_guarded_gate: true,
};
let acp = ComputeTarget {
    device: "workstation".to_owned(),
    instance_id: "acp".to_owned(),
    driver: DriverKind::Acp,
    continuation_family: "acp-gemini".to_owned(),
    model: "gemini-pro".to_owned(),
    options: BTreeMap::new(),
    cost_class: CostClass::IncludedQuota,
    supports_native_swarm: false,
    supports_guarded_gate: true,
};

let decision = select_compute(&ComputeRequest {
    space_id: 2,
    actor: ActorKind::TaskWorker { profile: WorkerProfile::Coding, task_id: 412 },
    policy: ComputePolicy {
        id: "coding-cross-provider".to_owned(),
        label: "Coding cross-provider".to_owned(),
        tiers: vec![
            PolicyTier { priority: 0, target: claude, opt_in_only: false },
            PolicyTier { priority: 1, target: acp, opt_in_only: false },
        ],
        max_cooldown_ms: 3_600_000,
        allow_cross_provider_handoff: true,
    },
    grants: vec![
        SpaceComputeGrant {
            space_id: 2,
            device: "workstation".to_owned(),
            instance_id: "claude-team".to_owned(),
        },
        SpaceComputeGrant {
            space_id: 2,
            device: "workstation".to_owned(),
            instance_id: "acp".to_owned(),
        },
    ],
    snapshots: vec![TargetUsageSnapshot {
        device: "workstation".to_owned(),
        instance_id: "claude-team".to_owned(),
        used_5h_pct: Some(25.0),
        used_7d_pct: Some(20.0),
        resets_5h_ms: None,
        resets_7d_ms: None,
        active_sessions: 0,
        health: AccountHealthState::Healthy,
    }],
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
    now_ms: 1_000_000,
})?;

assert_eq!(decision.selected.instance_id, "claude-team");
assert!(matches!(
    decision.swarm.as_ref().map(|s| &s.mode),
    Some(SwarmMode::NativeSwarm { max_parallel: 3, allow_subagent_model_downgrade: false, .. })
));

let directive = ComputeDirective::from_decision(
    "dir-01",
    2,
    ActorKind::TaskWorker { profile: WorkerProfile::Coding, task_id: 412 },
    &decision,
    Some(7),
    400_000,
    true,
);
assert!(directive.strict_directive);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `RoutingError` (`NoPermittedTargetsInSpace`, `AllPermittedTargetsExhausted`, `InvalidPolicy`) |
| 2 | [`src/types.rs`](src/types.rs) | `ActorKind`, `WorkerProfile`, `PrincipalKind`, `DriverKind`, `CostClass`, `ComputeTarget`, `PolicyTier`, `ComputePolicy`, `SpaceComputeGrant`, `ComputeDirective` |
| 3 | [`src/hysteresis.rs`](src/hysteresis.rs) | `AccountHealthState`, `HysteresisConfig`, `TargetUsageSnapshot`, `QuotaHit`, `advance_health_state` |
| 4 | [`src/swarm.rs`](src/swarm.rs) | `SwarmDemand`, `PoolHeadroomSummary`, `SwarmCaps`, `DowngradeReason`, `SwarmMode`, `SwarmDecision`, `SwarmBudget`, `decide_swarm_mode` |
| 5 | [`src/router.rs`](src/router.rs) | `ComputeRequest`, `ComputeDecision`, and `select_compute` |
| 6 | [`src/handoff.rs`](src/handoff.rs) | `GitWorktreeSnapshot`, `PlanStepSnapshot`, `HandoffContext`, `HandoffDirective`, `scrub_secrets`, `build_handoff_directive` |

Read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the mathematical model, invariants, and failure boundaries, [`docs/ADR-0001-compute-routing.md`](docs/ADR-0001-compute-routing.md) for design trade-offs, and run [`examples/walkthrough.rs`](examples/walkthrough.rs):

```bash
cargo run -p opensecond-compute --example walkthrough
```

## What it doesn't do

- **Zero I/O, zero ambient clock, zero global state.** Every function takes plain data and an explicit `now_ms: i64`.
- **No `ReBAC` storage or secret vault.** The coordinator supplies hydrated `SpaceComputeGrant` records and pre-masks sensitive notes; `scrub_secrets` provides deterministic defense-in-depth scrubbing across engine boundaries.
- **No process supervision or git commands.** Thin runners execute [`ComputeDirective`](src/types.rs) verbatim and report snapshots back to the coordinator.
