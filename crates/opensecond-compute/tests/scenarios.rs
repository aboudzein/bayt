//! End-to-end scenario and boundary tests for `opensecond-compute`.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]
#![allow(clippy::expect_used, reason = "a failed expect is a failed test")]
#![allow(clippy::panic, reason = "a panic is a failed test")]

use std::collections::BTreeMap;

use opensecond_compute::{
    AccountHealthState, ActorKind, AgentPrincipalKind, ComputeDirective, ComputePolicy,
    ComputeRequest, ComputeTarget, CostClass, DowngradeReason, DriverKind, GitWorktreeSnapshot,
    HandoffContext, HysteresisConfig, MAX_HANDOFF_CHARS, PlanStepSnapshot, PolicyTier,
    PoolHeadroomSummary, PrincipalKind, QuotaHit, RoutingError, SpaceComputeGrant, SwarmCaps,
    SwarmDemand, SwarmMode, TargetUsageSnapshot, WorkerProfile, advance_health_state,
    advance_health_state_with_cap, build_handoff_directive, decide_swarm_mode, select_compute,
};

fn target(
    device: &str,
    instance_id: &str,
    driver: DriverKind,
    family: &str,
    model: &str,
    cost_class: CostClass,
) -> ComputeTarget {
    ComputeTarget {
        device: device.to_owned(),
        instance_id: instance_id.to_owned(),
        driver,
        continuation_family: family.to_owned(),
        model: model.to_owned(),
        options: BTreeMap::new(),
        cost_class,
        supports_native_swarm: false,
        supports_guarded_gate: true,
    }
}

fn with_native_swarm(mut t: ComputeTarget) -> ComputeTarget {
    t.supports_native_swarm = true;
    t
}

fn multi_provider_policy() -> ComputePolicy {
    ComputePolicy {
        id: "coding-cross-provider".to_owned(),
        label: "Coding cross-provider".to_owned(),
        tiers: vec![
            PolicyTier {
                priority: 0,
                target: with_native_swarm(target(
                    "workstation",
                    "claude-team",
                    DriverKind::Claude,
                    "claude",
                    "claude-opus-4-6",
                    CostClass::IncludedQuota,
                )),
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
                ),
                opt_in_only: false,
            },
        ],
        max_cooldown_ms: 3_600_000,
        allow_cross_provider_handoff: true,
    }
}

fn grants_for(space_id: i64, instances: &[&str]) -> Vec<SpaceComputeGrant> {
    instances
        .iter()
        .map(|inst| SpaceComputeGrant {
            space_id,
            device: "workstation".to_owned(),
            instance_id: (*inst).to_owned(),
        })
        .collect()
}

fn snap(
    instance_id: &str,
    five_h_used_pct: Option<f32>,
    seven_d_used_pct: Option<f32>,
    active_sessions: u32,
    health: AccountHealthState,
) -> TargetUsageSnapshot {
    TargetUsageSnapshot {
        device: "workstation".to_owned(),
        instance_id: instance_id.to_owned(),
        used_5h_pct: five_h_used_pct,
        used_7d_pct: seven_d_used_pct,
        resets_5h_ms: None,
        resets_7d_ms: None,
        active_sessions,
        health,
    }
}

fn base_request(
    space_id: i64,
    policy: ComputePolicy,
    grants: Vec<SpaceComputeGrant>,
    snapshots: Vec<TargetUsageSnapshot>,
) -> ComputeRequest {
    ComputeRequest {
        space_id,
        actor: ActorKind::TaskWorker {
            profile: WorkerProfile::Coding,
            task_id: 1,
        },
        policy,
        grants,
        snapshots,
        current_target: None,
        exclude_targets: vec![],
        prefer_low_cost: false,
        swarm_demand: None,
        swarm_caps: SwarmCaps::default(),
        hysteresis: HysteresisConfig::default(),
        now_ms: 1_000_000,
    }
}

#[test]
fn actor_and_principal_types_cover_all_profiles() {
    let lead = ActorKind::TeamLead {
        agent_id: "eng-lead".to_owned(),
    };
    let profiles = [
        WorkerProfile::Coding,
        WorkerProfile::Analysis,
        WorkerProfile::Research,
        WorkerProfile::Ops,
    ];
    for (idx, profile) in profiles.into_iter().enumerate() {
        let worker = ActorKind::TaskWorker {
            profile,
            task_id: i64::try_from(idx + 1).unwrap(),
        };
        let encoded = serde_json::to_string(&worker).unwrap();
        let decoded: ActorKind = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, worker);
    }
    let principal: AgentPrincipalKind = PrincipalKind::ExternalPrincipal;
    assert_eq!(principal, PrincipalKind::ExternalPrincipal);
    assert!(matches!(lead, ActorKind::TeamLead { .. }));
}

#[test]
fn space_rebac_filter_fails_closed_and_excludes_foreign_grants() {
    let policy = multi_provider_policy();
    let mut denied_req = base_request(
        3,
        policy.clone(),
        grants_for(2, &["claude-team", "acp"]),
        vec![],
    );
    denied_req.actor = ActorKind::TeamLead {
        agent_id: "northwind-liaison".to_owned(),
    };
    let err = select_compute(&denied_req).unwrap_err();
    assert_eq!(err, RoutingError::NoPermittedTargetsInSpace { space_id: 3 });

    let mut granted_req = base_request(3, policy, grants_for(3, &["local-coder"]), vec![]);
    granted_req.actor = ActorKind::TaskWorker {
        profile: WorkerProfile::Ops,
        task_id: 99,
    };
    let dec = select_compute(&granted_req).unwrap();
    assert_eq!(dec.selected.instance_id, "local-coder");
    assert_eq!(dec.selected.driver, DriverKind::OpenCode);
}

#[test]
fn fallback_chain_crosses_claude_to_acp_and_codex() {
    let policy = multi_provider_policy();
    let grants = grants_for(2, &["claude-team", "acp", "codex-pro", "local-coder"]);

    let mut req1 = base_request(
        2,
        policy.clone(),
        grants.clone(),
        vec![snap(
            "claude-team",
            Some(98.0),
            Some(40.0),
            0,
            AccountHealthState::CoolingDown {
                until_ms: 2_000_000,
                reason: "five_hour".to_owned(),
                consecutive_hits: 1,
            },
        )],
    );
    req1.current_target = Some(("workstation".to_owned(), "claude-team".to_owned()));
    let dec1 = select_compute(&req1).unwrap();
    assert_eq!(dec1.selected.instance_id, "acp");
    assert!(!dec1.same_family_as_current);
    assert!(dec1.requires_cross_engine_handoff);

    let req2 = base_request(
        2,
        policy,
        grants,
        vec![
            snap(
                "claude-team",
                Some(98.0),
                Some(40.0),
                0,
                AccountHealthState::Unavailable {
                    reason: "auth_expired".to_owned(),
                },
            ),
            snap(
                "acp",
                Some(96.0),
                Some(10.0),
                0,
                AccountHealthState::Healthy,
            ),
        ],
    );
    let dec2 = select_compute(&req2).unwrap();
    assert_eq!(dec2.selected.instance_id, "codex-pro");
}

#[test]
fn fallback_chain_reaches_local_and_reports_earliest_recovery_when_exhausted() {
    let policy = multi_provider_policy();
    let grants = grants_for(2, &["claude-team", "acp", "codex-pro", "local-coder"]);

    let dec3 = select_compute(&base_request(
        2,
        policy.clone(),
        grants.clone(),
        vec![
            snap(
                "claude-team",
                Some(96.0),
                Some(20.0),
                0,
                AccountHealthState::Healthy,
            ),
            snap(
                "acp",
                Some(97.0),
                Some(20.0),
                0,
                AccountHealthState::Healthy,
            ),
            snap(
                "codex-pro",
                Some(10.0),
                Some(96.0),
                0,
                AccountHealthState::Healthy,
            ),
        ],
    ))
    .unwrap();
    assert_eq!(dec3.selected.instance_id, "local-coder");

    let mut reset_snap = snap(
        "local-coder",
        Some(98.0),
        Some(10.0),
        0,
        AccountHealthState::Healthy,
    );
    reset_snap.resets_5h_ms = Some(1_500_000);
    let err = select_compute(&base_request(
        2,
        policy,
        grants,
        vec![
            snap(
                "claude-team",
                Some(10.0),
                Some(10.0),
                0,
                AccountHealthState::CoolingDown {
                    until_ms: 1_800_000,
                    reason: "rate_limit".to_owned(),
                    consecutive_hits: 1,
                },
            ),
            snap(
                "acp",
                Some(99.0),
                Some(20.0),
                0,
                AccountHealthState::Healthy,
            ),
            snap(
                "codex-pro",
                Some(99.0),
                Some(20.0),
                0,
                AccountHealthState::Healthy,
            ),
            reset_snap,
        ],
    ))
    .unwrap_err();
    assert_eq!(
        err,
        RoutingError::AllPermittedTargetsExhausted {
            earliest_recovery_ms: Some(1_500_000),
        }
    );
}

#[test]
fn task_worker_skips_unguarded_targets_and_honors_opt_in_and_no_cross_handoff() {
    let mut policy = multi_provider_policy();
    policy.tiers[0].target.supports_guarded_gate = false;
    policy.tiers[1].opt_in_only = true;
    policy.allow_cross_provider_handoff = false;

    let grants = grants_for(2, &["claude-team", "acp", "codex-pro", "local-coder"]);
    let mut req = base_request(2, policy.clone(), grants.clone(), vec![]);
    req.actor = ActorKind::TaskWorker {
        profile: WorkerProfile::Research,
        task_id: 10,
    };
    let dec = select_compute(&req).unwrap();
    assert_eq!(dec.selected.instance_id, "codex-pro");

    policy.tiers[0].target.supports_guarded_gate = true;
    let mut no_handoff_req = base_request(
        2,
        policy,
        grants,
        vec![snap(
            "claude-team",
            Some(99.0),
            Some(20.0),
            0,
            AccountHealthState::CoolingDown {
                until_ms: 2_000_000,
                reason: "five_hour".to_owned(),
                consecutive_hits: 1,
            },
        )],
    );
    no_handoff_req.actor = ActorKind::TeamLead {
        agent_id: "eng-lead".to_owned(),
    };
    no_handoff_req.current_target = Some(("workstation".to_owned(), "claude-team".to_owned()));
    let err = select_compute(&no_handoff_req).unwrap_err();
    assert_eq!(
        err,
        RoutingError::AllPermittedTargetsExhausted {
            earliest_recovery_ms: Some(2_000_000)
        }
    );
}

#[test]
fn hysteresis_5h_and_7d_deadbands_prevent_oscillation() {
    let cfg = HysteresisConfig::default();

    let s84 = advance_health_state(
        &AccountHealthState::Healthy,
        &snap("a", Some(84.99), Some(10.0), 0, AccountHealthState::Healthy),
        None,
        &cfg,
        1_000,
    );
    assert_eq!(s84, AccountHealthState::Healthy);

    let s85 = advance_health_state(
        &AccountHealthState::Healthy,
        &snap("a", Some(85.0), Some(10.0), 0, AccountHealthState::Healthy),
        None,
        &cfg,
        2_000,
    );
    assert_eq!(
        s85,
        AccountHealthState::Draining {
            entered_at_ms: 2_000
        }
    );

    let still_draining = advance_health_state(
        &s85,
        &snap("a", Some(70.1), Some(80.0), 0, s85.clone()),
        None,
        &cfg,
        3_000,
    );
    assert_eq!(still_draining, s85);

    let blocked_by_7d = advance_health_state(
        &s85,
        &snap("a", Some(65.0), Some(80.1), 0, s85.clone()),
        None,
        &cfg,
        4_000,
    );
    assert_eq!(blocked_by_7d, s85);

    let recovered = advance_health_state(
        &s85,
        &snap("a", Some(70.0), Some(80.0), 0, s85.clone()),
        None,
        &cfg,
        5_000,
    );
    assert_eq!(recovered, AccountHealthState::Healthy);

    let enter_7d = advance_health_state(
        &AccountHealthState::Healthy,
        &snap("a", Some(20.0), Some(90.0), 0, AccountHealthState::Healthy),
        None,
        &cfg,
        6_000,
    );
    assert_eq!(
        enter_7d,
        AccountHealthState::Draining {
            entered_at_ms: 6_000
        }
    );
}

#[test]
fn cooldown_exponential_backoff_and_provider_hints() {
    let cfg = HysteresisConfig::default();
    let hit = QuotaHit {
        kind: "rate_limit".to_owned(),
        retry_after_ms: None,
        reset_at_ms: None,
        message: "too many requests".to_owned(),
    };
    let s = snap("a", Some(50.0), Some(50.0), 0, AccountHealthState::Healthy);
    let c1 = advance_health_state_with_cap(
        &AccountHealthState::Healthy,
        &s,
        Some(&hit),
        &cfg,
        10_000,
        3_600_000,
    );
    let c2 = advance_health_state_with_cap(&c1, &s, Some(&hit), &cfg, 10_000, 3_600_000);
    let c3 = advance_health_state_with_cap(&c2, &s, Some(&hit), &cfg, 10_000, 3_600_000);
    let c4 = advance_health_state_with_cap(&c3, &s, Some(&hit), &cfg, 10_000, 3_600_000);
    assert_eq!(
        c1,
        AccountHealthState::CoolingDown {
            until_ms: 10_000 + 900_000,
            reason: "rate_limit".to_owned(),
            consecutive_hits: 1,
        }
    );
    assert_eq!(
        c2,
        AccountHealthState::CoolingDown {
            until_ms: 10_000 + 1_800_000,
            reason: "rate_limit".to_owned(),
            consecutive_hits: 2,
        }
    );
    assert_eq!(
        c3,
        AccountHealthState::CoolingDown {
            until_ms: 10_000 + 3_600_000,
            reason: "rate_limit".to_owned(),
            consecutive_hits: 3,
        }
    );
    assert_eq!(
        c4,
        AccountHealthState::CoolingDown {
            until_ms: 10_000 + 3_600_000,
            reason: "rate_limit".to_owned(),
            consecutive_hits: 4,
        }
    );

    let hinted_reset = advance_health_state(
        &AccountHealthState::Healthy,
        &s,
        Some(&QuotaHit {
            kind: "five_hour".to_owned(),
            retry_after_ms: Some(30_000),
            reset_at_ms: Some(95_000),
            message: "reset".to_owned(),
        }),
        &cfg,
        10_000,
    );
    assert!(matches!(
        hinted_reset,
        AccountHealthState::CoolingDown {
            until_ms: 95_000,
            ..
        }
    ));

    let hinted_retry = advance_health_state(
        &AccountHealthState::Healthy,
        &s,
        Some(&QuotaHit {
            kind: "overloaded".to_owned(),
            retry_after_ms: Some(45_000),
            reset_at_ms: None,
            message: "busy".to_owned(),
        }),
        &cfg,
        10_000,
    );
    assert!(matches!(
        hinted_retry,
        AccountHealthState::CoolingDown {
            until_ms: 55_000,
            ..
        }
    ));
}

#[test]
fn recovering_and_unavailable_transitions() {
    let cfg = HysteresisConfig::default();
    let hit = QuotaHit {
        kind: "rate_limit".to_owned(),
        retry_after_ms: None,
        reset_at_ms: None,
        message: "too many requests".to_owned(),
    };
    let s = snap("a", Some(50.0), Some(50.0), 0, AccountHealthState::Healthy);
    let c1 = advance_health_state(&AccountHealthState::Healthy, &s, Some(&hit), &cfg, 10_000);
    let rec = advance_health_state(&c1, &s, None, &cfg, 910_000);
    assert_eq!(
        rec,
        AccountHealthState::Recovering {
            until_ms: 1_210_000
        }
    );
    let relapsed = advance_health_state(&rec, &s, Some(&hit), &cfg, 960_000);
    assert!(matches!(
        relapsed,
        AccountHealthState::CoolingDown {
            consecutive_hits: 2,
            until_ms: 2_760_000,
            ..
        }
    ));

    let mut expired_snap = snap("a", Some(99.0), Some(99.0), 0, rec.clone());
    expired_snap.resets_5h_ms = Some(910_000);
    expired_snap.resets_7d_ms = Some(910_000);
    assert_eq!(
        advance_health_state(&rec, &expired_snap, None, &cfg, 1_210_000),
        AccountHealthState::Healthy
    );

    let unavail = AccountHealthState::Unavailable {
        reason: "revoked".to_owned(),
    };
    assert_eq!(
        advance_health_state(&unavail, &expired_snap, Some(&hit), &cfg, 2_000_000),
        unavail
    );
}

#[test]
fn recovering_probe_cap_blocks_second_session() {
    let policy = multi_provider_policy();
    let grants = grants_for(2, &["claude-team", "acp"]);
    let mut req = base_request(
        2,
        policy,
        grants,
        vec![
            snap(
                "claude-team",
                Some(20.0),
                Some(20.0),
                1,
                AccountHealthState::Recovering {
                    until_ms: 1_500_000,
                },
            ),
            snap(
                "acp",
                Some(20.0),
                Some(20.0),
                0,
                AccountHealthState::Healthy,
            ),
        ],
    );
    req.now_ms = 1_300_000;
    let dec = select_compute(&req).unwrap();
    assert_eq!(dec.selected.instance_id, "acp");
}

#[test]
fn sticky_draining_retains_inflight_session_while_new_session_routes_away() {
    let policy = multi_provider_policy();
    let grants = grants_for(2, &["claude-team", "acp"]);
    let snaps = vec![
        snap(
            "claude-team",
            Some(88.0),
            Some(30.0),
            0,
            AccountHealthState::Draining {
                entered_at_ms: 900_000,
            },
        ),
        snap(
            "acp",
            Some(10.0),
            Some(10.0),
            0,
            AccountHealthState::Healthy,
        ),
    ];

    let mut sticky_req = base_request(2, policy.clone(), grants.clone(), snaps.clone());
    sticky_req.actor = ActorKind::TeamLead {
        agent_id: "eng-lead".to_owned(),
    };
    sticky_req.current_target = Some(("workstation".to_owned(), "claude-team".to_owned()));
    assert_eq!(
        select_compute(&sticky_req).unwrap().selected.instance_id,
        "claude-team"
    );

    let mut fresh_req = base_request(2, policy, grants, snaps);
    fresh_req.actor = ActorKind::TeamLead {
        agent_id: "eng-lead".to_owned(),
    };
    assert_eq!(
        select_compute(&fresh_req).unwrap().selected.instance_id,
        "acp"
    );
}

#[test]
fn reset_proximity_bonus_and_low_cost_preference_affect_same_tier_scoring() {
    let metered = target(
        "workstation",
        "acct-metered",
        DriverKind::Codex,
        "codex",
        "gpt-5-codex",
        CostClass::MeteredApi,
    );
    let local = target(
        "workstation",
        "acct-local",
        DriverKind::OpenCode,
        "opencode",
        "qwen3-coder-32b",
        CostClass::LocalFree,
    );
    let policy = ComputePolicy {
        id: "cost-and-reset".to_owned(),
        label: "Cost and reset".to_owned(),
        tiers: vec![
            PolicyTier {
                priority: 0,
                target: metered,
                opt_in_only: false,
            },
            PolicyTier {
                priority: 0,
                target: local,
                opt_in_only: false,
            },
        ],
        max_cooldown_ms: 3_600_000,
        allow_cross_provider_handoff: true,
    };
    let grants = grants_for(2, &["acct-metered", "acct-local"]);

    let mut req = base_request(
        2,
        policy,
        grants,
        vec![
            snap(
                "acct-metered",
                Some(20.0),
                Some(20.0),
                0,
                AccountHealthState::Healthy,
            ),
            snap(
                "acct-local",
                Some(20.0),
                Some(20.0),
                0,
                AccountHealthState::Healthy,
            ),
        ],
    );
    req.prefer_low_cost = true;
    let dec = select_compute(&req).unwrap();
    assert_eq!(dec.selected.instance_id, "acct-local");

    // Reset proximity bonus breaks same-tier ties in favor of soon-resetting healthy target.
    let mut soon_reset = snap(
        "acct-metered",
        Some(20.0),
        Some(20.0),
        0,
        AccountHealthState::Healthy,
    );
    soon_reset.resets_5h_ms = Some(req.now_ms + 300_000);
    req.prefer_low_cost = false;
    req.policy.tiers[0].target.cost_class = CostClass::IncludedQuota;
    req.policy.tiers[1].target.cost_class = CostClass::IncludedQuota;
    req.snapshots = vec![
        soon_reset,
        snap(
            "acct-local",
            Some(20.0),
            Some(20.0),
            0,
            AccountHealthState::Healthy,
        ),
    ];
    let dec_reset = select_compute(&req).unwrap();
    assert_eq!(dec_reset.selected.instance_id, "acct-metered");
}

#[test]
fn invalid_policy_and_hysteresis_configurations_are_rejected() {
    let valid = multi_provider_policy();
    let grants = grants_for(2, &["claude-team"]);

    let mut empty_id = valid.clone();
    empty_id.id.clear();
    assert!(matches!(
        select_compute(&base_request(2, empty_id, grants.clone(), vec![])),
        Err(RoutingError::InvalidPolicy { .. })
    ));

    let mut empty_tiers = valid.clone();
    empty_tiers.tiers.clear();
    assert!(matches!(
        select_compute(&base_request(2, empty_tiers, grants.clone(), vec![])),
        Err(RoutingError::InvalidPolicy { .. })
    ));

    let mut bad_cfg_req = base_request(2, valid, grants, vec![]);
    bad_cfg_req.hysteresis.drain_exit_5h_pct = 90.0;
    assert!(matches!(
        select_compute(&bad_cfg_req),
        Err(RoutingError::InvalidPolicy { .. })
    ));
}

#[test]
fn deterministic_tie_break_prefers_lower_priority_then_device_then_instance() {
    let tiers = vec![
        PolicyTier {
            priority: 0,
            target: target(
                "node-b",
                "inst-1",
                DriverKind::Http,
                "http",
                "m",
                CostClass::IncludedQuota,
            ),
            opt_in_only: false,
        },
        PolicyTier {
            priority: 0,
            target: target(
                "node-a",
                "inst-2",
                DriverKind::Http,
                "http",
                "m",
                CostClass::IncludedQuota,
            ),
            opt_in_only: false,
        },
        PolicyTier {
            priority: 0,
            target: target(
                "node-a",
                "inst-1",
                DriverKind::Http,
                "http",
                "m",
                CostClass::IncludedQuota,
            ),
            opt_in_only: false,
        },
    ];
    let grants = vec![
        SpaceComputeGrant {
            space_id: 1,
            device: "node-b".to_owned(),
            instance_id: "inst-1".to_owned(),
        },
        SpaceComputeGrant {
            space_id: 1,
            device: "node-a".to_owned(),
            instance_id: "inst-2".to_owned(),
        },
        SpaceComputeGrant {
            space_id: 1,
            device: "node-a".to_owned(),
            instance_id: "inst-1".to_owned(),
        },
    ];
    let dec = select_compute(&base_request(
        1,
        ComputePolicy {
            id: "ties".to_owned(),
            label: "Tie breaker".to_owned(),
            tiers,
            max_cooldown_ms: 3_600_000,
            allow_cross_provider_handoff: true,
        },
        grants,
        vec![],
    ))
    .unwrap();
    assert_eq!(dec.selected.target_key(), ("node-a", "inst-1"));
}

#[test]
fn swarm_gating_selects_native_swarm_and_downgrades_when_constrained() {
    let caps = SwarmCaps::default();
    let single_not_decomp = decide_swarm_mode(
        &SwarmDemand {
            decomposable: false,
            ultra_requested: true,
            estimated_parts: 4,
            estimated_tokens: 500_000,
            requires_heterogeneous_profiles: false,
        },
        &PoolHeadroomSummary {
            primary_supports_native_swarm: true,
            primary_headroom_5h_pct: 80.0,
            primary_headroom_7d_pct: 80.0,
            aggregate_headroom_5h_pct: 160.0,
            healthy_targets: 2,
            available_concurrency_slots: 6,
        },
        &caps,
    );
    assert_eq!(
        single_not_decomp.mode,
        SwarmMode::Single {
            downgrade_reason: Some(DowngradeReason::NotDecomposable)
        }
    );

    let native = decide_swarm_mode(
        &SwarmDemand {
            decomposable: true,
            ultra_requested: true,
            estimated_parts: 3,
            estimated_tokens: 1_000_000,
            requires_heterogeneous_profiles: false,
        },
        &PoolHeadroomSummary {
            primary_supports_native_swarm: true,
            primary_headroom_5h_pct: 50.0,
            primary_headroom_7d_pct: 70.0,
            aggregate_headroom_5h_pct: 50.0,
            healthy_targets: 1,
            available_concurrency_slots: 4,
        },
        &caps,
    );
    assert!(matches!(
        native.mode,
        SwarmMode::NativeSwarm {
            max_parallel: 3,
            allow_subagent_model_downgrade: true,
            ..
        }
    ));

    let low_quota = decide_swarm_mode(
        &SwarmDemand {
            decomposable: true,
            ultra_requested: true,
            estimated_parts: 4,
            estimated_tokens: 800_000,
            requires_heterogeneous_profiles: false,
        },
        &PoolHeadroomSummary {
            primary_supports_native_swarm: true,
            primary_headroom_5h_pct: 25.0,
            primary_headroom_7d_pct: 60.0,
            aggregate_headroom_5h_pct: 25.0,
            healthy_targets: 1,
            available_concurrency_slots: 4,
        },
        &caps,
    );
    assert_eq!(
        low_quota.mode,
        SwarmMode::Single {
            downgrade_reason: Some(DowngradeReason::LowQuotaHeadroom)
        }
    );
}

#[test]
fn swarm_gating_covers_macro_dag_owner_approval_and_unsupported_fallback() {
    let caps = SwarmCaps::default();
    let macro_dag = decide_swarm_mode(
        &SwarmDemand {
            decomposable: true,
            ultra_requested: true,
            estimated_parts: 4,
            estimated_tokens: 1_200_000,
            requires_heterogeneous_profiles: false,
        },
        &PoolHeadroomSummary {
            primary_supports_native_swarm: true,
            primary_headroom_5h_pct: 25.0,
            primary_headroom_7d_pct: 60.0,
            aggregate_headroom_5h_pct: 120.0,
            healthy_targets: 3,
            available_concurrency_slots: 8,
        },
        &caps,
    );
    assert_eq!(
        macro_dag.mode,
        SwarmMode::MacroDag {
            max_parallel_lanes: 3,
            per_lane_token_budget: 400_000,
            allow_cross_provider_lanes: true,
        }
    );

    let needs_approval = decide_swarm_mode(
        &SwarmDemand {
            decomposable: true,
            ultra_requested: true,
            estimated_parts: 14,
            estimated_tokens: 2_000_000,
            requires_heterogeneous_profiles: true,
        },
        &PoolHeadroomSummary {
            primary_supports_native_swarm: true,
            primary_headroom_5h_pct: 90.0,
            primary_headroom_7d_pct: 90.0,
            aggregate_headroom_5h_pct: 250.0,
            healthy_targets: 3,
            available_concurrency_slots: 8,
        },
        &caps,
    );
    assert!(needs_approval.requires_owner_approval);
    assert!(matches!(needs_approval.mode, SwarmMode::MacroDag { .. }));

    let unsupported = decide_swarm_mode(
        &SwarmDemand {
            decomposable: true,
            ultra_requested: true,
            estimated_parts: 3,
            estimated_tokens: 600_000,
            requires_heterogeneous_profiles: false,
        },
        &PoolHeadroomSummary {
            primary_supports_native_swarm: false,
            primary_headroom_5h_pct: 80.0,
            primary_headroom_7d_pct: 80.0,
            aggregate_headroom_5h_pct: 80.0,
            healthy_targets: 1,
            available_concurrency_slots: 4,
        },
        &caps,
    );
    assert_eq!(
        unsupported.mode,
        SwarmMode::Single {
            downgrade_reason: Some(DowngradeReason::NativeSwarmUnsupported)
        }
    );
}

#[test]
fn select_compute_integrates_swarm_gating_end_to_end() {
    let policy = multi_provider_policy();
    let grants = grants_for(2, &["claude-team", "acp", "codex-pro"]);
    let mut req = base_request(
        2,
        policy,
        grants,
        vec![
            snap(
                "claude-team",
                Some(80.0),
                Some(30.0),
                0,
                AccountHealthState::Healthy,
            ),
            snap(
                "acp",
                Some(10.0),
                Some(10.0),
                0,
                AccountHealthState::Healthy,
            ),
            snap(
                "codex-pro",
                Some(15.0),
                Some(15.0),
                0,
                AccountHealthState::Healthy,
            ),
        ],
    );
    req.swarm_demand = Some(SwarmDemand {
        decomposable: true,
        ultra_requested: true,
        estimated_parts: 3,
        estimated_tokens: 900_000,
        requires_heterogeneous_profiles: false,
    });
    let dec = select_compute(&req).unwrap();
    assert_eq!(dec.selected.instance_id, "claude-team");
    // claude-team has 20% 5h headroom (< 35%), while pool has 3 healthy targets -> MacroDag!
    assert!(matches!(
        dec.swarm.as_ref().map(|s| &s.mode),
        Some(SwarmMode::MacroDag {
            max_parallel_lanes: 3,
            ..
        })
    ));
}

#[test]
fn handoff_preserves_worktree_and_plan_scrubs_secrets_and_enforces_bound() {
    let policy = multi_provider_policy();
    let claude = policy.tiers[0].target.clone();
    let acp = policy.tiers[1].target.clone();

    let secret_ant = ["sk-ant-", "demo0123456789abcdef"].concat();
    let secret_ghp = ["ghp_", "demo0123456789abcdef"].concat();
    let secret_bearer = ["Bearer ", "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9"].concat();

    let mut notes = vec![
        format!("old note with {secret_ghp}"),
        "middle note".to_owned(),
    ];
    for i in 0..40 {
        notes.push(format!("progress note #{i}: {}", "word ".repeat(30)));
    }
    notes.push(format!(
        "latest note checked {secret_bearer} and {secret_ant}"
    ));

    let directive = build_handoff_directive(&HandoffContext {
        task_id: 412,
        task_title: "Cross-engine failover verification".to_owned(),
        from_target: claude,
        to_target: acp,
        fence_token: 9,
        quota_hit: QuotaHit {
            kind: "five_hour".to_owned(),
            retry_after_ms: None,
            reset_at_ms: None,
            message: format!("hit quota carrying {secret_ant}"),
        },
        worktree: Some(GitWorktreeSnapshot {
            worktree_path: "/var/work/task-412".to_owned(),
            branch: "task/412-compute-cutover".to_owned(),
            base_sha: "97bca58".to_owned(),
            head_sha: "d4e5f6a".to_owned(),
            staged_files: vec!["src/router.rs".to_owned()],
            unstaged_diff_stat: " src/big.rs | 100 ++++++\n".repeat(400),
            untracked_files: vec!["tests/scenarios.rs".to_owned()],
        }),
        plan_steps: vec![
            PlanStepSnapshot {
                step_id: 1,
                title: "Build core module".to_owned(),
                status: "done".to_owned(),
            },
            PlanStepSnapshot {
                step_id: 2,
                title: "Verify handoff".to_owned(),
                status: "doing".to_owned(),
            },
        ],
        recent_notes: notes,
        max_chars: MAX_HANDOFF_CHARS,
    });

    assert_eq!(directive.fence_token, 9);
    assert_eq!(
        directive.worktree_path.as_deref(),
        Some("/var/work/task-412")
    );
    assert_eq!(
        directive.branch.as_deref(),
        Some("task/412-compute-cutover")
    );
    assert!(directive.user_turn_envelope.starts_with("[Handoff]"));
    assert!(directive.user_turn_envelope.contains("/var/work/task-412"));
    assert!(
        directive
            .user_turn_envelope
            .contains("- [x] #1: Build core module")
    );
    assert!(
        directive
            .user_turn_envelope
            .contains("- [>] #2: Verify handoff")
    );
    assert!(!directive.user_turn_envelope.contains(&secret_ant));
    assert!(!directive.user_turn_envelope.contains(&secret_ghp));
    assert!(
        !directive
            .user_turn_envelope
            .contains("eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9")
    );
    assert!(directive.user_turn_envelope.chars().count() <= MAX_HANDOFF_CHARS);
}

#[test]
fn compute_directive_serde_round_trip() {
    let policy = multi_provider_policy();
    let compute_dec = select_compute(&base_request(
        2,
        policy,
        grants_for(2, &["claude-team", "acp"]),
        vec![],
    ))
    .unwrap();
    let wire = ComputeDirective::from_decision(
        "dir-412",
        2,
        ActorKind::TaskWorker {
            profile: WorkerProfile::Coding,
            task_id: 412,
        },
        &compute_dec,
        Some(9),
        400_000,
        true,
    );
    let json = serde_json::to_string(&wire).unwrap();
    let parsed: ComputeDirective = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, wire);
}
