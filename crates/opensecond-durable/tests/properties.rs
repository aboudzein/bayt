//! Property-based (`proptest`) distributed-systems laws for `opensecond-durable`:
//! 1. Strict fence monotonicity & zombie-writer rejection
//! 2. Single active lease exclusivity per `WorkId`
//! 3. Terminal state irreversibility (`Completed` / `Canceled` / terminal `Failed`)
//! 4. Outbox idempotency-key deduplication
//! 5. Level-triggered reconciliation idempotence
//! 6. Bounded retry termination & dead-lettering
//! 7. Crash-restart liveness from JSON snapshot alone
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use opensecond_durable::{
    CheckpointError, CheckpointLog, ContentDigest, DurableSnapshot, FenceToken, HolderId,
    IdempotencyKey, LeaseConfig, LeaseError, LeaseId, OutboxError, OutboxId, OutboxLedger,
    OutboxRequest, OutboxStatus, ReconcileAction, ReconcilePolicy, RetryPolicy, StallKind,
    SuspendReason, TransitionError, WorkId, WorkItem, WorkState, acquire_lease, apply_plan,
    cancel_unleased_work, cancel_work, check_transition, complete_work, fail_work, reconcile,
    release_lease, renew_lease, requeue_failed, resume_work, suspend_work,
};
use proptest::prelude::*;

fn arb_work_id() -> impl Strategy<Value = WorkId> {
    "task:[0-9]{1,5}".prop_map(|s| WorkId::new(s).unwrap())
}

fn arb_holder_id() -> impl Strategy<Value = HolderId> {
    "worker-[a-z0-9]{1,6}".prop_map(|s| HolderId::new(s).unwrap())
}

fn arb_digest() -> impl Strategy<Value = ContentDigest> {
    prop::collection::vec(any::<u8>(), 1..32).prop_map(|b| ContentDigest::of_bytes(&b))
}

fn arb_suspend_reason() -> impl Strategy<Value = SuspendReason> {
    prop_oneof![
        Just(SuspendReason::AwaitingHuman),
        Just(SuspendReason::AwaitingDependency),
        Just(SuspendReason::Scheduled),
        Just(SuspendReason::RateLimited),
        Just(SuspendReason::ExternalSignal),
    ]
}

fn arb_retry_policy() -> impl Strategy<Value = RetryPolicy> {
    (1_u32..=6, 1_u64..=10, 0_u64..=60, 1_u32..=4).prop_map(|(max_a, base, extra, mult)| {
        RetryPolicy::new(max_a, base, base + extra, mult).unwrap()
    })
}

fn arb_reconcile_policy() -> impl Strategy<Value = ReconcilePolicy> {
    (
        1_u64..=120,
        1_u64..=300,
        1_u64..=60,
        1_u32..=5,
        arb_retry_policy(),
    )
        .prop_map(
            |(claim_sla, suspend_sla, outbox_retry, max_outbox, retry_policy)| ReconcilePolicy {
                claim_sla_secs: claim_sla,
                suspend_sla_secs: suspend_sla,
                outbox_retry_secs: outbox_retry,
                max_outbox_attempts: max_outbox,
                retry_policy,
            },
        )
}

#[derive(Clone, Copy)]
struct ArbItemSpec {
    variant: u8,
    max_attempts: u32,
    created_at: u64,
    duration: u64,
    has_handler: bool,
    reason: SuspendReason,
    resume_after: Option<u64>,
    digest: ContentDigest,
}

fn build_arb_work_item(id: &WorkId, spec: ArbItemSpec) -> WorkItem {
    let mut item = WorkItem::new(
        id.clone(),
        spec.max_attempts,
        spec.created_at,
        spec.has_handler,
    )
    .unwrap();
    match spec.variant {
        0 => {
            item.state = WorkState::Pending {
                ready_at: spec.created_at + (spec.duration % 150),
            };
        }
        1 => {
            let fence = FenceToken::FIRST;
            let acq = spec.created_at + 5;
            item.attempts = 1;
            item.current_fence = fence;
            item.updated_at = acq;
            item.state = WorkState::Leased {
                lease: opensecond_durable::Lease {
                    lease_id: LeaseId::new(format!("lease-{}", id.as_str())).unwrap(),
                    holder: HolderId::new("worker-init").unwrap(),
                    fence,
                    acquired_at: acq,
                    heartbeat_at: acq,
                    expires_at: acq + spec.duration,
                },
            };
        }
        2 => {
            let since = spec.created_at + 5;
            item.attempts = 1;
            item.current_fence = FenceToken::FIRST;
            item.updated_at = since;
            item.state = WorkState::Suspended {
                reason: spec.reason,
                since,
                resume_after: spec.resume_after,
            };
        }
        3 => {
            let done_at = spec.created_at + 10;
            item.attempts = 1;
            item.current_fence = FenceToken::FIRST;
            item.updated_at = done_at;
            item.state = WorkState::Completed {
                completed_at: done_at,
                outcome_digest: spec.digest,
            };
        }
        4 => {
            let failed_at = spec.created_at + 10;
            item.attempts = 1.min(spec.max_attempts);
            item.current_fence = FenceToken::FIRST;
            item.updated_at = failed_at;
            item.state = WorkState::Failed {
                failed_at,
                reason: "transient failure".to_owned(),
                terminal: false,
            };
        }
        5 => {
            let failed_at = spec.created_at + 10;
            item.attempts = spec.max_attempts;
            item.current_fence = FenceToken::FIRST;
            item.updated_at = failed_at;
            item.state = WorkState::Failed {
                failed_at,
                reason: "fatal failure".to_owned(),
                terminal: true,
            };
        }
        _ => {
            let canceled_at = spec.created_at + 10;
            item.updated_at = canceled_at;
            item.state = WorkState::Canceled {
                canceled_at,
                reason: "canceled".to_owned(),
            };
        }
    }
    item
}

fn arb_work_item(id: WorkId) -> impl Strategy<Value = WorkItem> {
    (
        0_u8..7,
        1_u32..=5,
        100_u64..500,
        10_u64..300,
        any::<bool>(),
        arb_suspend_reason(),
        prop::option::of(100_u64..1_200),
        arb_digest(),
    )
        .prop_map(
            move |(
                variant,
                max_attempts,
                created_at,
                duration,
                has_handler,
                reason,
                resume_after,
                digest,
            )| {
                build_arb_work_item(
                    &id,
                    ArbItemSpec {
                        variant,
                        max_attempts,
                        created_at,
                        duration,
                        has_handler,
                        reason,
                        resume_after,
                        digest,
                    },
                )
            },
        )
}

fn is_stale_lease<T>(res: &Result<T, LeaseError>, expected: FenceToken, cur: FenceToken) -> bool {
    matches!(
        res,
        Err(LeaseError::StaleFence { presented, current })
            if *presented == expected && *current == cur
    )
}

proptest! {
    #[test]
    fn law_1_strict_fence_monotonicity_and_zombie_writer_rejection(
        work_id in arb_work_id(),
        holders in prop::collection::vec(arb_holder_id(), 2..6),
        ttl in 10_u64..100,
    ) {
        let cfg = LeaseConfig::new(ttl, 3_600).unwrap();
        let max_attempts = u32::try_from(holders.len()).unwrap() + 1;
        let mut item = WorkItem::new(work_id.clone(), max_attempts, 100, true).unwrap();
        let mut log = CheckpointLog::new(work_id.clone());
        let mut outbox = OutboxLedger::new();
        let mut now = 100_u64;
        let mut prior_leases: Vec<(HolderId, FenceToken)> = Vec::new();

        for (idx, holder) in holders.iter().enumerate() {
            let lease_id = LeaseId::new(format!("lease-{idx}")).unwrap();
            let prev_fence = item.current_fence;
            let lease = acquire_lease(&mut item, holder.clone(), lease_id, &cfg, now).unwrap();
            prop_assert_eq!(lease.fence.get(), prev_fence.get() + 1);
            prop_assert!(lease.fence > prev_fence);

            for (old_holder, old_fence) in &prior_leases {
                let r1 = renew_lease(&mut item, old_holder, *old_fence, &cfg, now + 1);
                let r2 = release_lease(&mut item, old_holder, *old_fence, now + 1, now + 1);
                let r3 = complete_work(
                    &mut item,
                    old_holder,
                    *old_fence,
                    ContentDigest::of_bytes(b"zombie"),
                    now + 1,
                );
                let r4 = suspend_work(
                    &mut item,
                    old_holder,
                    *old_fence,
                    SuspendReason::Scheduled,
                    Some(now + 20),
                    now + 1,
                );
                let r5 = fail_work(&mut item, old_holder, *old_fence, "zombie", false, now + 1);
                let r6 = cancel_work(&mut item, old_holder, *old_fence, "zombie", now + 1);
                let r7 = log.append(
                    &mut item,
                    old_holder,
                    *old_fence,
                    ContentDigest::of_bytes(b"zombie-cp"),
                    "zombie checkpoint",
                    now + 1,
                );
                let zombie_req = OutboxRequest {
                    id: OutboxId::new(format!("zombie-{idx}-{}", old_fence.get())).unwrap(),
                    work_id: work_id.clone(),
                    idempotency_key: IdempotencyKey::new(format!(
                        "zombie-key-{idx}-{}",
                        old_fence.get()
                    )).unwrap(),
                    destination: "room:main".to_owned(),
                    payload_digest: ContentDigest::of_bytes(b"zombie-wake"),
                };
                let r8 = outbox.enqueue_fenced(&item, old_holder, *old_fence, zombie_req, now + 1);

                prop_assert!(is_stale_lease(&r1, *old_fence, lease.fence));
                prop_assert!(is_stale_lease(&r2, *old_fence, lease.fence));
                prop_assert!(is_stale_lease(&r3, *old_fence, lease.fence));
                prop_assert!(is_stale_lease(&r4, *old_fence, lease.fence));
                prop_assert!(is_stale_lease(&r5, *old_fence, lease.fence));
                prop_assert!(is_stale_lease(&r6, *old_fence, lease.fence));
                let cp_stale = matches!(
                    r7,
                    Err(CheckpointError::StaleFence { presented, current })
                        if presented == *old_fence && current == lease.fence
                );
                prop_assert!(cp_stale);
                let out_stale = matches!(
                    r8,
                    Err(OutboxError::Lease(LeaseError::StaleFence { presented, current }))
                        if presented == *old_fence && current == lease.fence
                );
                prop_assert!(out_stale);
            }

            log.append(
                &mut item,
                holder,
                lease.fence,
                ContentDigest::of_bytes(format!("step-{idx}").as_bytes()),
                format!("step {idx}"),
                now + 2,
            ).unwrap();

            prior_leases.push((holder.clone(), lease.fence));
            release_lease(&mut item, holder, lease.fence, now + 3, now + 3).unwrap();
            now += 5;
        }
        prop_assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn law_2_single_active_lease_exclusivity_per_work_id(
        work_id in arb_work_id(),
        h1 in arb_holder_id(),
        h2 in arb_holder_id(),
        ttl in 10_u64..100,
        delta in 0_u64..100,
    ) {
        let cfg = LeaseConfig::new(ttl, 3_600).unwrap();
        let mut item = WorkItem::new(work_id, 4, 1_000, true).unwrap();
        let l1 = acquire_lease(&mut item, h1.clone(), LeaseId::new("l1").unwrap(), &cfg, 1_000)
            .unwrap();
        let probe = 1_000 + (delta % ttl);

        prop_assert_eq!(item.active_lease(probe), Some(&l1));
        let self_conflict = matches!(
            acquire_lease(&mut item, h1, LeaseId::new("l2-self").unwrap(), &cfg, probe),
            Err(LeaseError::AlreadyLeased { .. })
        );
        let other_conflict = matches!(
            acquire_lease(&mut item, h2, LeaseId::new("l2-other").unwrap(), &cfg, probe),
            Err(LeaseError::AlreadyLeased { .. })
        );
        prop_assert!(self_conflict);
        prop_assert!(other_conflict);
        prop_assert_eq!(item.current_fence, l1.fence);
    }

    #[test]
    fn law_3_terminal_state_irreversibility(
        work_id in arb_work_id(),
        holder in arb_holder_id(),
        mode in 0_u8..3,
        digest in arb_digest(),
        policy in arb_reconcile_policy(),
        now in 200_u64..2_000,
    ) {
        let cfg = LeaseConfig::default();
        let mut item = WorkItem::new(work_id.clone(), 2, 100, true).unwrap();
        let lease = acquire_lease(&mut item, holder.clone(), LeaseId::new("l1").unwrap(), &cfg, 100)
            .unwrap();

        match mode {
            0 => complete_work(&mut item, &holder, lease.fence, digest, 110).unwrap(),
            1 => cancel_work(&mut item, &holder, lease.fence, "canceled", 110).unwrap(),
            _ => fail_work(&mut item, &holder, lease.fence, "fatal", true, 110).unwrap(),
        }
        let frozen = item.clone();
        prop_assert!(item.is_terminal());

        let targets = [
            WorkState::Pending { ready_at: now },
            WorkState::Suspended {
                reason: SuspendReason::Scheduled,
                since: now,
                resume_after: Some(now + 10),
            },
            WorkState::Failed {
                failed_at: now,
                reason: "reopen".to_owned(),
                terminal: false,
            },
            WorkState::Canceled {
                canceled_at: now,
                reason: "reopen".to_owned(),
            },
        ];
        for target in &targets {
            let blocked = matches!(
                check_transition(&work_id, &item.state, target),
                Err(TransitionError::TerminalState { .. })
            );
            prop_assert!(blocked);
        }

        let acq_blocked = matches!(
            acquire_lease(&mut item, holder, LeaseId::new("l2").unwrap(), &cfg, now),
            Err(LeaseError::Transition(TransitionError::TerminalState { .. }))
        );
        let cancel_blocked = matches!(
            cancel_unleased_work(&mut item, "again", now),
            Err(LeaseError::Transition(TransitionError::TerminalState { .. }))
        );
        let resume_blocked = matches!(
            resume_work(&mut item, now),
            Err(TransitionError::TerminalState { .. })
        );
        let requeue_blocked = matches!(
            requeue_failed(&mut item, now, now),
            Err(TransitionError::TerminalState { .. })
        );
        prop_assert!(acq_blocked);
        prop_assert!(cancel_blocked);
        prop_assert!(resume_blocked);
        prop_assert!(requeue_blocked);

        let mut snap = DurableSnapshot::new();
        snap.insert_work(item).unwrap();
        let plan = reconcile(&snap, &policy, now).unwrap();
        prop_assert!(!plan.has_mutations());
        prop_assert_eq!(snap.get_work(&work_id), Some(&frozen));
    }

    #[test]
    fn law_4_outbox_idempotency_key_deduplication(
        work_id in arb_work_id(),
        other_work_id in arb_work_id(),
        digest in arb_digest(),
        other_digest in arb_digest(),
        retry_count in 1_usize..6,
        ts in 1_000_u64..2_000,
    ) {
        let mut ledger = OutboxLedger::new();
        let key = IdempotencyKey::new(format!("idem-{}", work_id.as_str())).unwrap();
        let first_req = OutboxRequest {
            id: OutboxId::new("out-primary").unwrap(),
            work_id: work_id.clone(),
            idempotency_key: key.clone(),
            destination: "room:main".to_owned(),
            payload_digest: digest,
        };
        let created = ledger.enqueue(first_req.clone(), ts).unwrap();
        prop_assert!(created.is_created());

        for i in 0..retry_count {
            let dup = OutboxRequest {
                id: OutboxId::new(format!("out-retry-{i}")).unwrap(),
                work_id: work_id.clone(),
                idempotency_key: key.clone(),
                destination: "room:main".to_owned(),
                payload_digest: digest,
            };
            let outcome = ledger.enqueue(dup, ts + u64::try_from(i).unwrap() + 1).unwrap();
            prop_assert!(!outcome.is_created());
            prop_assert_eq!(outcome.entry().id.as_str(), "out-primary");
        }
        prop_assert_eq!(ledger.len(), 1);

        let bad_dest = OutboxRequest {
            destination: "room:other".to_owned(),
            ..first_req.clone()
        };
        let dest_conflict = matches!(
            ledger.enqueue(bad_dest, ts + 10),
            Err(OutboxError::IdempotencyConflict { .. })
        );
        prop_assert!(dest_conflict);

        if other_digest != digest {
            let bad_payload = OutboxRequest {
                payload_digest: other_digest,
                ..first_req.clone()
            };
            let payload_conflict = matches!(
                ledger.enqueue(bad_payload, ts + 10),
                Err(OutboxError::IdempotencyConflict { .. })
            );
            prop_assert!(payload_conflict);
        }

        if other_work_id != work_id {
            let bad_work = OutboxRequest {
                work_id: other_work_id,
                ..first_req
            };
            let work_conflict = matches!(
                ledger.enqueue(bad_work, ts + 10),
                Err(OutboxError::IdempotencyConflict { .. })
            );
            prop_assert!(work_conflict);
        }
    }

    #[test]
    fn law_5_level_triggered_reconciliation_idempotence(
        items in prop::collection::vec(
            arb_work_id().prop_flat_map(arb_work_item),
            0..8,
        ),
        outbox_specs in prop::collection::vec(
            (0_u8..4, 100_u64..1_000, 1_u32..6, arb_digest()),
            0..6,
        ),
        focus_flags in prop::collection::vec(any::<bool>(), 0..8),
        policy in arb_reconcile_policy(),
        now in 500_u64..2_000,
    ) {
        let mut snap = DurableSnapshot::new();
        for (idx, item) in items.into_iter().enumerate() {
            let id = item.id.clone();
            let _ = snap.upsert_work(item);
            if *focus_flags.get(idx).unwrap_or(&false) {
                snap.add_focus(id);
            }
        }
        for (idx, (kind, next_at, attempts, digest)) in outbox_specs.into_iter().enumerate() {
            let oid = OutboxId::new(format!("ob-{idx}")).unwrap();
            let wid = WorkId::new(format!("task:{idx}")).unwrap();
            let key = IdempotencyKey::new(format!("key-{idx}")).unwrap();
            let req = OutboxRequest {
                id: oid.clone(),
                work_id: wid,
                idempotency_key: key,
                destination: "room:main".to_owned(),
                payload_digest: digest,
            };
            snap.outbox.enqueue(req, 100).unwrap();
            match kind {
                0 => {
                    snap.outbox.schedule_retry(&oid, next_at).unwrap();
                }
                1 => {
                    for _ in 0..attempts {
                        snap.outbox.mark_dispatched(&oid, 150, 10).unwrap();
                    }
                    snap.outbox.schedule_retry(&oid, next_at).unwrap();
                }
                2 => {
                    snap.outbox.mark_acked(&oid, 200).unwrap();
                }
                _ => {
                    snap.outbox.mark_dead_lettered(&oid, "exhausted", 200).unwrap();
                }
            }
        }

        let plan1 = reconcile(&snap, &policy, now).unwrap();
        apply_plan(&mut snap, &plan1, now).unwrap();

        let plan2 = reconcile(&snap, &policy, now).unwrap();
        prop_assert!(!plan2.has_mutations());
    }

    #[test]
    fn law_6_bounded_retry_termination_and_dead_lettering(
        work_id in arb_work_id(),
        holder in arb_holder_id(),
        item_max in 1_u32..=5,
        policy in arb_reconcile_policy(),
        ttl in 5_u64..30,
    ) {
        let cfg = LeaseConfig::new(ttl, 3_600).unwrap();
        let mut snap = DurableSnapshot::new();
        snap.insert_work(WorkItem::new(work_id.clone(), item_max, 100, true).unwrap())
            .unwrap();
        snap.add_focus(work_id.clone());

        let expected_bound = item_max.min(policy.retry_policy.max_attempts);
        let mut now = 100_u64;
        let mut acquisitions = 0_u32;

        loop {
            let item = snap.get_work(&work_id).unwrap();
            if item.is_terminal() {
                break;
            }
            if let WorkState::Pending { ready_at } = item.state {
                now = now.max(ready_at);
                let lease_id = LeaseId::new(format!("l-{acquisitions}")).unwrap();
                acquire_lease(
                    snap.get_work_mut(&work_id).unwrap(),
                    holder.clone(),
                    lease_id,
                    &cfg,
                    now,
                )
                .unwrap();
                acquisitions += 1;
                prop_assert!(acquisitions <= expected_bound);

                now += ttl;
                let plan = reconcile(&snap, &policy, now).unwrap();
                apply_plan(&mut snap, &plan, now).unwrap();
            }
        }

        let final_item = snap.get_work(&work_id).unwrap();
        prop_assert_eq!(acquisitions, expected_bound);
        let is_term_failed = matches!(
            final_item.state,
            WorkState::Failed { terminal: true, .. }
        );
        prop_assert!(is_term_failed);
        prop_assert!(!snap.active_focus.contains(&work_id));

        prop_assert_eq!(snap.outbox.len(), 1);
        for _ in 0..=policy.max_outbox_attempts {
            now += policy.outbox_retry_secs;
            let p = reconcile(&snap, &policy, now).unwrap();
            apply_plan(&mut snap, &p, now).unwrap();
        }
        let alert = snap.outbox.entries().next().unwrap();
        let is_dlq = matches!(alert.status, OutboxStatus::DeadLettered { .. });
        prop_assert!(is_dlq);
    }

    #[test]
    fn law_7_crash_restart_liveness_from_snapshot_alone(
        work_expired in arb_work_id(),
        work_stalled in arb_work_id(),
        digest in arb_digest(),
        policy in arb_reconcile_policy(),
    ) {
        prop_assume!(work_expired != work_stalled);
        let cfg = LeaseConfig::new(20, 300).unwrap();
        let mut snap = DurableSnapshot::new();

        let mut exp = WorkItem::new(work_expired.clone(), 3, 100, true).unwrap();
        acquire_lease(
            &mut exp,
            HolderId::new("worker-crashed").unwrap(),
            LeaseId::new("l-exp").unwrap(),
            &cfg,
            100,
        )
        .unwrap();
        snap.insert_work(exp).unwrap();

        snap.insert_work(WorkItem::new(work_stalled.clone(), 3, 100, true).unwrap())
            .unwrap();

        let out_id = OutboxId::new("out-wake").unwrap();
        snap.outbox
            .enqueue(
                OutboxRequest {
                    id: out_id.clone(),
                    work_id: work_expired.clone(),
                    idempotency_key: IdempotencyKey::new("wake-key").unwrap(),
                    destination: "room:main".to_owned(),
                    payload_digest: digest,
                },
                105,
            )
            .unwrap();

        let persisted = serde_json::to_string(&snap).unwrap();
        let mut restarted: DurableSnapshot = serde_json::from_str(&persisted).unwrap();

        let restart_now = 100 + policy.claim_sla_secs + 50;
        let plan = reconcile(&restarted, &policy, restart_now).unwrap();

        let reclaimed = plan.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::ReclaimExpiredLease { work_id, .. } if work_id == &work_expired
        ));
        let redelivered = plan.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::DeliverOutbox { outbox_id, attempt: 1 } if outbox_id == &out_id
        ));
        let surfaced = plan.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::SurfaceStall {
                work_id,
                kind: StallKind::UnclaimedPastSla,
                stalled_since: 100
            } if work_id == &work_stalled
        ));
        prop_assert!(reclaimed);
        prop_assert!(redelivered);
        prop_assert!(surfaced);

        apply_plan(&mut restarted, &plan, restart_now).unwrap();
        let dispatched = matches!(
            restarted.outbox.get(&out_id).map(|e| &e.status),
            Some(OutboxStatus::Dispatched { attempts: 1, .. })
        );
        prop_assert!(dispatched);
    }
}
