//! Concrete byte-by-byte crash-and-recovery walkthrough of `opensecond-durable`.
//!
//! Run with `cargo run -p opensecond-durable --example walkthrough`.

use std::error::Error;

use opensecond_durable::{
    Checkpoint, CheckpointLog, ContentDigest, DurableSnapshot, FenceToken, HolderId,
    IdempotencyKey, Lease, LeaseConfig, LeaseId, OutboxId, OutboxRequest, OutboxStatus,
    ReconcileAction, ReconcilePolicy, RetryPolicy, WorkId, WorkItem, WorkState, acquire_lease,
    apply_plan, complete_work, reconcile,
};

const T0: u64 = 1_800_000_000;

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== opensecond-durable crash-and-recovery walkthrough ===");

    let work_id = WorkId::new("task:5595")?;
    let worker_a = HolderId::new("worker-a")?;
    let worker_b = HolderId::new("worker-b")?;
    let lease_cfg = LeaseConfig::new(30, 300)?;
    let policy = ReconcilePolicy {
        claim_sla_secs: 300,
        suspend_sla_secs: 3_600,
        outbox_retry_secs: 20,
        max_outbox_attempts: 4,
        retry_policy: RetryPolicy::new(5, 10, 120, 2)?,
    };

    let mut snap = DurableSnapshot::new();
    snap.insert_work(WorkItem::new(work_id.clone(), 4, T0, true)?)?;
    snap.add_focus(work_id.clone());
    let mut log = CheckpointLog::new(work_id.clone());

    let (lease_a, cp1) =
        step_claim_and_checkpoint(&mut snap, &mut log, &work_id, &worker_a, &lease_cfg)?;
    let ready_at = step_crash_and_reclaim(&mut snap, &policy, &work_id)?;
    let lease_b = step_failover_and_fence_zombie(
        &mut snap, &mut log, &work_id, &worker_a, &worker_b, &lease_a, &lease_cfg, ready_at,
    )?;
    let wake_id = step_complete_and_outbox(
        &mut snap, &mut log, &work_id, &worker_b, &lease_b, &cp1, ready_at,
    )?;
    step_restart_and_redeliver(&snap, &log, &policy, &wake_id, ready_at)?;

    println!("\nWalkthrough passed.");
    Ok(())
}

fn step_claim_and_checkpoint(
    snap: &mut DurableSnapshot,
    log: &mut CheckpointLog,
    work_id: &WorkId,
    worker_a: &HolderId,
    lease_cfg: &LeaseConfig,
) -> Result<(Lease, Checkpoint), Box<dyn Error>> {
    let lease_a = acquire_lease(
        snap.items.get_mut(work_id).ok_or("missing work item")?,
        worker_a.clone(),
        LeaseId::new("lease-a")?,
        lease_cfg,
        T0,
    )?;
    let cp1 = log.append(
        snap.items.get_mut(work_id).ok_or("missing work item")?,
        worker_a,
        lease_a.fence,
        ContentDigest::of_bytes(b"task:5595:step-1"),
        "parsed manifest",
        T0 + 5,
    )?;
    let cp1_bytes = cp1.canonical_bytes();
    println!("\n1. Worker A claims lease & commits checkpoint 1:");
    println!(
        "   holder={}, fence={}, expires_at={}",
        lease_a.holder, lease_a.fence, lease_a.expires_at
    );
    println!(
        "   cp1 canonical bytes ({} B): {}",
        cp1_bytes.len(),
        hex_preview(&cp1_bytes, 44)
    );
    println!("   cp1 digest: {}", cp1.digest());
    Ok((lease_a, cp1))
}

fn step_crash_and_reclaim(
    snap: &mut DurableSnapshot,
    policy: &ReconcilePolicy,
    work_id: &WorkId,
) -> Result<u64, Box<dyn Error>> {
    let t_reclaim = T0 + 35;
    let reclaim_plan = reconcile(snap, policy, t_reclaim)?;
    println!(
        "\n2. Worker A crashes -> lease expires -> level-triggered reconcile at +{}:",
        t_reclaim - T0
    );
    println!("   actions={:?}", reclaim_plan.actions);
    let reclaim_report = apply_plan(snap, &reclaim_plan, t_reclaim)?;
    assert_eq!(reclaim_report.reclaimed_leases, 1);

    let ready_at = match &snap.get_work(work_id).ok_or("missing work")?.state {
        WorkState::Pending { ready_at } => *ready_at,
        other => return Err(format!("expected Pending after reclaim, got {other:?}").into()),
    };
    println!(
        "   reclaimed to Pending ready_at=+{} (deterministic backoff={}s)",
        ready_at - T0,
        ready_at - t_reclaim
    );
    Ok(ready_at)
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit walkthrough parameters keep steps transparent"
)]
fn step_failover_and_fence_zombie(
    snap: &mut DurableSnapshot,
    log: &mut CheckpointLog,
    work_id: &WorkId,
    worker_a: &HolderId,
    worker_b: &HolderId,
    lease_a: &Lease,
    lease_cfg: &LeaseConfig,
    ready_at: u64,
) -> Result<Lease, Box<dyn Error>> {
    let lease_b = acquire_lease(
        snap.items.get_mut(work_id).ok_or("missing work item")?,
        worker_b.clone(),
        LeaseId::new("lease-b")?,
        lease_cfg,
        ready_at,
    )?;
    assert_eq!(lease_b.fence, FenceToken::new(2));

    let zombie_cp_err = log.append(
        snap.items.get_mut(work_id).ok_or("missing work item")?,
        worker_a,
        lease_a.fence,
        ContentDigest::of_bytes(b"zombie-step"),
        "stale write",
        ready_at + 1,
    );
    let zombie_complete_err = complete_work(
        snap.items.get_mut(work_id).ok_or("missing work item")?,
        worker_a,
        lease_a.fence,
        ContentDigest::of_bytes(b"zombie-outcome"),
        ready_at + 1,
    );
    let zombie_outbox_err = snap.outbox.enqueue_fenced(
        snap.items.get(work_id).ok_or("missing work item")?,
        worker_a,
        lease_a.fence,
        OutboxRequest {
            id: OutboxId::new("out-zombie")?,
            work_id: work_id.clone(),
            idempotency_key: IdempotencyKey::new("wake:task:5595:zombie")?,
            destination: "room:main".to_owned(),
            payload_digest: ContentDigest::of_bytes(b"zombie-alert"),
        },
        ready_at + 1,
    );
    println!("\n3. Worker B claims fence = 2; zombie Worker A (fence = 1) is fenced out:");
    println!("   worker_b fence={}", lease_b.fence);
    println!("   zombie checkpoint -> {zombie_cp_err:?}");
    println!("   zombie complete   -> {zombie_complete_err:?}");
    println!("   zombie outbox     -> {zombie_outbox_err:?}");
    assert!(zombie_cp_err.is_err());
    assert!(zombie_complete_err.is_err());
    assert!(zombie_outbox_err.is_err());
    Ok(lease_b)
}

fn step_complete_and_outbox(
    snap: &mut DurableSnapshot,
    log: &mut CheckpointLog,
    work_id: &WorkId,
    worker_b: &HolderId,
    lease_b: &Lease,
    cp1: &Checkpoint,
    ready_at: u64,
) -> Result<OutboxId, Box<dyn Error>> {
    let cp2 = log.append(
        snap.items.get_mut(work_id).ok_or("missing work item")?,
        worker_b,
        lease_b.fence,
        ContentDigest::of_bytes(b"task:5595:step-2"),
        "verified artifact after failover",
        ready_at + 4,
    )?;
    assert_eq!(cp2.prev_digest, Some(cp1.digest()));

    let wake_id = OutboxId::new("out-wake-5595")?;
    let wake_req = OutboxRequest {
        id: wake_id.clone(),
        work_id: work_id.clone(),
        idempotency_key: IdempotencyKey::new("wake:task:5595:done")?,
        destination: "room:main".to_owned(),
        payload_digest: ContentDigest::of_bytes(b"task:5595:outcome-v1"),
    };
    let first_enq = snap.outbox.enqueue_fenced(
        snap.items.get(work_id).ok_or("missing work item")?,
        worker_b,
        lease_b.fence,
        wake_req.clone(),
        ready_at + 5,
    )?;
    let dup_enq = snap.outbox.enqueue_fenced(
        snap.items.get(work_id).ok_or("missing work item")?,
        worker_b,
        lease_b.fence,
        OutboxRequest {
            id: OutboxId::new("out-wake-5595-dup")?,
            ..wake_req
        },
        ready_at + 6,
    )?;
    complete_work(
        snap.items.get_mut(work_id).ok_or("missing work item")?,
        worker_b,
        lease_b.fence,
        ContentDigest::of_bytes(b"task:5595:outcome-v1"),
        ready_at + 7,
    )?;
    println!("\n4. Worker B commits chained checkpoint 2, idempotent outbox wake, and completes:");
    println!(
        "   cp2 seq={}, prev_digest={}, digest={}",
        cp2.seq,
        cp1.digest(),
        cp2.digest()
    );
    println!(
        "   outbox first_created={}, retry_dedup_created={}, total_entries={}",
        first_enq.is_created(),
        dup_enq.is_created(),
        snap.outbox.len()
    );
    Ok(wake_id)
}

fn step_restart_and_redeliver(
    snap: &DurableSnapshot,
    log: &CheckpointLog,
    policy: &ReconcilePolicy,
    wake_id: &OutboxId,
    ready_at: u64,
) -> Result<(), Box<dyn Error>> {
    let snap_json = serde_json::to_string(snap)?;
    let log_json = serde_json::to_string(log)?;
    let mut recovered_snap: DurableSnapshot = serde_json::from_str(&snap_json)?;
    let recovered_log: CheckpointLog = serde_json::from_str(&log_json)?;
    recovered_log.verify_chain()?;

    let t_dispatch1 = ready_at + 10;
    let plan_dispatch1 = reconcile(&recovered_snap, policy, t_dispatch1)?;
    let report1 = apply_plan(&mut recovered_snap, &plan_dispatch1, t_dispatch1)?;
    println!("\n5. Restart before ack -> reconcile dispatches wake #1 & prunes focus:");
    println!("   actions={:?}", plan_dispatch1.actions);
    println!(
        "   deliveries={}, pruned_focus={}, active_focus_len={}",
        report1.outbox_deliveries,
        report1.pruned_focus_ids,
        recovered_snap.active_focus.len()
    );
    assert_eq!(report1.outbox_deliveries, 1);
    assert_eq!(report1.pruned_focus_ids, 1);

    let t_dispatch2 = t_dispatch1 + policy.outbox_retry_secs;
    let plan_dispatch2 = reconcile(&recovered_snap, policy, t_dispatch2)?;
    println!(
        "\n6. Crash before ack -> redelivery at +{}s:",
        t_dispatch2 - t_dispatch1
    );
    println!("   actions={:?}", plan_dispatch2.actions);
    assert!(matches!(
        plan_dispatch2.actions.as_slice(),
        [ReconcileAction::DeliverOutbox { outbox_id, attempt: 2 }] if outbox_id == wake_id
    ));
    apply_plan(&mut recovered_snap, &plan_dispatch2, t_dispatch2)?;

    let acked = recovered_snap.outbox.mark_acked(wake_id, t_dispatch2 + 2)?;
    assert!(matches!(acked.status, OutboxStatus::Acked { .. }));

    let clean_plan = reconcile(&recovered_snap, policy, t_dispatch2 + 5)?;
    println!("\n7. After ack, follow-up reconcile is clean:");
    println!(
        "   is_empty={}, has_mutations={}, chain_len={}",
        clean_plan.is_empty(),
        clean_plan.has_mutations(),
        recovered_log.len()
    );
    assert!(clean_plan.is_empty());
    Ok(())
}

fn hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    use std::fmt::Write as _;

    let shown = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(shown * 2 + 4);
    for b in &bytes[..shown] {
        let _ = write!(out, "{b:02x}");
    }
    if bytes.len() > max_bytes {
        out.push_str("...");
    }
    out
}
