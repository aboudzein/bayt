# `opensecond-durable`

**Zero-I/O durable execution.** Finite-state work lifecycle, time-bounded exclusive leases, strictly monotonic fencing tokens, hash-chained checkpoints, an idempotent outbox ledger, deterministic SHA-256 retry backoff, and Kubernetes-style level-triggered reconciliation.

## Input -> what happens -> output

Long-running assistant tasks, coding threads, and asynchronous side effects outlive single worker processes and server restarts. Relying on in-memory worker tracking, unlocked status flags, or startup stall suppression causes split-brain zombie writes, lost wakes across crashes, silently swallowed pre-existing stalls, and completed work left stuck on active focus lists.

- **Input.** Explicit serializable state in [`DurableSnapshot`](src/reconcile.rs)—[`WorkItem`](src/state.rs) records, [`OutboxLedger`](src/outbox.rs) entries, and `active_focus` IDs—alongside [`CheckpointLog`](src/checkpoint.rs) history, [`LeaseConfig`](src/lease.rs), and [`ReconcilePolicy`](src/reconcile.rs) evaluated at caller-supplied timestamp `now: u64`.
- **What happens.** Every claim acquires a single active [`Lease`](src/lease.rs) and advances `current_fence` monotonically by `+1`. Mutating operations (`renew_lease`, `release_lease`, `complete_work`, `suspend_work`, `fail_work`, `cancel_work`, `CheckpointLog::append`, and `OutboxLedger::enqueue_fenced`) require `(holder, presented_fence == current_fence)` inside `[acquired_at, expires_at)`. Meanwhile [`reconcile`](src/reconcile.rs) scans the snapshot level-triggered on every tick—reclaiming expired leases with SHA-256 jittered backoff, resuming due suspensions, redelivering unacked outbox entries, reporting pre-existing stalls without startup suppression, and pruning terminal focus IDs.
- **Output.** Either typed domain errors (such as `LeaseError::StaleFence`, `LeaseError::Expired`, or `TransitionError::TerminalState`) rejecting stale/illegal mutations, or an idempotent [`ReconcilePlan`](src/reconcile.rs) applied atomically via [`apply_plan`](src/reconcile.rs) to reach a clean fixed point.

## Use it

```rust
use opensecond_durable::{
    CheckpointLog, ContentDigest, DurableSnapshot, FenceToken, HolderId, IdempotencyKey,
    LeaseConfig, LeaseId, OutboxId, OutboxRequest, ReconcilePolicy, WorkId, WorkItem,
    acquire_lease, apply_plan, complete_work, reconcile,
};

let work_id = WorkId::new("task:5595")?;
let worker_a = HolderId::new("worker-a")?;
let worker_b = HolderId::new("worker-b")?;
let lease_cfg = LeaseConfig::new(30, 300)?;
let mut policy = ReconcilePolicy::default();
policy.retry_policy.base_delay_secs = 5;
policy.retry_policy.max_delay_secs = 5;

let mut snap = DurableSnapshot::new();
snap.insert_work(WorkItem::new(work_id.clone(), 3, 1_000, true)?)?;
snap.add_focus(work_id.clone());

// 1. Worker A claims fence = 1 and records hash-chained checkpoint 1.
let l1 = acquire_lease(
    snap.get_work_mut(&work_id).ok_or("missing work")?,
    worker_a.clone(),
    LeaseId::new("lease-1")?,
    &lease_cfg,
    1_000,
)?;
let mut log = CheckpointLog::new(work_id.clone());
log.append(
    snap.get_work_mut(&work_id).ok_or("missing work")?,
    &worker_a,
    l1.fence,
    ContentDigest::of_bytes(b"step-1"),
    "indexed files",
    1_005,
)?;

// 2. Worker A crashes; lease expires at 1_030; level-triggered reconcile reclaims it.
let reclaim = reconcile(&snap, &policy, 1_035)?;
apply_plan(&mut snap, &reclaim, 1_035)?;

// 3. Worker B claims fence = 2; zombie Worker A with fence = 1 is rejected.
let l2 = acquire_lease(
    snap.get_work_mut(&work_id).ok_or("missing work")?,
    worker_b.clone(),
    LeaseId::new("lease-2")?,
    &lease_cfg,
    1_040,
)?;
assert_eq!(l2.fence, FenceToken::new(2));
assert!(complete_work(
    snap.get_work_mut(&work_id).ok_or("missing work")?,
    &worker_a,
    l1.fence,
    ContentDigest::of_bytes(b"stale"),
    1_041,
).is_err());

// 4. Worker B appends checkpoint 2, writes an idempotent outbox wake, and finishes.
log.append(
    snap.get_work_mut(&work_id).ok_or("missing work")?,
    &worker_b,
    l2.fence,
    ContentDigest::of_bytes(b"step-2"),
    "verified output",
    1_042,
)?;
snap.outbox.enqueue_fenced(
    snap.items.get(&work_id).ok_or("missing work")?,
    &worker_b,
    l2.fence,
    OutboxRequest {
        id: OutboxId::new("out-1")?,
        work_id: work_id.clone(),
        idempotency_key: IdempotencyKey::new("wake:task:5595:done")?,
        destination: "room:main".to_owned(),
        payload_digest: ContentDigest::of_bytes(b"task complete"),
    },
    1_043,
)?;
complete_work(
    snap.get_work_mut(&work_id).ok_or("missing work")?,
    &worker_b,
    l2.fence,
    ContentDigest::of_bytes(b"outcome-v1"),
    1_044,
)?;

// 5. Reconcile dispatches the unacked outbox wake and prunes completed work from focus.
let post = reconcile(&snap, &policy, 1_045)?;
apply_plan(&mut snap, &post, 1_045)?;
assert!(!snap.active_focus.contains(&work_id));
assert!(!reconcile(&snap, &policy, 1_045)?.has_mutations());
assert!(log.verify_chain().is_ok());
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed errors for IDs, fences, transitions, leases, retries, checkpoints, outbox, and reconciliation |
| 2 | [`src/id.rs`](src/id.rs) | Validated ASCII IDs (`WorkId`, `HolderId`, `LeaseId`, `IdempotencyKey`, `OutboxId`), monotonic `FenceToken`, and constant-time `ContentDigest` |
| 3 | [`src/state.rs`](src/state.rs) | `WorkState`, `SuspendReason`, `WorkItem`, and irreversible terminal FSM transition checks |
| 4 | [`src/lease.rs`](src/lease.rs) | Time-bounded `Lease`, `LeaseConfig`, and fenced mutators (`acquire_lease`, `renew_lease`, `complete_work`, `suspend_work`, `fail_work`, `cancel_work`) |
| 5 | [`src/retry.rs`](src/retry.rs) | `RetryPolicy` exponential backoff with deterministic SHA-256 equal jitter |
| 6 | [`src/checkpoint.rs`](src/checkpoint.rs) | Canonical length-prefixed `Checkpoint` digesting and fenced hash-chained `CheckpointLog` |
| 7 | [`src/outbox.rs`](src/outbox.rs) | `OutboxEntry`, `OutboxStatus`, idempotent `OutboxLedger`, and fenced enqueue/ack/dead-letter transitions |
| 8 | [`src/reconcile.rs`](src/reconcile.rs) | `ReconcilePolicy`, `DurableSnapshot`, level-triggered `reconcile`, and `apply_plan` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the formal model, proofs, literature citations, and where the guarantees stop holding, [`docs/ADR-0001-durable-work-leases.md`](docs/ADR-0001-durable-work-leases.md) for architectural decisions, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-durable --example walkthrough`.

## What it doesn't do

- **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers pass `now: u64` explicitly and execute SQL transactions, file syncs, and external webhooks outside the crate.
- **No database storage engine.** `opensecond-durable` validates transitions and produces serializable snapshots and plans; persisting `current_fence`, `CheckpointLog`, and `OutboxLedger` atomically belongs to the host store.
- **No process or worker orchestration.** `reconcile` detects expired leases, due suspensions, unacked outbox entries, stalls, and stale focus entries without spawning threads or OS subprocesses.
