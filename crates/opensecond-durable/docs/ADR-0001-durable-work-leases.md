# ADR-0001: Fenced leases, outbox idempotency, and level-triggered reconciliation

- **Status:** Accepted
- **Date:** 2026-12-13
- **Context:** Long-running agent supervisors often track live workers in process memory, clear stale runs with ad-hoc startup sweeps, suppress stall alerts during a process's first boot tick to avoid noise, and fire wake notifications directly from in-memory event handlers. Across crashes, restarts, or slow worker stalls, those patterns lose wakes, leave orphaned focus entries, silently swallow pre-existing stalls, and allow old processes to overwrite newer runs.

## Decisions

### 1. Explicit Time-Bounded Leases + Monotonic `FenceToken` on Every Mutation

Every worker claim acquires a [`Lease`](../src/lease.rs) bounded by `[acquired_at, expires_at)` and increments `item.current_fence` strictly by `+1`. All holder mutations (`renew_lease`, `release_lease`, `complete_work`, `suspend_work`, `fail_work`, `cancel_work`, `CheckpointLog::append`, and `OutboxLedger::enqueue_fenced`) enforce `presented_fence == item.current_fence`.

*Instead of plain boolean `is_running` flags or `worker: Option<String>` fields:* a boolean or un-fenced worker name cannot distinguish an active worker from a slow zombie resuming after timeout, nor can it prove strict total order across failovers. Checking `presented_fence < current_fence` before terminal checks guarantees deterministic `StaleFence` rejection.

### 2. Pure Level-Triggered Reconciliation (`reconcile` -> `ReconcilePlan` -> `apply_plan`)

Reconciliation takes `(&DurableSnapshot, &ReconcilePolicy, now: u64)` and returns a serializable [`ReconcilePlan`](../src/reconcile.rs) executed via [`apply_plan`](../src/reconcile.rs), with zero `looked_at_*` startup suppression flags.

*Instead of edge-triggered startup suppression or hidden background timers:* edge-triggered startup flags silently swallow pre-existing stalls whenever a process restarts while work is already stalled. Evaluating only the persisted snapshot ensures crash-restart recovery is identical to steady-state ticks, and ordering reclamation, outbox emission, and focus pruning in one pass guarantees single-pass fixed-point idempotence (`reconcile(apply_plan(S, reconcile(S, now), now), now)` has zero mutations).

### 3. Deterministic SHA-256 Equal Jitter Over PRNG State

[`RetryPolicy::delay_secs`](../src/retry.rs) computes jitter inside `[ceil(cap / 2), cap]` from `SHA-256(put("bayt-durable-retry-jitter-v1") || put(work_id) || attempt_be)`.

*Instead of `rand::thread_rng()` or `getrandom`:* eliminating ambient RNG makes backoff schedules 100% reproducible across replays, property tests, golden test vectors, and independent coordinator replicas without storing per-retry random seeds.

### 4. Hash-Chained Checkpoints Bound to Active Leases

[`CheckpointLog`](../src/checkpoint.rs) enforces strict `seq += 1`, length-prefixed canonical SHA-256 `prev_digest` chaining, and active lease/fence verification before appending.

*Instead of unchained status notes or un-fenced progress rows:* hash chaining lets deserialization (`CheckpointLog::from_entries`) immediately detect truncated or tampered progress logs, while fence verification prevents a zombie writer from interleaving stale checkpoints after failover.

### 5. Idempotent Outbox Ledger Inside the Snapshot

[`OutboxLedger`](../src/outbox.rs) indexes entries by both `OutboxId` and `IdempotencyKey` (`BTreeMap`), deduplicating matching retries (`EnqueueOutcome::Existing`), rejecting mismatched payloads (`IdempotencyConflict`), and driving `Pending -> Dispatched -> Acked | DeadLettered` under `reconcile`.

*Instead of fire-and-forget async wakes after a DB commit:* recording outbound wakes in the same durable snapshot ensures a crash before acknowledgment always schedules deterministic redelivery on restart, while `IdempotencyKey` prevents duplicate entries when workers retry enqueueing.

## What this costs

- **Callers must supply `now: u64` from a monotonic clock and commit snapshot updates transactionally.** `opensecond-durable` performs zero disk or SQLite I/O; hosts must persist `WorkItem`, `CheckpointLog`, and `OutboxLedger` updates atomically and enforce `presented_fence == current_fence` against storage-layer compare-and-set.
- **At-least-once external delivery requires receiver deduplication.** While `OutboxLedger` guarantees an entry is never enqueued twice under one `IdempotencyKey` and never dropped before `mark_acked`, an HTTP timeout after external delivery but before `mark_acked` causes `reconcile` to emit a retry (`DeliverOutbox`), requiring downstream receivers to honor `IdempotencyKey`.
- **Stall de-duplication (paging policy) lives at the adapter edge.** Because `reconcile` is level-triggered and emits `SurfaceStall` on every tick while a condition persists, hosts wanting alert rate-limiting should record explicit outbox/incident records keyed by `(work_id, stall_kind, stalled_since)` rather than hiding stalls at boot.
