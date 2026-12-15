# Concepts

Formal model, distributed-systems invariants, proofs, literature grounding, and explicit limits of `opensecond-durable`.

## 1. Theoretical Foundations

`opensecond-durable` synthesizes five classical results in fault-tolerant distributed systems into a deterministic, zero-I/O Rust core:

1. **Time-Bounded Leases** (Gray & Cheriton 1989). Rather than holding unbounded locks that wedge a task forever if a worker crashes or becomes network-partitioned, every ownership claim grants a finite [`Lease`](../src/lease.rs) active only on the half-open interval `[acquired_at, expires_at)`. If the holder dies without renewing (`renew_lease`), expiration is purely a consequence of monotonic time `now >= expires_at`—no cross-process heartbeat probe is required to safely reclaim ownership.
2. **Monotonic Fencing Tokens** (Lampson 1996; Kleppmann 2016). Leases alone cannot stop a *zombie* worker that pauses (GC, OS suspension, network delay), wakes up unaware its lease expired, and sends a delayed completion or checkpoint request after another worker has already taken over. Every [`acquire_lease`](../src/lease.rs) strictly advances `item.current_fence` by `+1` (`FenceToken`). Every mutating operation (`renew_lease`, `release_lease`, `complete_work`, `suspend_work`, `fail_work`, `cancel_work`, `CheckpointLog::append`, and `OutboxLedger::enqueue_fenced`) checks `presented_fence == item.current_fence` before verifying lease state or modifying records, guaranteeing `LeaseError::StaleFence` against any displaced writer.
3. **Deterministic Backoff with Equal Jitter** (Brooker 2015). Thundering-herd retries after transient worker loss are spread deterministically across `[ceil(cap / 2), cap]` without RNG state by hashing `(RETRY_JITTER_TAG, work_id, attempt)` with SHA-256 (`RetryPolicy::delay_secs`). Any replica or restart computes the exact same `ready_at` timestamp from durable state alone.
4. **Idempotent Durable Outbox** (Helland 2007). Publishing work completion and sending an external notification (room wake, webhook, Slack message) across two separate uncoordinated resources causes either dropped wakes (crash between DB commit and send) or duplicate sends. [`OutboxLedger`](../src/outbox.rs) binds external wakes to deterministic [`IdempotencyKey`](../src/id.rs) values inside the same durable snapshot, returning `EnqueueOutcome::Existing` on retry and rejecting mismatched payloads (`IdempotencyConflict`).
5. **Level-Triggered Control Loops** (Kubernetes Controller Pattern). Edge-triggered startup logic (for example, marking existing stalls "already reported" on boot to avoid startup noise) permanently drops stalls and lost wakes that crossed their threshold while the server was down. [`reconcile`](../src/reconcile.rs) is purely *level-triggered*: on every tick at `now`, it compares the persisted [`DurableSnapshot`](../src/reconcile.rs) against [`ReconcilePolicy`](../src/reconcile.rs) and emits every missing recovery action (`ReclaimExpiredLease`, `ResumeDue`, `DeliverOutbox`, `DeadLetterOutbox`, `PruneTerminalFromFocus`) plus live stall observations (`SurfaceStall`).

## 2. Work Finite-State Machine and Terminal Irreversibility

A [`WorkItem`](../src/state.rs) occupies one of six states:

```
             acquire_lease                 complete_work
  Pending -------------------> Leased ----------------------> Completed (terminal)
     ^                           |
     |  release / reclaim /      +---> suspend_work ---> Suspended --(resume_due)--> Pending
     |  requeue_failed           |
     |                           +---> fail_work (terminal=false) ---> Failed(retryable)
     +----------------------------------------------------------------------+
                                 |
                                 +---> fail_work (terminal=true or attempts == max) -> Failed(terminal)
                                 +---> cancel_work / cancel_unleased_work -----------> Canceled (terminal)
```

**Theorem 1 (Terminal Irreversibility).** For any work item $w$ in `Completed`, `Canceled`, or `Failed { terminal: true }`, no sequence of operations in `opensecond-durable` transitions $w$ to any other state.

*Proof.* `can_transition(from, _)` returns `false` whenever `from.is_terminal()`. Every mutator in [`lease`](../src/lease.rs) and [`reconcile`](../src/reconcile.rs) validates either `check_transition` or explicit terminal guards before mutating `item.state`, and `WorkItem::validate` / `reconcile` never emit outgoing actions from terminal states. $\blacksquare$

## 3. Monotonic Fencing and Zombie-Writer Impossibility

**Theorem 2 (Single-Lease Exclusivity and Zombie Rejection).** At any timestamp `now`, at most one `(holder, lease_id, fence)` is active for a `WorkId`, and any holder from an earlier acquisition ($f_{\text{old}} < f_{\text{cur}}$) is unconditionally rejected by every state, checkpoint, and outbox mutator.

*Proof.* `acquire_lease` succeeds only from `WorkState::Pending` (rejecting active leases with `AlreadyLeased` and un-reclaimed expired leases with `Expired`) and sets `item.current_fence = prev + 1`. Consequently, acquisition fence tokens form a strictly increasing sequence $1 < 2 < \dots < k$. In `verify_active_holder`, the very first check compares `presented_fence < item.current_fence`, returning `LeaseError::StaleFence` before checking terminal states, expiry, or holder equality. Thus even if Worker B has already finished the work and transitioned it to `Completed`, delayed messages from Worker A carrying $f_A < f_B$ are still rejected as `StaleFence`. $\blacksquare$

## 4. Hash-Chained Checkpoints

Each [`Checkpoint`](../src/checkpoint.rs) commits injectively to its fields using length-prefixed big-endian framing (`bayt-durable-checkpoint-v1`):

$$H_k = \mathrm{SHA256}\Big(\mathrm{put}(T_{\text{cp}}) \,\|\, \mathrm{put}(\text{work\_id}) \,\|\, \langle k \rangle_8 \,\|\, \langle f_k \rangle_8 \,\|\, \langle t_k \rangle_8 \,\|\, d_{\text{payload}} \,\|\, P(H_{k-1}) \,\|\, \mathrm{put}(\text{summary})\Big),$$

where $P(\text{None}) = \texttt{0x00}$ for $k = 1$ and $P(\text{Some}(H_{k-1})) = \texttt{0x01} \,\|\, H_{k-1}$ for $k > 1$. `CheckpointLog::verify_chain` enforces strict `+1` sequence growth, non-zero non-decreasing fences ($f_k \ge f_{k-1} \ge 1$), and exact `prev_digest == Some(H_{k-1})` links, making silent truncation, reordering, or stale-fence insertion detectable in $O(n)$ hashes.

## 5. Level-Triggered Reconciliation and Fixed-Point Idempotence

Given a snapshot $S$ and policy $P$ at timestamp $t$:

1. **Expired lease reclamation:** Active leases with `t >= expires_at` transition to `Pending { ready_at: t + delay }` when `attempts < min(item.max_attempts, policy.retry_policy.max_attempts)` (`delay >= 1`), or to `Failed { terminal: true }` accompanied by a deterministic dead-letter outbox alert (`dlq-<32hex>`).
2. **Due suspensions:** `Suspended` items with `resume_after <= Some(t)` transition to `Pending { ready_at: t }`.
3. **Outbox reliability:** `Pending` entries with `next_attempt_at <= t` emit `DeliverOutbox { attempt: 1 }`; unacknowledged `Dispatched` entries with `next_attempt_at <= t` and `dispatched_at < t` emit `DeliverOutbox { attempt: attempts + 1 }` or `DeadLetterOutbox` once `attempts >= max_outbox_attempts`.
4. **Stall hygiene without startup silence:** Any non-terminal item past `claim_sla_secs`, `suspend_sla_secs`, or with `has_handler == false` emits `SurfaceStall`. Because `reconcile` inspects only `S` and `t` with zero hidden "already-told-at-boot" flags, pre-existing stalls after a crash or server restart are always surfaced.
5. **Focus stack hygiene:** Any `WorkId` in `active_focus` that is terminal (or became terminal during the current pass) emits `PruneTerminalFromFocus`.

**Theorem 3 (Single-Pass Idempotence).** Let $S' = \mathrm{apply\_plan}(S, \mathrm{reconcile}(S, P, t), t)$. Then $\mathrm{reconcile}(S', P, t)$ emits zero state-mutating actions (`has_mutations() == false`).

*Proof.* Every mutating action resolves its own trigger in $S'$: reclaimed expired leases become either `Pending { ready_at > t }` (or `Pending { ready_at: u64::MAX }` at saturation) or terminal `Failed`; resumed suspensions become `Pending { ready_at: t }`; dispatched outbox entries advance `dispatched_at = t` and `next_attempt_at >= min(u64::MAX, t + outbox_retry_secs)` (where `reconcile` requires `at < t`, preventing same-timestamp re-emission even at `u64::MAX`); newly created DLQ alerts are immediately marked `Dispatched` within the same plan; dead-lettered entries are terminal; and terminal `active_focus` IDs are removed. None of these post-states match any mutation rule at `t`. $\blacksquare$

## 6. Where It Stops Holding

- **Clock monotonicity (`now: u64`).** `opensecond-durable` relies on the host supplying a monotonic clock (such as monotonic Unix seconds anchored at startup or persisted `max(clock, last_seen_ts)`). If a host clock jumps backward below `expires_at`, an expired lease could appear active again.
- **Transactional storage of state and outbox.** For outbox delivery and work transitions to be atomic across crashes, the host must persist `WorkItem`, `CheckpointLog`, and `OutboxLedger` updates in one ACID transaction (for example, one SQLite write transaction). Keeping them in separate stores without two-phase commit reintroduces partial failure between state and outbox.
- **Transport-level deduplication.** `OutboxLedger` guarantees *at-least-once* dispatch across crashes and *idempotent enqueue* via `IdempotencyKey`. Downstream external receivers (Slack, webhooks, email) must also honor `IdempotencyKey` (or `OutboxEntry.id`) to achieve end-to-end effectively-once side effects if a crash happens *after* sending HTTP bytes over the wire and *before* recording `mark_acked`.
- **Single authoritative snapshot per partition.** Fencing tokens only fence writers that submit mutations through the storage check verifying `presented_fence == item.current_fence`. Any side-effecting resource that ignores the fencing token (for instance, an external file write that does not check `current_fence`) cannot be stopped after lease expiration by the token alone (Kleppmann 2016).

## References

- Gray, C. G., & Cheriton, D. R. (1989). *Leases: An Efficient Fault-Tolerant Mechanism for Distributed File Cache Consistency*. ACM SOSP '89, 202–210.
- Lampson, B. W. (1996). *How to Build a Highly Available System Using Consensus*. WDAG '96, LNCS 1151, 1–17.
- Helland, P. (2007). *Life Beyond Distributed Transactions: An Apostate's Opinion*. CIDR 2007, 132–141.
- Brooker, M. (2015). *Exponential Backoff and Jitter*. AWS Architecture Blog.
- Kleppmann, M. (2016). *How to Do Distributed Locking*. (Fencing tokens and zombie-writer safety).
- Burns, B., Grant, B., Oppenheimer, D., Brewer, E., & Wilkes, J. (2016). *Borg, Omega, and Kubernetes* (Level-triggered reconciliation loops). Communications of the ACM, 59(5), 50–57.
