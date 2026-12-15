//! # `opensecond-durable`
//!
//! **Zero-I/O durable execution**: finite-state work lifecycle, time-bounded leases, monotonic
//! fencing tokens, hash-chained checkpoints, idempotent outbox ledger, deterministic SHA-256
//! backoff retries, and level-triggered crash and stall reconciliation.
//!
//! Instead of trusting in-memory worker tasks, wall-clock sleeps, or edge-triggered startup
//! suppression that drops wakes and stalls across restarts, `opensecond-durable` models every unit of
//! work as explicit serializable state evaluated deterministically at caller-supplied timestamp
//! `now: u64`:
//!
//! ```
//! use opensecond_durable::{
//!     CheckpointLog, ContentDigest, DurableSnapshot, FenceToken, HolderId, IdempotencyKey,
//!     LeaseConfig, LeaseId, OutboxId, OutboxRequest, ReconcilePolicy, WorkId, WorkItem,
//!     WorkState, acquire_lease, apply_plan, complete_work, reconcile,
//! };
//!
//! let work_id = WorkId::new("task:5595")?;
//! let worker_a = HolderId::new("worker-a")?;
//! let worker_b = HolderId::new("worker-b")?;
//! let lease_cfg = LeaseConfig::new(30, 300)?;
//! let mut policy = ReconcilePolicy::default();
//! policy.retry_policy.base_delay_secs = 5;
//! policy.retry_policy.max_delay_secs = 5;
//!
//! let mut snap = DurableSnapshot::new();
//! snap.insert_work(WorkItem::new(work_id.clone(), 3, 1_000, true)?)?;
//! snap.add_focus(work_id.clone());
//!
//! // Worker A acquires fence = 1 and records checkpoint 1.
//! let l1 = acquire_lease(
//!     snap.get_work_mut(&work_id).ok_or("missing work")?,
//!     worker_a.clone(),
//!     LeaseId::new("lease-1")?,
//!     &lease_cfg,
//!     1_000,
//! )?;
//! assert_eq!(l1.fence, FenceToken::FIRST);
//!
//! let mut log = CheckpointLog::new(work_id.clone());
//! log.append(
//!     snap.get_work_mut(&work_id).ok_or("missing work")?,
//!     &worker_a,
//!     l1.fence,
//!     ContentDigest::of_bytes(b"step-1"),
//!     "indexed workspace",
//!     1_005,
//! )?;
//!
//! // Worker A crashes; lease expires at 1_030. Level-triggered reconcile reclaims it.
//! let reclaim_plan = reconcile(&snap, &policy, 1_035)?;
//! apply_plan(&mut snap, &reclaim_plan, 1_035)?;
//! assert!(matches!(
//!     snap.get_work(&work_id).map(|w| &w.state),
//!     Some(WorkState::Pending { ready_at }) if (1_038..=1_040).contains(ready_at)
//! ));
//!
//! // Worker B acquires fence = 2; zombie Worker A with fence = 1 is rejected.
//! let l2 = acquire_lease(
//!     snap.get_work_mut(&work_id).ok_or("missing work")?,
//!     worker_b.clone(),
//!     LeaseId::new("lease-2")?,
//!     &lease_cfg,
//!     1_040,
//! )?;
//! assert_eq!(l2.fence, FenceToken::new(2));
//! assert!(
//!     complete_work(
//!         snap.get_work_mut(&work_id).ok_or("missing work")?,
//!         &worker_a,
//!         l1.fence,
//!         ContentDigest::of_bytes(b"zombie"),
//!         1_042,
//!     )
//!     .is_err()
//! );
//!
//! // Worker B enqueues a fenced outbox wake and completes the work item.
//! snap.outbox.enqueue_fenced(
//!     snap.items.get(&work_id).ok_or("missing work")?,
//!     &worker_b,
//!     l2.fence,
//!     OutboxRequest {
//!         id: OutboxId::new("out-1")?,
//!         work_id: work_id.clone(),
//!         idempotency_key: IdempotencyKey::new("wake:task:5595:done")?,
//!         destination: "room:main".to_owned(),
//!         payload_digest: ContentDigest::of_bytes(b"task complete"),
//!     },
//!     1_045,
//! )?;
//! complete_work(
//!     snap.get_work_mut(&work_id).ok_or("missing work")?,
//!     &worker_b,
//!     l2.fence,
//!     ContentDigest::of_bytes(b"final-outcome"),
//!     1_046,
//! )?;
//!
//! // Reconcile dispatches the unacked outbox wake and prunes completed work from focus.
//! let post = reconcile(&snap, &policy, 1_050)?;
//! apply_plan(&mut snap, &post, 1_050)?;
//! assert!(!snap.active_focus.contains(&work_id));
//! assert!(!reconcile(&snap, &policy, 1_050)?.has_mutations());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules in this order, from core identity primitives up to level-triggered control:
//!
//! 1. [`error`]: typed error enums for identifiers, fences, state transitions, leases, retries,
//!    checkpoints, outbox delivery, and reconciliation.
//! 2. [`id`]: validated [`WorkId`], [`HolderId`], [`LeaseId`], [`IdempotencyKey`], [`OutboxId`],
//!    strictly monotonic [`FenceToken`], and constant-time SHA-256 [`ContentDigest`].
//! 3. [`state`]: [`WorkState`], [`SuspendReason`], [`WorkItem`], and strict irreversible terminal
//!    FSM transition rules.
//! 4. [`lease`]: time-bounded [`Lease`], [`LeaseConfig`], and fenced transitions (`acquire_lease`,
//!    `renew_lease`, `release_lease`, `complete_work`, `suspend_work`, `fail_work`, `cancel_work`).
//! 5. [`retry`]: [`RetryPolicy`] with deterministic SHA-256-derived equal jitter.
//! 6. [`checkpoint`]: [`Checkpoint`] canonical byte framing and fenced [`CheckpointLog`] chain.
//! 7. [`outbox`]: [`OutboxEntry`], [`OutboxStatus`], idempotent [`OutboxLedger`], and fenced
//!    enqueue/delivery helpers.
//! 8. [`mod@reconcile`]: [`ReconcilePolicy`], [`DurableSnapshot`], pure level-triggered
//!    [`reconcile()`], and [`apply_plan`].
//!
//! Then run `cargo run -p opensecond-durable --example walkthrough`, and read `docs/CONCEPTS.md` and
//! `docs/ADR-0001-durable-work-leases.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers pass `now: u64`
//!   explicitly and execute persistence transactions and transport dispatches outside the crate.
//! - **No database engine or SQL schema.** `opensecond-durable` operates on plain Rust values and
//!   `serde`-serializable snapshots; hosts persist transitions atomically in SQLite, Postgres, or
//!   journal files.
//! - **No process supervision or network transport.** Outbox delivery actions describe *what* must
//!   be sent and track retry/ack state; calling Slack, webhooks, or subprocesses remains the host's
//!   job.

pub mod checkpoint;
pub mod error;
pub mod id;
pub mod lease;
pub mod outbox;
pub mod reconcile;
pub mod retry;
pub mod state;

pub use checkpoint::{CHECKPOINT_DIGEST_TAG, Checkpoint, CheckpointLog};
pub use error::{
    CheckpointError, DurableError, FenceError, IdError, LeaseError, OutboxError, RetryError,
    TransitionError,
};
pub use id::{
    CONTENT_DIGEST_TAG, ContentDigest, FenceToken, HolderId, ID_MAX_LEN, IdempotencyKey, LeaseId,
    OutboxId, WorkId,
};
pub use lease::{
    DEFAULT_LEASE_TTL_SECS, DEFAULT_MAX_LEASE_TTL_SECS, Lease, LeaseConfig, acquire_lease,
    cancel_unleased_work, cancel_work, complete_work, fail_work, release_lease, renew_lease,
    requeue_failed, resume_work, suspend_work,
};
pub use outbox::{EnqueueOutcome, OutboxEntry, OutboxLedger, OutboxRequest, OutboxStatus};
pub use reconcile::{
    ApplyReport, DEAD_LETTER_DESTINATION, DEAD_LETTER_ID_TAG, DEAD_LETTER_PAYLOAD_TAG,
    DurableSnapshot, ReconcileAction, ReconcilePlan, ReconcilePolicy, StallKind, apply_plan,
    dead_letter_idempotency_key, dead_letter_outbox_id, dead_letter_payload_digest, reconcile,
};
pub use retry::{RETRY_JITTER_TAG, RetryPolicy};
pub use state::{SuspendReason, WorkItem, WorkState, can_transition, check_transition};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
