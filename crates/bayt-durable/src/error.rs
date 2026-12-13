//! Typed errors returned by identifier validation, monotonic fencing checks, work-state
//! transitions, leases, deterministic retry policies, checkpoint hash chains, outbox delivery,
//! and level-triggered reconciliation.

use serde::{Deserialize, Serialize};

use crate::id::{ContentDigest, FenceToken, HolderId, IdempotencyKey, LeaseId, OutboxId, WorkId};

/// Why a string is not a valid canonical identifier or SHA-256 [`ContentDigest`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    /// The input string is empty.
    #[error("identifier must not be empty")]
    Empty,
    /// The input exceeds the maximum byte length for this identifier type.
    #[error("identifier length {found} exceeds maximum {max} bytes")]
    TooLong {
        /// Maximum allowed length in bytes.
        max: usize,
        /// Observed length in bytes.
        found: usize,
    },
    /// The leading character does not match the allowed starting alphabet (`[a-zA-Z0-9]`).
    #[error("invalid leading character {ch:?}")]
    LeadingCharacter {
        /// The disallowed leading character.
        ch: char,
    },
    /// A character outside the allowed ASCII alphabet appeared.
    #[error("invalid character {ch:?} at byte {position}")]
    InvalidCharacter {
        /// The disallowed character.
        ch: char,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// A control character appeared inside an identifier.
    #[error("control character U+{codepoint:04X} forbidden at byte {position}")]
    ControlCharacter {
        /// Unicode scalar value of the rejected control character.
        codepoint: u32,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// An identifier contains `..` path traversal.
    #[error("traversal segment `..` is forbidden")]
    TraversalForbidden,
    /// A SHA-256 hex digest is not 64 bytes long.
    #[error("expected 64 lowercase hex characters, found {found}")]
    InvalidDigestLength {
        /// Observed byte length.
        found: usize,
    },
    /// A SHA-256 hex digest contains an uppercase or non-hex character.
    #[error("invalid lowercase hex character at byte {position}")]
    InvalidDigestHex {
        /// Zero-based byte offset of the invalid character.
        position: usize,
    },
}

/// Why a monotonic [`FenceToken`] check or increment failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum FenceError {
    /// A zero fencing token (`0`) was presented where an active lease fence (`>= 1`) is required.
    #[error("fencing token 0 is invalid for an active lease")]
    ZeroToken,
    /// Incrementing the fence token would overflow `u64::MAX`.
    #[error("fencing token overflow at {current}")]
    Overflow {
        /// Current fence value before overflow.
        current: FenceToken,
    },
    /// A presented fence does not match the item's current monotonic fence.
    #[error("stale fencing token {presented} (current is {current})")]
    Stale {
        /// Fence token presented by the caller.
        presented: FenceToken,
        /// Current authoritative fence stored on the work item.
        current: FenceToken,
    },
    /// A sequence of fencing tokens violated strict monotonicity.
    #[error("fence token {next} is not strictly greater than {previous}")]
    NotMonotonic {
        /// Previous fence token.
        previous: FenceToken,
        /// Non-monotonic candidate fence token.
        next: FenceToken,
    },
}

/// Why a [`WorkItem`](crate::state::WorkItem) validation or [`WorkState`](crate::state::WorkState)
/// transition failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum TransitionError {
    /// The work item is already in an irreversible terminal state (`Completed`, `Canceled`, or
    /// terminal `Failed`).
    #[error("work `{work_id}` is in irreversible terminal state `{state}`")]
    TerminalState {
        /// Work identifier.
        work_id: WorkId,
        /// Terminal state name.
        state: &'static str,
    },
    /// The requested state transition is not permitted by the work FSM.
    #[error("illegal transition for `{work_id}` from `{from}` to `{to}`")]
    InvalidTransition {
        /// Work identifier.
        work_id: WorkId,
        /// Current state name.
        from: &'static str,
        /// Requested target state name.
        to: &'static str,
    },
    /// The work item is `Pending` until a future `ready_at` timestamp.
    #[error("work `{work_id}` is not ready until {ready_at} (now={now})")]
    NotReady {
        /// Work identifier.
        work_id: WorkId,
        /// Earliest claimable Unix timestamp (seconds).
        ready_at: u64,
        /// Caller-supplied timestamp (Unix seconds).
        now: u64,
    },
    /// All configured execution attempts have been exhausted.
    #[error("work `{work_id}` exhausted all {max_attempts} attempts (attempted {attempts})")]
    AttemptsExhausted {
        /// Work identifier.
        work_id: WorkId,
        /// Attempts already started.
        attempts: u32,
        /// Configured maximum attempts.
        max_attempts: u32,
    },
    /// A failure or cancellation reason was blank.
    #[error("failure or cancellation reason must not be blank")]
    EmptyReason,
    /// A [`WorkItem`](crate::state::WorkItem) violated structural invariants.
    #[error("invalid work item: {reason}")]
    InvalidItem {
        /// Description of the violated invariant.
        reason: String,
    },
}

/// Why acquiring, renewing, releasing, or acting under a [`Lease`](crate::lease::Lease) failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum LeaseError {
    /// Another active lease already holds this work item.
    #[error("work `{work_id}` is already leased by `{holder}` until {expires_at}")]
    AlreadyLeased {
        /// Work identifier.
        work_id: WorkId,
        /// Holder currently owning the lease.
        holder: HolderId,
        /// Lease expiration timestamp (Unix seconds).
        expires_at: u64,
    },
    /// The operation requires an active lease, but the work item is in another state.
    #[error("work `{work_id}` is not leased (current state `{state}`)")]
    NotLeased {
        /// Work identifier.
        work_id: WorkId,
        /// Current state name.
        state: &'static str,
    },
    /// A zombie or outdated writer presented a fencing token different from `current_fence`.
    #[error("stale fence {presented} rejected (current fence is {current})")]
    StaleFence {
        /// Fence token presented by the writer.
        presented: FenceToken,
        /// Current authoritative fence on the work item.
        current: FenceToken,
    },
    /// A different [`HolderId`] attempted to mutate a lease owned by another holder.
    #[error("lease holder mismatch: active holder is `{active}`, got `{presented}`")]
    HolderMismatch {
        /// Holder presented by the caller.
        presented: HolderId,
        /// Authoritative active lease holder.
        active: HolderId,
    },
    /// The lease has expired at `now >= expires_at`.
    #[error("lease `{lease_id}` for `{work_id}` expired at {expires_at} (now={now})")]
    Expired {
        /// Work identifier.
        work_id: WorkId,
        /// Expired lease identifier.
        lease_id: LeaseId,
        /// Expiration timestamp (Unix seconds).
        expires_at: u64,
        /// Caller-supplied timestamp (Unix seconds).
        now: u64,
    },
    /// Caller supplied a timestamp earlier than a previously recorded monotonic timestamp.
    #[error("timestamp {now} regressed behind previous monotonic timestamp {previous}")]
    ClockRegression {
        /// Previously recorded timestamp (Unix seconds).
        previous: u64,
        /// Supplied current timestamp (Unix seconds).
        now: u64,
    },
    /// Lease TTL configuration is zero or exceeds the configured maximum TTL.
    #[error("invalid lease TTL {ttl_secs}s (max {max_ttl_secs}s)")]
    InvalidTtl {
        /// Requested lease TTL in seconds.
        ttl_secs: u64,
        /// Configured upper bound in seconds.
        max_ttl_secs: u64,
    },
    /// Computing a lease expiration timestamp overflowed `u64`.
    #[error("timestamp overflow adding {delta}s to {base}")]
    TimestampOverflow {
        /// Base timestamp (Unix seconds).
        base: u64,
        /// TTL increment in seconds.
        delta: u64,
    },
    /// Underlying [`FenceError`].
    #[error(transparent)]
    Fence(#[from] FenceError),
    /// Underlying [`TransitionError`].
    #[error(transparent)]
    Transition(#[from] TransitionError),
}

/// Why a [`RetryPolicy`](crate::retry::RetryPolicy) configuration or backoff query failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum RetryError {
    /// `max_attempts` must be at least 1.
    #[error("retry policy max_attempts must be at least 1")]
    ZeroMaxAttempts,
    /// `base_delay_secs` must be at least 1 second.
    #[error("retry policy base_delay_secs must be at least 1")]
    ZeroBaseDelay,
    /// `max_delay_secs` must be at least `base_delay_secs`.
    #[error(
        "retry policy max_delay_secs ({max_delay_secs}) is below base_delay_secs ({base_delay_secs})"
    )]
    MaxDelayBelowBase {
        /// Base delay in seconds.
        base_delay_secs: u64,
        /// Maximum delay cap in seconds.
        max_delay_secs: u64,
    },
    /// `backoff_multiplier` must be at least 1.
    #[error("retry policy backoff_multiplier must be at least 1")]
    ZeroMultiplier,
    /// Retry attempt numbers are 1-based (`attempt >= 1`).
    #[error("invalid retry attempt {attempt}; attempts are 1-based")]
    InvalidAttempt {
        /// Attempt number supplied by the caller.
        attempt: u32,
    },
    /// No further retry exists once `attempt >= max_attempts`.
    #[error("no retry delay available at attempt {attempt} (max_attempts is {max_attempts})")]
    AttemptsExhausted {
        /// Completed or failed attempt index.
        attempt: u32,
        /// Maximum attempts configured on the policy.
        max_attempts: u32,
    },
}

/// Why appending to or verifying a [`CheckpointLog`](crate::checkpoint::CheckpointLog) failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum CheckpointError {
    /// Checkpoint `work_id` does not match the log's `work_id`.
    #[error("checkpoint work_id `{found}` does not match log work_id `{expected}`")]
    WorkMismatch {
        /// Expected work identifier.
        expected: WorkId,
        /// Mismatched work identifier.
        found: WorkId,
    },
    /// Checkpoint sequence numbers must increment strictly by `+1` starting from `1`.
    #[error("non-monotonic checkpoint sequence: expected {expected}, found {found}")]
    NonMonotonicSeq {
        /// Expected sequence number.
        expected: u64,
        /// Observed sequence number.
        found: u64,
    },
    /// Checkpoint `prev_digest` did not match the canonical digest of the preceding entry.
    #[error("broken checkpoint hash chain at seq {seq}: expected {expected:?}, found {found:?}")]
    BrokenChain {
        /// Sequence number where chain verification failed.
        seq: u64,
        /// Expected previous digest (`None` at `seq == 1`).
        expected: Option<ContentDigest>,
        /// Stored previous digest.
        found: Option<ContentDigest>,
    },
    /// A stale or out-of-order fencing token tried to mutate checkpoint history.
    #[error("stale checkpoint fence {presented} rejected (current fence is {current})")]
    StaleFence {
        /// Fence token presented with the checkpoint.
        presented: FenceToken,
        /// Authoritative fence token.
        current: FenceToken,
    },
    /// A zero fencing token (`0`) cannot record a checkpoint.
    #[error("checkpoint fence token must be non-zero")]
    ZeroFence,
    /// Recording a checkpoint requires an active lease on the work item.
    #[error("cannot checkpoint work `{work_id}` without an active lease")]
    NotLeased {
        /// Work identifier.
        work_id: WorkId,
    },
    /// The lease backing the checkpoint attempt has expired.
    #[error("cannot checkpoint `{work_id}`: lease expired at {expires_at} (now={now})")]
    LeaseExpired {
        /// Work identifier.
        work_id: WorkId,
        /// Lease expiration timestamp (Unix seconds).
        expires_at: u64,
        /// Caller-supplied timestamp (Unix seconds).
        now: u64,
    },
    /// Caller supplied a timestamp earlier than the active lease's recorded timestamps.
    #[error("checkpoint timestamp {now} regressed behind {previous}")]
    ClockRegression {
        /// Previously recorded timestamp (Unix seconds).
        previous: u64,
        /// Supplied timestamp (Unix seconds).
        now: u64,
    },
    /// A different holder tried to write a checkpoint for an active lease.
    #[error("checkpoint holder `{presented}` does not match active lease holder `{active}`")]
    HolderMismatch {
        /// Holder presented by the caller.
        presented: HolderId,
        /// Active lease holder.
        active: HolderId,
    },
    /// Checkpoint summary text must not be blank.
    #[error("checkpoint summary must not be blank")]
    EmptySummary,
    /// Sequence number overflowed `u64::MAX`.
    #[error("checkpoint sequence overflow")]
    SeqOverflow,
}

/// Why an [`OutboxLedger`](crate::outbox::OutboxLedger) operation failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum OutboxError {
    /// An entry with this [`OutboxId`] already exists under a different idempotency key.
    #[error("duplicate outbox id `{id}`")]
    DuplicateId {
        /// Colliding outbox identifier.
        id: OutboxId,
    },
    /// An existing [`IdempotencyKey`] was reused with conflicting payload, work ID, or destination.
    #[error("idempotency key `{key}` conflict: {reason}")]
    IdempotencyConflict {
        /// Reused idempotency key.
        key: IdempotencyKey,
        /// Description of the differing request field.
        reason: String,
    },
    /// Referenced [`OutboxId`] does not exist in the ledger.
    #[error("outbox entry `{id}` not found")]
    NotFound {
        /// Missing outbox identifier.
        id: OutboxId,
    },
    /// Illegal [`OutboxStatus`](crate::outbox::OutboxStatus) transition.
    #[error("illegal outbox transition for `{id}` from `{from}` to `{to}`")]
    InvalidTransition {
        /// Outbox entry identifier.
        id: OutboxId,
        /// Current status name.
        from: &'static str,
        /// Requested target status name.
        to: &'static str,
    },
    /// Fenced outbox enqueue request referenced a different [`WorkId`] than the guarded item.
    #[error("outbox request work_id `{found}` does not match work item `{expected}`")]
    WorkMismatch {
        /// Expected work identifier.
        expected: WorkId,
        /// Work identifier in the outbox request.
        found: WorkId,
    },
    /// Outbox destination string was blank.
    #[error("outbox destination must not be blank")]
    EmptyDestination,
    /// Dead-letter reason was blank.
    #[error("dead-letter reason must not be blank")]
    EmptyReason,
    /// Fenced outbox enqueue failed lease/fence verification.
    #[error(transparent)]
    Lease(#[from] LeaseError),
}

/// Top-level crate error unifying identifier, lease, checkpoint, outbox, and reconciliation errors.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum DurableError {
    /// Identifier or digest parsing failure.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Monotonic fence validation failure.
    #[error(transparent)]
    Fence(#[from] FenceError),
    /// Work FSM transition or invariant failure.
    #[error(transparent)]
    Transition(#[from] TransitionError),
    /// Lease lifecycle or stale-writer failure.
    #[error(transparent)]
    Lease(#[from] LeaseError),
    /// Retry policy or backoff failure.
    #[error(transparent)]
    Retry(#[from] RetryError),
    /// Checkpoint hash-chain or fenced append failure.
    #[error(transparent)]
    Checkpoint(#[from] CheckpointError),
    /// Outbox enqueue or delivery transition failure.
    #[error(transparent)]
    Outbox(#[from] OutboxError),
    /// Snapshot already contains a work item with this [`WorkId`].
    #[error("duplicate work id `{0}` in snapshot")]
    DuplicateWorkId(WorkId),
    /// Referenced [`WorkId`] does not exist in the snapshot.
    #[error("work item `{0}` not found in snapshot")]
    WorkNotFound(WorkId),
    /// A [`ReconcilePolicy`](crate::reconcile::ReconcilePolicy) failed validation.
    #[error("invalid reconcile policy: {reason}")]
    InvalidPolicy {
        /// Description of the invalid policy setting.
        reason: String,
    },
    /// A [`DurableSnapshot`](crate::reconcile::DurableSnapshot) failed structural validation.
    #[error("invalid durable snapshot: {reason}")]
    InvalidSnapshot {
        /// Description of the invalid snapshot invariant.
        reason: String,
    },
    /// A [`ReconcilePlan`](crate::reconcile::ReconcilePlan) could not be applied cleanly.
    #[error("invalid reconcile plan: {reason}")]
    InvalidPlan {
        /// Description of the plan mismatch or invalid action.
        reason: String,
    },
}
