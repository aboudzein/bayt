//! Kubernetes-style level-triggered reconciliation loop operating purely over durable snapshots.
//!
//! Instead of relying on fragile in-memory timers or edge-triggered startup suppressions that
//! silently drop pre-existing stalls and lost wakes, [`reconcile`] inspects the complete
//! [`DurableSnapshot`] at caller-supplied `now` and emits explicit, deterministic, idempotent
//! [`ReconcileAction`]s. Applying a plan via [`apply_plan`] drives the snapshot to a clean fixed
//! point where immediate re-reconciliation emits zero mutation actions.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{DurableError, LeaseError, TransitionError};
use crate::id::{ContentDigest, FenceToken, IdempotencyKey, OutboxId, WorkId, put_bytes};
use crate::lease::resume_work;
use crate::outbox::{EnqueueOutcome, OutboxLedger, OutboxRequest, OutboxStatus};
use crate::retry::RetryPolicy;
use crate::state::{WorkItem, WorkState, check_transition};

/// Domain tag used to derive deterministic dead-letter outbox IDs and keys.
pub const DEAD_LETTER_ID_TAG: &str = "bayt-durable-dlq-id-v1";

/// Domain tag used to hash dead-letter notification payloads.
pub const DEAD_LETTER_PAYLOAD_TAG: &str = "bayt-durable-dead-letter-v1";

/// Canonical destination recorded on automatic dead-letter outbox alerts.
pub const DEAD_LETTER_DESTINATION: &str = "dead_letter";

/// Policy controlling SLA stall thresholds, outbox retry timing, and backoff parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReconcilePolicy {
    /// Seconds a ready `Pending` (or retryable `Failed`) item may sit unclaimed before
    /// [`StallKind::UnclaimedPastSla`] is surfaced (`>= 1`).
    pub claim_sla_secs: u64,
    /// Seconds a `Suspended` item may sit past `since` before [`StallKind::SuspendedPastSla`] is
    /// surfaced (`>= 1`).
    pub suspend_sla_secs: u64,
    /// Delay in seconds before an unacknowledged dispatched outbox entry is retried (`>= 1`).
    pub outbox_retry_secs: u64,
    /// Maximum outbox dispatch attempts before moving an entry to `DeadLettered` (`>= 1`).
    pub max_outbox_attempts: u32,
    /// Retry policy applied when reclaiming expired leases.
    pub retry_policy: RetryPolicy,
}

impl ReconcilePolicy {
    /// Validates all policy bounds and nested [`RetryPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::InvalidPolicy`] or [`DurableError::Retry`] on invalid values.
    pub fn validate(&self) -> Result<(), DurableError> {
        if self.claim_sla_secs == 0 {
            return Err(DurableError::InvalidPolicy {
                reason: "claim_sla_secs must be at least 1".to_owned(),
            });
        }
        if self.suspend_sla_secs == 0 {
            return Err(DurableError::InvalidPolicy {
                reason: "suspend_sla_secs must be at least 1".to_owned(),
            });
        }
        if self.outbox_retry_secs == 0 {
            return Err(DurableError::InvalidPolicy {
                reason: "outbox_retry_secs must be at least 1".to_owned(),
            });
        }
        if self.max_outbox_attempts == 0 {
            return Err(DurableError::InvalidPolicy {
                reason: "max_outbox_attempts must be at least 1".to_owned(),
            });
        }
        self.retry_policy.validate()?;
        Ok(())
    }
}

impl Default for ReconcilePolicy {
    fn default() -> Self {
        Self {
            claim_sla_secs: 300,
            suspend_sla_secs: 3_600,
            outbox_retry_secs: 30,
            max_outbox_attempts: 5,
            retry_policy: RetryPolicy::default(),
        }
    }
}

/// Complete durable state snapshot evaluated by the level-triggered [`reconcile`] loop.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableSnapshot {
    /// Durable work items keyed deterministically by [`WorkId`].
    pub items: BTreeMap<WorkId, WorkItem>,
    /// Durable outbound wake/alert ledger.
    pub outbox: OutboxLedger,
    /// Active focus stack / room tracking identifiers that should not retain terminal work items.
    pub active_focus: BTreeSet<WorkId>,
}

impl DurableSnapshot {
    /// Creates an empty [`DurableSnapshot`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: BTreeMap::new(),
            outbox: OutboxLedger::new(),
            active_focus: BTreeSet::new(),
        }
    }

    /// Inserts a new [`WorkItem`], rejecting duplicate [`WorkId`] entries.
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::DuplicateWorkId`] or [`DurableError::Transition`].
    pub fn insert_work(&mut self, item: WorkItem) -> Result<(), DurableError> {
        item.validate()?;
        if self.items.contains_key(&item.id) {
            return Err(DurableError::DuplicateWorkId(item.id));
        }
        self.items.insert(item.id.clone(), item);
        Ok(())
    }

    /// Inserts or replaces a [`WorkItem`] after validating its structural invariants.
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::Transition`] if `item.validate()` fails.
    pub fn upsert_work(&mut self, item: WorkItem) -> Result<(), DurableError> {
        item.validate()?;
        self.items.insert(item.id.clone(), item);
        Ok(())
    }

    /// Returns a shared reference to the [`WorkItem`] for `id`.
    #[must_use]
    pub fn get_work(&self, id: &WorkId) -> Option<&WorkItem> {
        self.items.get(id)
    }

    /// Returns a mutable reference to the [`WorkItem`] for `id`.
    #[must_use]
    pub fn get_work_mut(&mut self, id: &WorkId) -> Option<&mut WorkItem> {
        self.items.get_mut(id)
    }

    /// Adds `id` to the active focus tracking set.
    pub fn add_focus(&mut self, id: WorkId) {
        self.active_focus.insert(id);
    }

    /// Removes `id` from the active focus tracking set.
    pub fn remove_focus(&mut self, id: &WorkId) -> bool {
        self.active_focus.remove(id)
    }

    /// Validates map key consistency and every contained [`WorkItem`].
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::InvalidSnapshot`] or [`DurableError::Transition`] on mismatch.
    pub fn validate(&self) -> Result<(), DurableError> {
        for (key, item) in &self.items {
            if key != &item.id {
                return Err(DurableError::InvalidSnapshot {
                    reason: format!(
                        "snapshot work map key `{key}` mismatches item id `{}`",
                        item.id
                    ),
                });
            }
            item.validate()?;
        }
        Ok(())
    }
}

/// Classification of a live stall detected by level-triggered reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StallKind {
    /// Work has been ready and unclaimed longer than `claim_sla_secs`.
    UnclaimedPastSla,
    /// Work has been suspended without automatic wake longer than `suspend_sla_secs`.
    SuspendedPastSla,
    /// Open non-terminal work has `has_handler == false`.
    MissingHandler,
}

/// One deterministic action emitted by [`reconcile`] and executed by [`apply_plan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ReconcileAction {
    /// Reclaims an expired lease back to `Pending` with backoff, or marks it terminal `Failed`
    /// with a dead-letter outbox alert.
    ReclaimExpiredLease {
        /// Affected work item identifier.
        work_id: WorkId,
        /// Fencing token of the expired lease being reclaimed.
        expired_fence: FenceToken,
        /// Target state (`Pending` or `Failed { terminal: true, .. }`).
        next_state: WorkState,
    },
    /// Transitions a `Suspended` item whose `resume_after <= now` back to `Pending`.
    ResumeDue {
        /// Suspended work item identifier.
        work_id: WorkId,
    },
    /// Emits (or re-emits) an unacknowledged outbox entry whose `next_attempt_at <= now`.
    DeliverOutbox {
        /// Target outbox entry identifier.
        outbox_id: OutboxId,
        /// 1-based attempt number for this dispatch.
        attempt: u32,
    },
    /// Moves an outbox entry that exhausted `max_outbox_attempts` to `DeadLettered`.
    DeadLetterOutbox {
        /// Target outbox entry identifier.
        outbox_id: OutboxId,
        /// Explanation recorded on the dead-lettered entry.
        reason: String,
    },
    /// Level-triggered stall observation emitted unconditionally whenever a stall condition holds
    /// (never suppressed across process restarts).
    SurfaceStall {
        /// Stalled work item identifier.
        work_id: WorkId,
        /// Reason the work item is stalled.
        kind: StallKind,
        /// Timestamp (Unix seconds) when the stall condition began.
        stalled_since: u64,
    },
    /// Removes a terminal (`Completed`, `Canceled`, or terminal `Failed`) work item from active
    /// focus sets.
    PruneTerminalFromFocus {
        /// Terminal work item identifier to prune.
        work_id: WorkId,
    },
}

impl ReconcileAction {
    /// Returns `true` if applying this action mutates [`DurableSnapshot`] state.
    ///
    /// [`ReconcileAction::SurfaceStall`] is an observation emitted level-triggered on every tick
    /// while the stall persists, so `is_mutation()` returns `false` for it.
    #[must_use]
    pub const fn is_mutation(&self) -> bool {
        !matches!(self, Self::SurfaceStall { .. })
    }

    /// Returns `true` if this action is a level-triggered stall observation.
    #[must_use]
    pub const fn is_observation(&self) -> bool {
        matches!(self, Self::SurfaceStall { .. })
    }
}

/// Complete deterministic plan produced by [`reconcile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilePlan {
    /// Timestamp (`now`) at which the plan was computed.
    pub evaluated_at: u64,
    /// Outbox retry delay carried from [`ReconcilePolicy::outbox_retry_secs`].
    pub outbox_retry_secs: u64,
    /// Ordered list of deterministic state-recovery, delivery, focus-hygiene, and stall actions.
    pub actions: Vec<ReconcileAction>,
}

impl ReconcilePlan {
    /// Returns `true` if no actions (neither mutations nor stall observations) were emitted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Returns `true` if the plan contains at least one state-mutating action.
    #[must_use]
    pub fn has_mutations(&self) -> bool {
        self.actions.iter().any(ReconcileAction::is_mutation)
    }

    /// Iterates over all state-mutating actions in execution order.
    pub fn mutation_actions(&self) -> impl Iterator<Item = &ReconcileAction> {
        self.actions.iter().filter(|a| a.is_mutation())
    }

    /// Iterates over all surfaced stall observations.
    pub fn stall_actions(&self) -> impl Iterator<Item = &ReconcileAction> {
        self.actions.iter().filter(|a| a.is_observation())
    }
}

/// Summary counts returned by [`apply_plan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApplyReport {
    /// Number of expired leases reclaimed.
    pub reclaimed_leases: usize,
    /// Number of due suspended items resumed.
    pub resumed_items: usize,
    /// Number of outbox entries dispatched.
    pub outbox_deliveries: usize,
    /// Number of outbox entries moved to `DeadLettered`.
    pub outbox_dead_lettered: usize,
    /// Number of dead-letter alert outbox entries created during terminal lease reclamation.
    pub dead_letter_alerts_enqueued: usize,
    /// Number of terminal work IDs pruned from `active_focus`.
    pub pruned_focus_ids: usize,
    /// Number of stall observations recorded in the plan.
    pub stalls_surfaced: usize,
}

fn dlq_seed_bytes(work_id: &WorkId, expired_fence: FenceToken) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    put_bytes(&mut out, work_id.as_str().as_bytes());
    out.extend_from_slice(&expired_fence.get().to_be_bytes());
    out
}

/// Computes the deterministic [`OutboxId`] (`"dlq-<32hex>"`) for a terminal lease-reclamation alert.
#[must_use]
pub fn dead_letter_outbox_id(work_id: &WorkId, expired_fence: FenceToken) -> OutboxId {
    let digest =
        ContentDigest::of_tagged(DEAD_LETTER_ID_TAG, &dlq_seed_bytes(work_id, expired_fence));
    let hex = digest.to_hex();
    OutboxId::from_trusted(format!("dlq-{}", &hex[..32]))
}

/// Computes the deterministic [`IdempotencyKey`] (`"dlq-key-<32hex>"`) for a terminal
/// lease-reclamation alert.
#[must_use]
pub fn dead_letter_idempotency_key(work_id: &WorkId, expired_fence: FenceToken) -> IdempotencyKey {
    let digest =
        ContentDigest::of_tagged(DEAD_LETTER_ID_TAG, &dlq_seed_bytes(work_id, expired_fence));
    let hex = digest.to_hex();
    IdempotencyKey::from_trusted(format!("dlq-key-{}", &hex[..32]))
}

/// Computes the canonical [`ContentDigest`] of the dead-letter payload for `(work_id, expired_fence)`.
#[must_use]
pub fn dead_letter_payload_digest(work_id: &WorkId, expired_fence: FenceToken) -> ContentDigest {
    ContentDigest::of_tagged(
        DEAD_LETTER_PAYLOAD_TAG,
        &dlq_seed_bytes(work_id, expired_fence),
    )
}

/// Evaluates `snapshot` at `now` under `policy` and returns an explicit, deterministic
/// [`ReconcilePlan`].
///
/// Pure and level-triggered: given the same snapshot, policy, and `now`, it computes the exact
/// same plan with zero hidden timers or startup-suppression state. Running
/// `reconcile(&apply_plan_result, policy, now)` immediately afterward always yields zero mutation
/// actions.
///
/// # Errors
///
/// Returns [`DurableError`] if `policy` or `snapshot` fails validation or retry backoff fails.
pub fn reconcile(
    snapshot: &DurableSnapshot,
    policy: &ReconcilePolicy,
    now: u64,
) -> Result<ReconcilePlan, DurableError> {
    policy.validate()?;
    snapshot.validate()?;

    let mut acc = ReconcileAccum {
        actions: Vec::new(),
        became_terminal: BTreeSet::new(),
        pending_dlq_deliveries: Vec::new(),
    };

    for (work_id, item) in &snapshot.items {
        reconcile_work_item(snapshot, policy, now, work_id, item, &mut acc)?;
    }

    for entry in snapshot.outbox.entries() {
        reconcile_outbox_entry(entry, policy, now, &mut acc.actions);
    }

    for dlq_id in acc.pending_dlq_deliveries {
        acc.actions.push(ReconcileAction::DeliverOutbox {
            outbox_id: dlq_id,
            attempt: 1,
        });
    }

    for work_id in &snapshot.active_focus {
        let is_terminal = acc.became_terminal.contains(work_id)
            || snapshot
                .items
                .get(work_id)
                .is_some_and(WorkItem::is_terminal);
        if is_terminal {
            acc.actions.push(ReconcileAction::PruneTerminalFromFocus {
                work_id: work_id.clone(),
            });
        }
    }

    Ok(ReconcilePlan {
        evaluated_at: now,
        outbox_retry_secs: policy.outbox_retry_secs,
        actions: acc.actions,
    })
}

struct ReconcileAccum {
    actions: Vec<ReconcileAction>,
    became_terminal: BTreeSet<WorkId>,
    pending_dlq_deliveries: Vec<OutboxId>,
}

fn reconcile_work_item(
    snapshot: &DurableSnapshot,
    policy: &ReconcilePolicy,
    now: u64,
    work_id: &WorkId,
    item: &WorkItem,
    acc: &mut ReconcileAccum,
) -> Result<(), DurableError> {
    match &item.state {
        WorkState::Leased { lease } if lease.is_expired(now) => {
            let effective_max = item.max_attempts.min(policy.retry_policy.max_attempts);
            if item.attempts < effective_max {
                let delay = policy.retry_policy.delay_secs(work_id, item.attempts)?;
                let ready_at = now.saturating_add(delay);
                acc.actions.push(ReconcileAction::ReclaimExpiredLease {
                    work_id: work_id.clone(),
                    expired_fence: lease.fence,
                    next_state: WorkState::Pending { ready_at },
                });
            } else {
                let next_state = WorkState::Failed {
                    failed_at: now,
                    reason: format!(
                        "lease expired after {} attempt(s) at fence {}",
                        item.attempts, lease.fence
                    ),
                    terminal: true,
                };
                acc.actions.push(ReconcileAction::ReclaimExpiredLease {
                    work_id: work_id.clone(),
                    expired_fence: lease.fence,
                    next_state,
                });
                acc.became_terminal.insert(work_id.clone());

                let dlq_id = dead_letter_outbox_id(work_id, lease.fence);
                let dlq_key = dead_letter_idempotency_key(work_id, lease.fence);
                if snapshot.outbox.get(&dlq_id).is_none()
                    && snapshot.outbox.get_by_key(&dlq_key).is_none()
                {
                    acc.pending_dlq_deliveries.push(dlq_id);
                }
            }
        }
        WorkState::Suspended {
            since,
            resume_after,
            ..
        } => {
            if resume_after.is_some_and(|t| t <= now) {
                acc.actions.push(ReconcileAction::ResumeDue {
                    work_id: work_id.clone(),
                });
                if !item.has_handler {
                    acc.actions.push(ReconcileAction::SurfaceStall {
                        work_id: work_id.clone(),
                        kind: StallKind::MissingHandler,
                        stalled_since: now,
                    });
                }
            } else {
                if !item.has_handler {
                    acc.actions.push(ReconcileAction::SurfaceStall {
                        work_id: work_id.clone(),
                        kind: StallKind::MissingHandler,
                        stalled_since: *since,
                    });
                }
                if now >= *since && now - *since >= policy.suspend_sla_secs {
                    acc.actions.push(ReconcileAction::SurfaceStall {
                        work_id: work_id.clone(),
                        kind: StallKind::SuspendedPastSla,
                        stalled_since: *since,
                    });
                }
            }
        }
        WorkState::Pending { ready_at } => {
            push_unclaimed_stalls(
                work_id,
                item.has_handler,
                *ready_at,
                policy,
                now,
                &mut acc.actions,
            );
        }
        WorkState::Failed {
            terminal: false,
            failed_at,
            ..
        } => {
            push_unclaimed_stalls(
                work_id,
                item.has_handler,
                *failed_at,
                policy,
                now,
                &mut acc.actions,
            );
        }
        WorkState::Leased { .. }
        | WorkState::Completed { .. }
        | WorkState::Failed { terminal: true, .. }
        | WorkState::Canceled { .. } => {}
    }
    Ok(())
}

fn push_unclaimed_stalls(
    work_id: &WorkId,
    has_handler: bool,
    since: u64,
    policy: &ReconcilePolicy,
    now: u64,
    actions: &mut Vec<ReconcileAction>,
) {
    if !has_handler && since <= now {
        actions.push(ReconcileAction::SurfaceStall {
            work_id: work_id.clone(),
            kind: StallKind::MissingHandler,
            stalled_since: since,
        });
    }
    if now >= since && now - since >= policy.claim_sla_secs {
        actions.push(ReconcileAction::SurfaceStall {
            work_id: work_id.clone(),
            kind: StallKind::UnclaimedPastSla,
            stalled_since: since,
        });
    }
}

fn reconcile_outbox_entry(
    entry: &crate::outbox::OutboxEntry,
    policy: &ReconcilePolicy,
    now: u64,
    actions: &mut Vec<ReconcileAction>,
) {
    match &entry.status {
        OutboxStatus::Pending => {
            if entry.next_attempt_at <= now {
                actions.push(ReconcileAction::DeliverOutbox {
                    outbox_id: entry.id.clone(),
                    attempt: 1,
                });
            }
        }
        OutboxStatus::Dispatched { at, attempts } => {
            if entry.next_attempt_at <= now && *at < now {
                if *attempts >= policy.max_outbox_attempts {
                    actions.push(ReconcileAction::DeadLetterOutbox {
                        outbox_id: entry.id.clone(),
                        reason: format!("outbox delivery exhausted after {attempts} attempt(s)"),
                    });
                } else {
                    actions.push(ReconcileAction::DeliverOutbox {
                        outbox_id: entry.id.clone(),
                        attempt: attempts.saturating_add(1),
                    });
                }
            }
        }
        OutboxStatus::Acked { .. } | OutboxStatus::DeadLettered { .. } => {}
    }
}

/// Applies every action in `plan` atomically to `snapshot` at `now`.
///
/// # Errors
///
/// Returns [`DurableError`] if `plan.outbox_retry_secs == 0`, a referenced work or outbox entry
/// is missing, or any precondition (expired lease, matching fence, expected attempt number, or
/// terminal status) disagrees with the current `snapshot`.
pub fn apply_plan(
    snapshot: &mut DurableSnapshot,
    plan: &ReconcilePlan,
    now: u64,
) -> Result<ApplyReport, DurableError> {
    if plan.outbox_retry_secs == 0 {
        return Err(DurableError::InvalidPlan {
            reason: "plan outbox_retry_secs must be at least 1".to_owned(),
        });
    }
    snapshot.validate()?;

    let mut report = ApplyReport::default();

    for action in &plan.actions {
        match action {
            ReconcileAction::ReclaimExpiredLease {
                work_id,
                expired_fence,
                next_state,
            } => {
                apply_reclaim_expired_lease(
                    snapshot,
                    work_id,
                    *expired_fence,
                    next_state,
                    now,
                    &mut report,
                )?;
            }
            ReconcileAction::ResumeDue { work_id } => {
                apply_resume_due(snapshot, work_id, now, &mut report)?;
            }
            ReconcileAction::DeliverOutbox { outbox_id, attempt } => {
                apply_deliver_outbox(
                    snapshot,
                    outbox_id,
                    *attempt,
                    plan.outbox_retry_secs,
                    now,
                    &mut report,
                )?;
            }
            ReconcileAction::DeadLetterOutbox { outbox_id, reason } => {
                snapshot
                    .outbox
                    .mark_dead_lettered(outbox_id, reason.clone(), now)?;
                report.outbox_dead_lettered += 1;
            }
            ReconcileAction::SurfaceStall { .. } => {
                report.stalls_surfaced += 1;
            }
            ReconcileAction::PruneTerminalFromFocus { work_id } => {
                apply_prune_terminal_from_focus(snapshot, work_id, &mut report)?;
            }
        }
    }

    Ok(report)
}

fn apply_reclaim_expired_lease(
    snapshot: &mut DurableSnapshot,
    work_id: &WorkId,
    expired_fence: FenceToken,
    next_state: &WorkState,
    now: u64,
    report: &mut ApplyReport,
) -> Result<(), DurableError> {
    let item = snapshot
        .items
        .get_mut(work_id)
        .ok_or_else(|| DurableError::WorkNotFound(work_id.clone()))?;

    let WorkState::Leased { lease } = &item.state else {
        return Err(DurableError::Lease(LeaseError::NotLeased {
            work_id: work_id.clone(),
            state: item.state.name(),
        }));
    };
    if lease.fence != expired_fence {
        return Err(DurableError::Lease(LeaseError::StaleFence {
            presented: expired_fence,
            current: lease.fence,
        }));
    }
    if !lease.is_expired(now) {
        return Err(DurableError::InvalidPlan {
            reason: format!(
                "lease `{}` on `{work_id}` expires at {} (> now={now})",
                lease.lease_id, lease.expires_at
            ),
        });
    }
    if !matches!(
        next_state,
        WorkState::Pending { .. } | WorkState::Failed { terminal: true, .. }
    ) {
        return Err(DurableError::InvalidPlan {
            reason: format!(
                "reclaim next_state `{}` must be pending or failed_terminal",
                next_state.name()
            ),
        });
    }
    check_transition(&item.id, &item.state, next_state)?;
    item.state = next_state.clone();
    item.updated_at = now;
    item.validate()?;
    report.reclaimed_leases += 1;

    if next_state.is_terminal() {
        let dlq_req = OutboxRequest {
            id: dead_letter_outbox_id(work_id, expired_fence),
            work_id: work_id.clone(),
            idempotency_key: dead_letter_idempotency_key(work_id, expired_fence),
            destination: DEAD_LETTER_DESTINATION.to_owned(),
            payload_digest: dead_letter_payload_digest(work_id, expired_fence),
        };
        if let EnqueueOutcome::Created(_) = snapshot.outbox.enqueue(dlq_req, now)? {
            report.dead_letter_alerts_enqueued += 1;
        }
    }
    Ok(())
}

fn apply_resume_due(
    snapshot: &mut DurableSnapshot,
    work_id: &WorkId,
    now: u64,
    report: &mut ApplyReport,
) -> Result<(), DurableError> {
    let item = snapshot
        .items
        .get_mut(work_id)
        .ok_or_else(|| DurableError::WorkNotFound(work_id.clone()))?;
    match &item.state {
        WorkState::Suspended {
            resume_after: Some(t),
            ..
        } if *t <= now => {}
        other => {
            return Err(DurableError::InvalidPlan {
                reason: format!(
                    "cannot resume `{work_id}` in state `{}` at {now}",
                    other.name()
                ),
            });
        }
    }
    resume_work(item, now)?;
    report.resumed_items += 1;
    Ok(())
}

fn apply_deliver_outbox(
    snapshot: &mut DurableSnapshot,
    outbox_id: &OutboxId,
    attempt: u32,
    outbox_retry_secs: u64,
    now: u64,
    report: &mut ApplyReport,
) -> Result<(), DurableError> {
    let expected_attempt = match snapshot.outbox.get(outbox_id).map(|e| &e.status) {
        Some(OutboxStatus::Pending) => 1,
        Some(OutboxStatus::Dispatched { attempts, .. }) => attempts.saturating_add(1),
        Some(other) => {
            return Err(DurableError::InvalidPlan {
                reason: format!(
                    "cannot deliver outbox `{outbox_id}` in state `{}`",
                    other.name()
                ),
            });
        }
        None => {
            return Err(DurableError::InvalidPlan {
                reason: format!("outbox `{outbox_id}` not found"),
            });
        }
    };
    if attempt != expected_attempt {
        return Err(DurableError::InvalidPlan {
            reason: format!(
                "outbox `{outbox_id}` attempt mismatch: expected {expected_attempt}, got {attempt}"
            ),
        });
    }
    snapshot
        .outbox
        .mark_dispatched(outbox_id, now, outbox_retry_secs)?;
    report.outbox_deliveries += 1;
    Ok(())
}

fn apply_prune_terminal_from_focus(
    snapshot: &mut DurableSnapshot,
    work_id: &WorkId,
    report: &mut ApplyReport,
) -> Result<(), DurableError> {
    let is_terminal = snapshot
        .items
        .get(work_id)
        .is_some_and(WorkItem::is_terminal);
    if !is_terminal {
        return Err(DurableError::Transition(
            TransitionError::InvalidTransition {
                work_id: work_id.clone(),
                from: snapshot
                    .items
                    .get(work_id)
                    .map_or("missing", |i| i.state.name()),
                to: "pruned_from_focus",
            },
        ));
    }
    if snapshot.active_focus.remove(work_id) {
        report.pruned_focus_ids += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{HolderId, LeaseId};
    use crate::lease::{LeaseConfig, acquire_lease, complete_work, suspend_work};
    use crate::state::SuspendReason;

    #[test]
    fn reconcile_surfaces_preexisting_stalls_after_restart_and_is_idempotent() {
        let w_stalled = WorkId::new("task:stalled").unwrap();
        let w_no_handler = WorkId::new("task:no-handler").unwrap();
        let w_done = WorkId::new("task:done").unwrap();
        let w_expired = WorkId::new("task:expired").unwrap();

        let mut snap = DurableSnapshot::new();

        // Pre-existing work item stalled before "restart" (no startup suppression!).
        snap.insert_work(WorkItem::new(w_stalled.clone(), 3, 100, true).unwrap())
            .unwrap();
        snap.insert_work(WorkItem::new(w_no_handler.clone(), 3, 900, false).unwrap())
            .unwrap();

        // Completed work still sitting in active_focus.
        let mut done_item = WorkItem::new(w_done.clone(), 2, 100, true).unwrap();
        let cfg = LeaseConfig::new(30, 300).unwrap();
        let holder = HolderId::new("worker-1").unwrap();
        let l_done = acquire_lease(
            &mut done_item,
            holder.clone(),
            LeaseId::new("l-done").unwrap(),
            &cfg,
            110,
        )
        .unwrap();
        complete_work(
            &mut done_item,
            &holder,
            l_done.fence,
            ContentDigest::of_bytes(b"done"),
            120,
        )
        .unwrap();
        snap.insert_work(done_item).unwrap();
        snap.add_focus(w_done.clone());

        // Expired lease on last attempt -> terminal Failed + DLQ alert + focus prune.
        let mut exp_item = WorkItem::new(w_expired.clone(), 1, 200, true).unwrap();
        acquire_lease(
            &mut exp_item,
            holder,
            LeaseId::new("l-exp").unwrap(),
            &cfg,
            200,
        )
        .unwrap();
        snap.insert_work(exp_item).unwrap();
        snap.add_focus(w_expired.clone());

        // Round-trip through JSON to simulate fresh process restart with zero RAM state.
        let persisted = serde_json::to_string(&snap).unwrap();
        let mut recovered: DurableSnapshot = serde_json::from_str(&persisted).unwrap();

        let policy = ReconcilePolicy::default();
        let now = 1_000;
        let plan1 = reconcile(&recovered, &policy, now).unwrap();

        assert!(plan1.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::SurfaceStall {
                work_id,
                kind: StallKind::UnclaimedPastSla,
                stalled_since: 100,
            } if work_id == &w_stalled
        )));
        assert!(plan1.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::SurfaceStall {
                work_id,
                kind: StallKind::MissingHandler,
                stalled_since: 900,
            } if work_id == &w_no_handler
        )));
        assert!(plan1.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::PruneTerminalFromFocus { work_id } if work_id == &w_done
        )));
        assert!(plan1.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::PruneTerminalFromFocus { work_id } if work_id == &w_expired
        )));

        let report = apply_plan(&mut recovered, &plan1, now).unwrap();
        assert_eq!(report.reclaimed_leases, 1);
        assert_eq!(report.dead_letter_alerts_enqueued, 1);
        assert_eq!(report.outbox_deliveries, 1);
        assert_eq!(report.pruned_focus_ids, 2);
        assert!(recovered.active_focus.is_empty());

        // Immediate re-reconcile emits zero mutation actions (idempotence).
        let plan2 = reconcile(&recovered, &policy, now).unwrap();
        assert!(!plan2.has_mutations());
    }

    #[test]
    fn scheduled_suspension_resumes_when_due() {
        let id = WorkId::new("task:sched").unwrap();
        let holder = HolderId::new("worker-1").unwrap();
        let cfg = LeaseConfig::default();
        let mut item = WorkItem::new(id.clone(), 3, 100, true).unwrap();
        let l = acquire_lease(
            &mut item,
            holder.clone(),
            LeaseId::new("l1").unwrap(),
            &cfg,
            100,
        )
        .unwrap();
        suspend_work(
            &mut item,
            &holder,
            l.fence,
            SuspendReason::Scheduled,
            Some(200),
            120,
        )
        .unwrap();

        let mut snap = DurableSnapshot::new();
        snap.insert_work(item).unwrap();
        let policy = ReconcilePolicy::default();

        assert!(reconcile(&snap, &policy, 199).unwrap().is_empty());

        let plan = reconcile(&snap, &policy, 200).unwrap();
        assert_eq!(
            plan.actions,
            vec![ReconcileAction::ResumeDue {
                work_id: id.clone()
            }]
        );
        apply_plan(&mut snap, &plan, 200).unwrap();
        assert_eq!(
            snap.get_work(&id).unwrap().state,
            WorkState::Pending { ready_at: 200 }
        );
        assert!(!reconcile(&snap, &policy, 200).unwrap().has_mutations());
    }

    #[test]
    fn suspend_sla_and_outbox_dead_letter_transitions() {
        let id = WorkId::new("task:sla").unwrap();
        let holder = HolderId::new("worker-1").unwrap();
        let cfg = LeaseConfig::default();
        let mut item = WorkItem::new(id.clone(), 3, 100, true).unwrap();
        let l = acquire_lease(
            &mut item,
            holder.clone(),
            LeaseId::new("l1").unwrap(),
            &cfg,
            100,
        )
        .unwrap();
        suspend_work(
            &mut item,
            &holder,
            l.fence,
            SuspendReason::AwaitingHuman,
            None,
            110,
        )
        .unwrap();

        let mut snap = DurableSnapshot::new();
        snap.insert_work(item).unwrap();

        let ob_id = OutboxId::new("ob-max").unwrap();
        snap.outbox
            .enqueue(
                OutboxRequest {
                    id: ob_id.clone(),
                    work_id: id.clone(),
                    idempotency_key: IdempotencyKey::new("k-max").unwrap(),
                    destination: "room:main".to_owned(),
                    payload_digest: ContentDigest::of_bytes(b"wake"),
                },
                110,
            )
            .unwrap();

        let policy = ReconcilePolicy {
            claim_sla_secs: 60,
            suspend_sla_secs: 100,
            outbox_retry_secs: 15,
            max_outbox_attempts: 2,
            retry_policy: RetryPolicy::default(),
        };

        // Tick 1 at 110 -> DeliverOutbox(attempt 1).
        let p1 = reconcile(&snap, &policy, 110).unwrap();
        apply_plan(&mut snap, &p1, 110).unwrap();
        // Tick 2 at 125 -> DeliverOutbox(attempt 2).
        let p2 = reconcile(&snap, &policy, 125).unwrap();
        apply_plan(&mut snap, &p2, 125).unwrap();
        // Tick 3 at 210 -> DeadLetterOutbox + SuspendedPastSla surfaced.
        let p3 = reconcile(&snap, &policy, 210).unwrap();
        assert!(p3.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::DeadLetterOutbox { outbox_id, .. } if outbox_id == &ob_id
        )));
        assert!(p3.actions.iter().any(|a| matches!(
            a,
            ReconcileAction::SurfaceStall {
                work_id,
                kind: StallKind::SuspendedPastSla,
                stalled_since: 110
            } if work_id == &id
        )));
        apply_plan(&mut snap, &p3, 210).unwrap();
        assert!(matches!(
            snap.outbox.get(&ob_id).map(|e| &e.status),
            Some(OutboxStatus::DeadLettered { .. })
        ));
        assert!(!reconcile(&snap, &policy, 210).unwrap().has_mutations());
    }
}
