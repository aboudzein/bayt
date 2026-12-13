//! Time-bounded exclusive leases, monotonic fencing validation, and fenced state transitions.
//!
//! Every mutating operation by a lease holder presents `(holder, presented_fence)` and an explicit
//! `now: u64`. Operations presenting an outdated fence (`presented_fence != item.current_fence`)
//! or an expired lease (`now >= expires_at`) are deterministically rejected, eliminating
//! split-brain zombie writers.

use serde::{Deserialize, Serialize};

use crate::error::{FenceError, LeaseError, TransitionError};
use crate::id::{ContentDigest, FenceToken, HolderId, LeaseId};
use crate::state::{SuspendReason, WorkItem, WorkState, check_transition};

/// Default lease duration in seconds (`60s`).
pub const DEFAULT_LEASE_TTL_SECS: u64 = 60;

/// Default maximum permitted lease duration in seconds (`3600s`).
pub const DEFAULT_MAX_LEASE_TTL_SECS: u64 = 3_600;

/// An active or expired time-bounded claim on a [`WorkItem`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Lease {
    /// Unique identifier for this lease acquisition.
    pub lease_id: LeaseId,
    /// Holder currently claiming ownership.
    pub holder: HolderId,
    /// Strictly monotonic fencing token bound to this acquisition.
    pub fence: FenceToken,
    /// Unix timestamp (seconds) when the lease was acquired.
    pub acquired_at: u64,
    /// Unix timestamp (seconds) of the latest successful acquisition or heartbeat renewal.
    pub heartbeat_at: u64,
    /// Exclusive upper-bound expiration timestamp (`lease` is active iff
    /// `acquired_at <= now < expires_at`).
    pub expires_at: u64,
}

impl Lease {
    /// Returns `true` if `now` falls inside the half-open active interval
    /// `[acquired_at, expires_at)`.
    #[must_use]
    pub const fn is_active(&self, now: u64) -> bool {
        now >= self.acquired_at && now < self.expires_at
    }

    /// Returns `true` if the lease has expired at `now` (`now >= expires_at`).
    #[must_use]
    pub const fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Returns whole seconds remaining until expiry at `now`, or `0` if expired.
    #[must_use]
    pub const fn remaining_secs(&self, now: u64) -> u64 {
        self.expires_at.saturating_sub(now)
    }
}

/// Configuration bounding lease durations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LeaseConfig {
    /// Lease duration granted on acquisition or renewal, in seconds.
    pub ttl_secs: u64,
    /// Hard ceiling on `ttl_secs`, in seconds.
    pub max_ttl_secs: u64,
}

impl LeaseConfig {
    /// Constructs and validates a [`LeaseConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`LeaseError::InvalidTtl`] if `ttl_secs == 0` or `ttl_secs > max_ttl_secs`.
    pub fn new(ttl_secs: u64, max_ttl_secs: u64) -> Result<Self, LeaseError> {
        let cfg = Self {
            ttl_secs,
            max_ttl_secs,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates that `1 <= ttl_secs <= max_ttl_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`LeaseError::InvalidTtl`] if invalid.
    pub const fn validate(&self) -> Result<(), LeaseError> {
        if self.ttl_secs == 0 || self.ttl_secs > self.max_ttl_secs {
            return Err(LeaseError::InvalidTtl {
                ttl_secs: self.ttl_secs,
                max_ttl_secs: self.max_ttl_secs,
            });
        }
        Ok(())
    }
}

impl Default for LeaseConfig {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_LEASE_TTL_SECS,
            max_ttl_secs: DEFAULT_MAX_LEASE_TTL_SECS,
        }
    }
}

/// Verifies that `(holder, presented_fence)` owns a valid, non-expired active lease at `now`.
///
/// Checks stale fences before terminal-state checks so a displaced zombie writer always observes
/// [`LeaseError::StaleFence`] rather than leaking or confusing subsequent state changes.
pub(crate) fn verify_active_holder<'a>(
    item: &'a WorkItem,
    holder: &HolderId,
    presented_fence: FenceToken,
    now: u64,
) -> Result<&'a Lease, LeaseError> {
    if presented_fence < item.current_fence {
        return Err(LeaseError::StaleFence {
            presented: presented_fence,
            current: item.current_fence,
        });
    }
    item.validate()?;
    if item.is_terminal() {
        return Err(LeaseError::Transition(TransitionError::TerminalState {
            work_id: item.id.clone(),
            state: item.state.name(),
        }));
    }
    if presented_fence.is_zero() && item.current_fence.is_zero() {
        return Err(LeaseError::Fence(FenceError::ZeroToken));
    }
    if presented_fence != item.current_fence {
        return Err(LeaseError::StaleFence {
            presented: presented_fence,
            current: item.current_fence,
        });
    }
    let lease = match &item.state {
        WorkState::Leased { lease } => lease,
        other => {
            return Err(LeaseError::NotLeased {
                work_id: item.id.clone(),
                state: other.name(),
            });
        }
    };
    let min_time = lease.acquired_at.max(lease.heartbeat_at);
    if now < min_time {
        return Err(LeaseError::ClockRegression {
            previous: min_time,
            now,
        });
    }
    if lease.is_expired(now) {
        return Err(LeaseError::Expired {
            work_id: item.id.clone(),
            lease_id: lease.lease_id.clone(),
            expires_at: lease.expires_at,
            now,
        });
    }
    if &lease.holder != holder {
        return Err(LeaseError::HolderMismatch {
            presented: holder.clone(),
            active: lease.holder.clone(),
        });
    }
    Ok(lease)
}

/// Acquires an exclusive time-bounded [`Lease`] on a ready [`WorkState::Pending`] item.
///
/// Increments `item.attempts` and strictly advances `item.current_fence` by `+1`.
///
/// # Errors
///
/// Returns [`LeaseError`] if:
/// - `config` or `item` is invalid,
/// - the item is already leased ([`LeaseError::AlreadyLeased`] or [`LeaseError::Expired`]),
/// - the item is terminal ([`TransitionError::TerminalState`]) or non-pending
///   ([`TransitionError::InvalidTransition`]),
/// - `now < ready_at` ([`TransitionError::NotReady`]),
/// - `item.attempts >= item.max_attempts` ([`TransitionError::AttemptsExhausted`]),
/// - `now` regressed behind `item.updated_at` ([`LeaseError::ClockRegression`]), or
/// - `current_fence` / `expires_at` overflows.
pub fn acquire_lease(
    item: &mut WorkItem,
    holder: HolderId,
    lease_id: LeaseId,
    config: &LeaseConfig,
    now: u64,
) -> Result<Lease, LeaseError> {
    config.validate()?;
    item.validate()?;

    let ready_at = match &item.state {
        WorkState::Pending { ready_at } => *ready_at,
        WorkState::Leased { lease } => {
            return if lease.is_expired(now) {
                Err(LeaseError::Expired {
                    work_id: item.id.clone(),
                    lease_id: lease.lease_id.clone(),
                    expires_at: lease.expires_at,
                    now,
                })
            } else {
                Err(LeaseError::AlreadyLeased {
                    work_id: item.id.clone(),
                    holder: lease.holder.clone(),
                    expires_at: lease.expires_at,
                })
            };
        }
        s if s.is_terminal() => {
            return Err(LeaseError::Transition(TransitionError::TerminalState {
                work_id: item.id.clone(),
                state: s.name(),
            }));
        }
        other => {
            return Err(LeaseError::Transition(TransitionError::InvalidTransition {
                work_id: item.id.clone(),
                from: other.name(),
                to: "leased",
            }));
        }
    };

    if now < item.updated_at {
        return Err(LeaseError::ClockRegression {
            previous: item.updated_at,
            now,
        });
    }
    if now < ready_at {
        return Err(LeaseError::Transition(TransitionError::NotReady {
            work_id: item.id.clone(),
            ready_at,
            now,
        }));
    }
    if item.attempts >= item.max_attempts {
        return Err(LeaseError::Transition(TransitionError::AttemptsExhausted {
            work_id: item.id.clone(),
            attempts: item.attempts,
            max_attempts: item.max_attempts,
        }));
    }

    let next_fence = item.current_fence.next()?;
    let expires_at = now
        .checked_add(config.ttl_secs)
        .ok_or(LeaseError::TimestampOverflow {
            base: now,
            delta: config.ttl_secs,
        })?;

    let lease = Lease {
        lease_id,
        holder,
        fence: next_fence,
        acquired_at: now,
        heartbeat_at: now,
        expires_at,
    };

    let next_state = WorkState::Leased {
        lease: lease.clone(),
    };
    check_transition(&item.id, &item.state, &next_state)?;

    item.attempts += 1;
    item.current_fence = next_fence;
    item.updated_at = now;
    item.state = next_state;
    Ok(lease)
}

/// Extends an active lease's `heartbeat_at` and `expires_at` (`now + config.ttl_secs`) while
/// preserving its `lease_id` and `fence`.
///
/// # Errors
///
/// Returns [`LeaseError`] if `config` is invalid, the fence is stale, the lease expired, the
/// holder mismatches, or timestamps regress/overflow.
pub fn renew_lease(
    item: &mut WorkItem,
    holder: &HolderId,
    presented_fence: FenceToken,
    config: &LeaseConfig,
    now: u64,
) -> Result<Lease, LeaseError> {
    config.validate()?;
    let _ = verify_active_holder(item, holder, presented_fence, now)?;

    let expires_at = now
        .checked_add(config.ttl_secs)
        .ok_or(LeaseError::TimestampOverflow {
            base: now,
            delta: config.ttl_secs,
        })?;

    if let WorkState::Leased { lease } = &mut item.state {
        lease.heartbeat_at = now;
        lease.expires_at = expires_at;
        item.updated_at = now;
        return Ok(lease.clone());
    }
    Err(LeaseError::NotLeased {
        work_id: item.id.clone(),
        state: item.state.name(),
    })
}

/// Voluntarily releases an active lease back to [`WorkState::Pending`] at `ready_at`.
///
/// # Errors
///
/// Returns [`LeaseError`] if the caller lacks the current non-expired lease fence.
pub fn release_lease(
    item: &mut WorkItem,
    holder: &HolderId,
    presented_fence: FenceToken,
    ready_at: u64,
    now: u64,
) -> Result<(), LeaseError> {
    let _ = verify_active_holder(item, holder, presented_fence, now)?;
    let next = WorkState::Pending { ready_at };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

/// Marks a leased work item irreversibly [`WorkState::Completed`] with `outcome_digest`.
///
/// # Errors
///
/// Returns [`LeaseError`] if the caller's fence is stale, the lease expired, the holder mismatches,
/// or the item is already terminal.
pub fn complete_work(
    item: &mut WorkItem,
    holder: &HolderId,
    presented_fence: FenceToken,
    outcome_digest: ContentDigest,
    now: u64,
) -> Result<(), LeaseError> {
    let _ = verify_active_holder(item, holder, presented_fence, now)?;
    let next = WorkState::Completed {
        completed_at: now,
        outcome_digest,
    };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

/// Suspends a leased work item pending an external signal, human decision, or scheduled wakeup.
///
/// # Errors
///
/// Returns [`LeaseError`] if the caller lacks the active non-expired lease fence.
pub fn suspend_work(
    item: &mut WorkItem,
    holder: &HolderId,
    presented_fence: FenceToken,
    reason: SuspendReason,
    resume_after: Option<u64>,
    now: u64,
) -> Result<(), LeaseError> {
    let _ = verify_active_holder(item, holder, presented_fence, now)?;
    let next = WorkState::Suspended {
        reason,
        since: now,
        resume_after,
    };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

/// Records an execution failure under an active lease.
///
/// Sets `terminal = true` unconditionally once `item.attempts >= item.max_attempts`.
///
/// # Errors
///
/// Returns [`LeaseError`] if `reason` is blank or the caller lacks the active non-expired lease
/// fence.
pub fn fail_work(
    item: &mut WorkItem,
    holder: &HolderId,
    presented_fence: FenceToken,
    reason: impl Into<String>,
    terminal: bool,
    now: u64,
) -> Result<(), LeaseError> {
    let _ = verify_active_holder(item, holder, presented_fence, now)?;
    let reason = reason.into();
    if reason.trim().is_empty() {
        return Err(LeaseError::Transition(TransitionError::EmptyReason));
    }
    let effective_terminal = terminal || item.attempts >= item.max_attempts;
    let next = WorkState::Failed {
        failed_at: now,
        reason,
        terminal: effective_terminal,
    };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

/// Cancels a leased work item irreversibly from the active lease holder.
///
/// # Errors
///
/// Returns [`LeaseError`] if `reason` is blank or the caller lacks the active non-expired lease
/// fence.
pub fn cancel_work(
    item: &mut WorkItem,
    holder: &HolderId,
    presented_fence: FenceToken,
    reason: impl Into<String>,
    now: u64,
) -> Result<(), LeaseError> {
    let _ = verify_active_holder(item, holder, presented_fence, now)?;
    let reason = reason.into();
    if reason.trim().is_empty() {
        return Err(LeaseError::Transition(TransitionError::EmptyReason));
    }
    let next = WorkState::Canceled {
        canceled_at: now,
        reason,
    };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

/// Cancels an unleased (`Pending`, `Suspended`, or retryable `Failed`) work item irreversibly.
///
/// # Errors
///
/// Returns [`LeaseError`] if the item is currently leased, already terminal, `reason` is blank,
/// or `now` regressed behind `item.updated_at`.
pub fn cancel_unleased_work(
    item: &mut WorkItem,
    reason: impl Into<String>,
    now: u64,
) -> Result<(), LeaseError> {
    item.validate()?;
    if let WorkState::Leased { lease } = &item.state {
        return if lease.is_expired(now) {
            Err(LeaseError::Expired {
                work_id: item.id.clone(),
                lease_id: lease.lease_id.clone(),
                expires_at: lease.expires_at,
                now,
            })
        } else {
            Err(LeaseError::AlreadyLeased {
                work_id: item.id.clone(),
                holder: lease.holder.clone(),
                expires_at: lease.expires_at,
            })
        };
    }
    if now < item.updated_at {
        return Err(LeaseError::ClockRegression {
            previous: item.updated_at,
            now,
        });
    }
    let reason = reason.into();
    if reason.trim().is_empty() {
        return Err(LeaseError::Transition(TransitionError::EmptyReason));
    }
    let next = WorkState::Canceled {
        canceled_at: now,
        reason,
    };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

/// Resumes a [`WorkState::Suspended`] item back to [`WorkState::Pending`] ready at `now`.
///
/// # Errors
///
/// Returns [`TransitionError`] if the item is terminal or not in [`WorkState::Suspended`].
pub fn resume_work(item: &mut WorkItem, now: u64) -> Result<(), TransitionError> {
    item.validate()?;
    if item.is_terminal() {
        return Err(TransitionError::TerminalState {
            work_id: item.id.clone(),
            state: item.state.name(),
        });
    }
    if !matches!(item.state, WorkState::Suspended { .. }) {
        return Err(TransitionError::InvalidTransition {
            work_id: item.id.clone(),
            from: item.state.name(),
            to: "pending",
        });
    }
    let next = WorkState::Pending { ready_at: now };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

/// Moves a retryable `Failed { terminal: false }` work item back to [`WorkState::Pending`].
///
/// # Errors
///
/// Returns [`TransitionError`] if the item is terminal, not in retryable `Failed`, or has no
/// attempts remaining.
pub fn requeue_failed(item: &mut WorkItem, ready_at: u64, now: u64) -> Result<(), TransitionError> {
    item.validate()?;
    if item.is_terminal() {
        return Err(TransitionError::TerminalState {
            work_id: item.id.clone(),
            state: item.state.name(),
        });
    }
    if !matches!(
        item.state,
        WorkState::Failed {
            terminal: false,
            ..
        }
    ) {
        return Err(TransitionError::InvalidTransition {
            work_id: item.id.clone(),
            from: item.state.name(),
            to: "pending",
        });
    }
    if item.attempts >= item.max_attempts {
        return Err(TransitionError::AttemptsExhausted {
            work_id: item.id.clone(),
            attempts: item.attempts,
            max_attempts: item.max_attempts,
        });
    }
    let next = WorkState::Pending { ready_at };
    check_transition(&item.id, &item.state, &next)?;
    item.state = next;
    item.updated_at = now;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::WorkId;

    #[test]
    fn acquire_renew_and_zombie_rejection() {
        let work_id = WorkId::new("task:42").unwrap();
        let holder_a = HolderId::new("worker-a").unwrap();
        let holder_b = HolderId::new("worker-b").unwrap();
        let lease_1 = LeaseId::new("lease-1").unwrap();
        let lease_2 = LeaseId::new("lease-2").unwrap();
        let cfg = LeaseConfig::new(30, 300).unwrap();

        let mut item = WorkItem::new(work_id, 3, 1_000, true).unwrap();
        let l1 = acquire_lease(&mut item, holder_a.clone(), lease_1, &cfg, 1_000).unwrap();
        assert_eq!(l1.fence, FenceToken::new(1));
        assert_eq!(l1.expires_at, 1_030);

        // Concurrent acquisition by holder_b fails cleanly.
        assert!(matches!(
            acquire_lease(&mut item, holder_b.clone(), lease_2.clone(), &cfg, 1_010),
            Err(LeaseError::AlreadyLeased { .. })
        ));

        // Renewal keeps fence=1 and extends expires_at.
        let renewed = renew_lease(&mut item, &holder_a, l1.fence, &cfg, 1_020).unwrap();
        assert_eq!(renewed.fence, FenceToken::new(1));
        assert_eq!(renewed.expires_at, 1_050);

        // Release at 1_025 then re-acquire at 1_030 gives fence=2.
        release_lease(&mut item, &holder_a, l1.fence, 1_030, 1_025).unwrap();
        let l2 = acquire_lease(&mut item, holder_b.clone(), lease_2, &cfg, 1_030).unwrap();
        assert_eq!(l2.fence, FenceToken::new(2));

        // Zombie holder A presenting fence=1 is rejected with StaleFence.
        assert_eq!(
            complete_work(
                &mut item,
                &holder_a,
                l1.fence,
                ContentDigest::of_bytes(b"stale"),
                1_035,
            ),
            Err(LeaseError::StaleFence {
                presented: FenceToken::new(1),
                current: FenceToken::new(2),
            })
        );

        // Active holder B succeeds.
        complete_work(
            &mut item,
            &holder_b,
            l2.fence,
            ContentDigest::of_bytes(b"ok"),
            1_036,
        )
        .unwrap();
        assert!(item.is_terminal());
    }

    #[test]
    fn suspend_fail_requeue_and_cancel_edge_cases() {
        let work_id = WorkId::new("task:edge").unwrap();
        let holder_a = HolderId::new("worker-a").unwrap();
        let holder_b = HolderId::new("worker-b").unwrap();
        let cfg = LeaseConfig::new(20, 120).unwrap();

        assert!(LeaseConfig::new(0, 100).is_err());
        assert!(LeaseConfig::new(200, 100).is_err());

        let mut item = WorkItem::new_delayed(work_id, 2, 100, 110, true).unwrap();
        assert!(matches!(
            acquire_lease(
                &mut item,
                holder_a.clone(),
                LeaseId::new("l0").unwrap(),
                &cfg,
                105
            ),
            Err(LeaseError::Transition(TransitionError::NotReady { .. }))
        ));

        let l1 = acquire_lease(
            &mut item,
            holder_a.clone(),
            LeaseId::new("l1").unwrap(),
            &cfg,
            110,
        )
        .unwrap();

        // Wrong holder and expired timestamps are rejected.
        assert!(matches!(
            renew_lease(&mut item, &holder_b, l1.fence, &cfg, 115),
            Err(LeaseError::HolderMismatch { .. })
        ));
        assert!(matches!(
            renew_lease(&mut item, &holder_a, l1.fence, &cfg, 130),
            Err(LeaseError::Expired { .. })
        ));
        assert!(matches!(
            renew_lease(&mut item, &holder_a, l1.fence, &cfg, 109),
            Err(LeaseError::ClockRegression { .. })
        ));

        // Suspend and resume.
        suspend_work(
            &mut item,
            &holder_a,
            l1.fence,
            SuspendReason::AwaitingHuman,
            Some(150),
            120,
        )
        .unwrap();
        assert!(matches!(
            cancel_unleased_work(&mut item, " ", 125),
            Err(LeaseError::Transition(TransitionError::EmptyReason))
        ));
        resume_work(&mut item, 150).unwrap();

        // Second attempt reaches max_attempts (2), so fail_work forces terminal=true.
        let l2 = acquire_lease(
            &mut item,
            holder_b.clone(),
            LeaseId::new("l2").unwrap(),
            &cfg,
            150,
        )
        .unwrap();
        fail_work(&mut item, &holder_b, l2.fence, "boom", false, 155).unwrap();
        assert!(item.is_terminal());
        assert!(matches!(
            requeue_failed(&mut item, 160, 160),
            Err(TransitionError::TerminalState { .. })
        ));

        // Unleased retryable fail requeues cleanly when attempts remain, or cancels cleanly.
        let mut item2 = WorkItem::new(WorkId::new("task:edge-2").unwrap(), 3, 100, true).unwrap();
        let lx = acquire_lease(
            &mut item2,
            holder_a.clone(),
            LeaseId::new("lx").unwrap(),
            &cfg,
            100,
        )
        .unwrap();
        fail_work(&mut item2, &holder_a, lx.fence, "retryable", false, 105).unwrap();
        assert!(!item2.is_terminal());
        requeue_failed(&mut item2, 120, 110).unwrap();
        cancel_unleased_work(&mut item2, "user aborted", 112).unwrap();
        assert!(item2.is_terminal());
    }
}
