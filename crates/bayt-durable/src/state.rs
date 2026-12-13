//! Explicit work finite-state machine, suspension reasons, [`WorkItem`], and strict
//! terminal-state irreversibility checks.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::TransitionError;
use crate::id::{ContentDigest, FenceToken, WorkId};
use crate::lease::Lease;

/// Why a leased work item voluntarily suspended pending an external event or schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuspendReason {
    /// Waiting on a human answer, review, or approval decision.
    AwaitingHuman,
    /// Waiting on an upstream task, artifact, or subsystem dependency.
    AwaitingDependency,
    /// Parked until an explicit scheduled timestamp.
    Scheduled,
    /// Paused due to upstream rate limits or quota backoff.
    RateLimited,
    /// Waiting for an asynchronous webhook or external callback signal.
    ExternalSignal,
}

impl SuspendReason {
    /// Returns the canonical snake-case wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingHuman => "awaiting_human",
            Self::AwaitingDependency => "awaiting_dependency",
            Self::Scheduled => "scheduled",
            Self::RateLimited => "rate_limited",
            Self::ExternalSignal => "external_signal",
        }
    }
}

impl fmt::Display for SuspendReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of a [`WorkItem`] in the durable state machine.
///
/// Terminal states (`Completed`, `Canceled`, and `Failed { terminal: true, .. }`) are strictly
/// irreversible: no transition may reopen them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkState {
    /// Queued and eligible to be claimed once `now >= ready_at`.
    Pending {
        /// Earliest Unix timestamp (seconds) at which a worker may acquire a lease.
        ready_at: u64,
    },
    /// Actively claimed under a time-bounded, fenced [`Lease`].
    Leased {
        /// Active lease record.
        lease: Lease,
    },
    /// Paused outside active worker ownership pending resumption.
    Suspended {
        /// Structured reason for suspension.
        reason: SuspendReason,
        /// Unix timestamp (seconds) when the suspension began.
        since: u64,
        /// Optional automatic resumption timestamp (Unix seconds).
        resume_after: Option<u64>,
    },
    /// Irreversibly finished with a canonical outcome commitment.
    Completed {
        /// Unix timestamp (seconds) when completion was recorded.
        completed_at: u64,
        /// Canonical SHA-256 digest of the produced outcome.
        outcome_digest: ContentDigest,
    },
    /// Execution failed; terminal when `terminal == true`, retryable otherwise.
    Failed {
        /// Unix timestamp (seconds) when the failure was recorded.
        failed_at: u64,
        /// Human-readable failure summary.
        reason: String,
        /// `true` if no further attempts may occur (irreversible terminal state).
        terminal: bool,
    },
    /// Irreversibly canceled before completion.
    Canceled {
        /// Unix timestamp (seconds) when cancellation was recorded.
        canceled_at: u64,
        /// Human-readable cancellation summary.
        reason: String,
    },
}

impl WorkState {
    /// Returns `true` if this state is strictly terminal and irreversible.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed { .. } | Self::Canceled { .. } | Self::Failed { terminal: true, .. }
        )
    }

    /// Returns the short canonical state name for diagnostics and error messages.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Pending { .. } => "pending",
            Self::Leased { .. } => "leased",
            Self::Suspended { .. } => "suspended",
            Self::Completed { .. } => "completed",
            Self::Failed { terminal: true, .. } => "failed_terminal",
            Self::Failed {
                terminal: false, ..
            } => "failed_retryable",
            Self::Canceled { .. } => "canceled",
        }
    }
}

/// Durable execution state of a single tracked unit of work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItem {
    /// Unique identifier for this work item.
    pub id: WorkId,
    /// Current lifecycle state in the work FSM.
    pub state: WorkState,
    /// Monotonically incremented fencing token (`0` before first lease, `>= 1` once leased).
    pub current_fence: FenceToken,
    /// Number of lease acquisitions started so far.
    pub attempts: u32,
    /// Maximum allowed attempts (`>= 1`).
    pub max_attempts: u32,
    /// Unix timestamp (seconds) when the item was created.
    pub created_at: u64,
    /// Unix timestamp (seconds) of the latest state, renewal, or checkpoint update.
    pub updated_at: u64,
    /// Sequence number of the last committed checkpoint (`0` before the first checkpoint).
    pub last_checkpoint_seq: u64,
    /// Whether an active runtime handler or owner route exists for this work item.
    pub has_handler: bool,
}

impl WorkItem {
    /// Creates a new immediately ready [`WorkItem`] in [`WorkState::Pending`].
    ///
    /// # Errors
    ///
    /// Returns [`TransitionError::InvalidItem`] if `max_attempts == 0`.
    pub fn new(
        id: WorkId,
        max_attempts: u32,
        created_at: u64,
        has_handler: bool,
    ) -> Result<Self, TransitionError> {
        Self::new_delayed(id, max_attempts, created_at, created_at, has_handler)
    }

    /// Creates a new [`WorkItem`] in [`WorkState::Pending`] scheduled for `ready_at`.
    ///
    /// # Errors
    ///
    /// Returns [`TransitionError::InvalidItem`] if `max_attempts == 0`.
    pub fn new_delayed(
        id: WorkId,
        max_attempts: u32,
        created_at: u64,
        ready_at: u64,
        has_handler: bool,
    ) -> Result<Self, TransitionError> {
        let item = Self {
            id,
            state: WorkState::Pending { ready_at },
            current_fence: FenceToken::ZERO,
            attempts: 0,
            max_attempts,
            created_at,
            updated_at: created_at,
            last_checkpoint_seq: 0,
            has_handler,
        };
        item.validate()?;
        Ok(item)
    }

    /// Validates structural invariants of the work item.
    ///
    /// # Errors
    ///
    /// Returns [`TransitionError::InvalidItem`] if attempt bounds, timestamps, lease fence
    /// consistency, or failure/cancellation reasons are invalid.
    pub fn validate(&self) -> Result<(), TransitionError> {
        if self.max_attempts == 0 {
            return Err(TransitionError::InvalidItem {
                reason: "max_attempts must be at least 1".to_owned(),
            });
        }
        if self.attempts > self.max_attempts {
            return Err(TransitionError::InvalidItem {
                reason: format!(
                    "attempts ({}) exceeds max_attempts ({})",
                    self.attempts, self.max_attempts
                ),
            });
        }
        if self.updated_at < self.created_at {
            return Err(TransitionError::InvalidItem {
                reason: format!(
                    "updated_at ({}) precedes created_at ({})",
                    self.updated_at, self.created_at
                ),
            });
        }
        match &self.state {
            WorkState::Pending { .. } => Ok(()),
            WorkState::Leased { lease } => self.validate_lease(lease),
            WorkState::Suspended { since, .. } => {
                if *since < self.created_at {
                    return Err(TransitionError::InvalidItem {
                        reason: "suspended since timestamp precedes created_at".to_owned(),
                    });
                }
                Ok(())
            }
            WorkState::Completed { completed_at, .. } => {
                if *completed_at < self.created_at {
                    return Err(TransitionError::InvalidItem {
                        reason: "completed_at precedes created_at".to_owned(),
                    });
                }
                Ok(())
            }
            WorkState::Failed {
                failed_at, reason, ..
            } => Self::validate_reason_state(self.created_at, *failed_at, reason, "failed"),
            WorkState::Canceled {
                canceled_at,
                reason,
            } => Self::validate_reason_state(self.created_at, *canceled_at, reason, "canceled"),
        }
    }

    fn validate_lease(&self, lease: &Lease) -> Result<(), TransitionError> {
        if lease.fence.is_zero() {
            return Err(TransitionError::InvalidItem {
                reason: "active lease fence must be non-zero".to_owned(),
            });
        }
        if lease.fence != self.current_fence {
            return Err(TransitionError::InvalidItem {
                reason: format!(
                    "lease fence {} does not match item current_fence {}",
                    lease.fence, self.current_fence
                ),
            });
        }
        if self.attempts == 0 {
            return Err(TransitionError::InvalidItem {
                reason: "leased work item must have attempts >= 1".to_owned(),
            });
        }
        if lease.acquired_at > lease.heartbeat_at {
            return Err(TransitionError::InvalidItem {
                reason: "lease heartbeat_at precedes acquired_at".to_owned(),
            });
        }
        if lease.heartbeat_at >= lease.expires_at {
            return Err(TransitionError::InvalidItem {
                reason: "lease expires_at must be strictly greater than heartbeat_at".to_owned(),
            });
        }
        if lease.acquired_at < self.created_at {
            return Err(TransitionError::InvalidItem {
                reason: "lease acquired_at precedes work item created_at".to_owned(),
            });
        }
        Ok(())
    }

    fn validate_reason_state(
        created_at: u64,
        at: u64,
        reason: &str,
        label: &str,
    ) -> Result<(), TransitionError> {
        if at < created_at {
            return Err(TransitionError::InvalidItem {
                reason: format!("{label}_at precedes created_at"),
            });
        }
        if reason.trim().is_empty() {
            return Err(TransitionError::InvalidItem {
                reason: format!("{label} state reason must not be blank"),
            });
        }
        Ok(())
    }

    /// Returns `true` if this work item is in a terminal irreversible state.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }

    /// Returns the attached [`Lease`] regardless of expiry, if the item is currently `Leased`.
    #[must_use]
    pub const fn lease(&self) -> Option<&Lease> {
        match &self.state {
            WorkState::Leased { lease } => Some(lease),
            _ => None,
        }
    }

    /// Returns the attached [`Lease`] only if it is active (non-expired) at `now`.
    #[must_use]
    pub const fn active_lease(&self, now: u64) -> Option<&Lease> {
        match &self.state {
            WorkState::Leased { lease } if lease.is_active(now) => Some(lease),
            _ => None,
        }
    }

    /// Returns how many lease acquisition attempts remain.
    #[must_use]
    pub const fn remaining_attempts(&self) -> u32 {
        self.max_attempts.saturating_sub(self.attempts)
    }
}

/// Returns `true` if a direct FSM transition from `from` to `to` is valid.
///
/// Terminal states (`Completed`, `Canceled`, and `Failed { terminal: true, .. }`) permit no
/// outgoing transitions.
#[must_use]
pub const fn can_transition(from: &WorkState, to: &WorkState) -> bool {
    if from.is_terminal() {
        return false;
    }
    match from {
        WorkState::Pending { .. } => {
            matches!(to, WorkState::Leased { .. } | WorkState::Canceled { .. })
        }
        WorkState::Leased { .. } => matches!(
            to,
            WorkState::Pending { .. }
                | WorkState::Suspended { .. }
                | WorkState::Completed { .. }
                | WorkState::Failed { .. }
                | WorkState::Canceled { .. }
        ),
        WorkState::Suspended { .. }
        | WorkState::Failed {
            terminal: false, ..
        } => {
            matches!(to, WorkState::Pending { .. } | WorkState::Canceled { .. })
        }
        WorkState::Completed { .. }
        | WorkState::Failed { terminal: true, .. }
        | WorkState::Canceled { .. } => false,
    }
}

/// Validates an FSM transition from `from` to `to` for `work_id`.
///
/// # Errors
///
/// Returns [`TransitionError::TerminalState`] if `from` is terminal, or
/// [`TransitionError::InvalidTransition`] if the edge is disallowed by [`can_transition`].
pub fn check_transition(
    work_id: &WorkId,
    from: &WorkState,
    to: &WorkState,
) -> Result<(), TransitionError> {
    if from.is_terminal() {
        return Err(TransitionError::TerminalState {
            work_id: work_id.clone(),
            state: from.name(),
        });
    }
    if !can_transition(from, to) {
        return Err(TransitionError::InvalidTransition {
            work_id: work_id.clone(),
            from: from.name(),
            to: to.name(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_states_reject_all_outgoing_transitions() {
        let id = WorkId::new("task:1").unwrap();
        let completed = WorkState::Completed {
            completed_at: 10,
            outcome_digest: ContentDigest::of_bytes(b"done"),
        };
        let failed_term = WorkState::Failed {
            failed_at: 10,
            reason: "exhausted".to_owned(),
            terminal: true,
        };
        let canceled = WorkState::Canceled {
            canceled_at: 10,
            reason: "stopped".to_owned(),
        };
        let pending = WorkState::Pending { ready_at: 11 };

        for terminal in [&completed, &failed_term, &canceled] {
            assert!(terminal.is_terminal());
            assert!(!can_transition(terminal, &pending));
            assert!(matches!(
                check_transition(&id, terminal, &pending),
                Err(TransitionError::TerminalState { .. })
            ));
        }
    }
}
