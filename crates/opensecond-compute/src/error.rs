//! Typed errors returned by compute policy validation and target routing.

use serde::{Deserialize, Serialize};

/// Errors produced when validating a [`ComputePolicy`](crate::types::ComputePolicy),
/// [`HysteresisConfig`](crate::hysteresis::HysteresisConfig), or selecting a compute target.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingError {
    /// No tier in the policy holds an explicit [`SpaceComputeGrant`](crate::types::SpaceComputeGrant)
    /// for the requesting Space.
    #[error("no permitted compute targets in space {space_id}")]
    NoPermittedTargetsInSpace {
        /// Identifier of the requesting Space.
        space_id: i64,
    },
    /// Every Space-permitted target is excluded, unavailable, cooling down, or at hard stop.
    #[error(
        "all permitted compute targets are exhausted (earliest recovery ms: {earliest_recovery_ms:?})"
    )]
    AllPermittedTargetsExhausted {
        /// Earliest known Unix timestamp in milliseconds when any target may recover.
        earliest_recovery_ms: Option<i64>,
    },
    /// The supplied policy or hysteresis configuration violates an invariant.
    #[error("invalid compute policy: {reason}")]
    InvalidPolicy {
        /// Human-readable description of the validation failure.
        reason: String,
    },
}
