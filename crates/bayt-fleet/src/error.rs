//! Typed errors returned by identifier validation, detector/threshold/backoff configuration,
//! node lifecycle transitions, telemetry checks, capability-aware placement, and fleet helpers.

use serde::{Deserialize, Serialize};

use crate::id::{NodeId, WorkloadId};
use crate::placement::NodeRejection;

/// Why a string is not a valid canonical identifier, capability tag, or SHA-256
/// [`ContentDigest`](crate::id::ContentDigest).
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
    /// The leading character does not match the allowed starting alphabet.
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
    /// An uppercase ASCII letter appeared where strictly lowercase identifiers are required.
    #[error("uppercase character {ch:?} forbidden at byte {position}")]
    UppercaseForbidden {
        /// The disallowed uppercase character.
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

/// Why a detector, smoother, hysteresis threshold, or reconnect configuration is invalid.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// Sliding window size must be at least 1.
    #[error("phi window_size must be at least 1")]
    ZeroWindowSize,
    /// A floating-point parameter was `NaN` or infinite.
    #[error("configuration parameter `{name}` must be finite")]
    NonFiniteParameter {
        /// Parameter name.
        name: &'static str,
    },
    /// A floating-point parameter must be strictly positive (`> 0.0`).
    #[error("configuration parameter `{name}` must be strictly positive")]
    NonPositiveParameter {
        /// Parameter name.
        name: &'static str,
    },
    /// A floating-point parameter must be non-negative (`>= 0.0`).
    #[error("configuration parameter `{name}` must not be negative")]
    NegativeParameter {
        /// Parameter name.
        name: &'static str,
    },
    /// A parameter lies outside its domain bounds.
    #[error("configuration parameter `{name}` out of range (expected {expected})")]
    OutOfRange {
        /// Parameter name.
        name: &'static str,
        /// Valid domain description.
        expected: &'static str,
    },
    /// A pair of ordered parameters failed strict inequality (`lower < upper`).
    #[error("invalid threshold ordering: `{lower_name}` must be strictly less than `{upper_name}`")]
    InvalidThresholdOrder {
        /// Name of the lower bound parameter.
        lower_name: &'static str,
        /// Name of the upper bound parameter.
        upper_name: &'static str,
    },
    /// Reconnect `base_delay_ms` must be at least 1 millisecond.
    #[error("reconnect base_delay_ms must be at least 1")]
    ZeroBaseDelay,
    /// Reconnect `max_delay_ms` must be at least `base_delay_ms`.
    #[error("reconnect max_delay_ms ({max_delay_ms}) is below base_delay_ms ({base_delay_ms})")]
    MaxDelayBelowBase {
        /// Configured base delay in milliseconds.
        base_delay_ms: u64,
        /// Configured ceiling delay in milliseconds.
        max_delay_ms: u64,
    },
    /// Reconnect `multiplier` must be at least 1.
    #[error("reconnect multiplier must be at least 1")]
    ZeroMultiplier,
}

/// Why a node heartbeat, telemetry sample, workload assignment, or lifecycle transition failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum LifecycleError {
    /// Caller supplied a millisecond timestamp earlier than a previously recorded timestamp.
    #[error("timestamp {now_ms} regressed behind previous monotonic timestamp {previous_ms}")]
    ClockRegression {
        /// Previously recorded timestamp in milliseconds.
        previous_ms: u64,
        /// Supplied current timestamp in milliseconds.
        now_ms: u64,
    },
    /// Requested lifecycle operation is not valid from the node's current state.
    #[error("illegal lifecycle transition for `{node_id}` from `{from}` to `{to}`")]
    InvalidTransition {
        /// Node identifier.
        node_id: NodeId,
        /// Current node state name.
        from: &'static str,
        /// Target mode or state name.
        to: &'static str,
    },
    /// A workload cannot be assigned unless the node is in [`NodeState::Ready`](crate::lifecycle::NodeState::Ready).
    #[error("node `{node_id}` cannot accept new work while in state `{state}`")]
    NodeNotReadyForWork {
        /// Node identifier.
        node_id: NodeId,
        /// Current node state name.
        state: &'static str,
    },
    /// Workload is already tracked as active on this node.
    #[error("workload `{workload_id}` is already active on node `{node_id}`")]
    WorkloadAlreadyActive {
        /// Node identifier.
        node_id: NodeId,
        /// Duplicate workload identifier.
        workload_id: WorkloadId,
    },
    /// Referenced workload is not active on this node.
    #[error("workload `{workload_id}` is not active on node `{node_id}`")]
    WorkloadNotActive {
        /// Node identifier.
        node_id: NodeId,
        /// Missing workload identifier.
        workload_id: WorkloadId,
    },
    /// Telemetry sample violated range or consistency invariants.
    #[error("invalid telemetry sample: {reason}")]
    InvalidTelemetry {
        /// Description of the violated invariant.
        reason: String,
    },
    /// Underlying configuration validation error.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

/// Why capability-aware workload placement could not select an eligible node.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum PlacementError {
    /// No nodes were supplied to the placement scorer.
    #[error("cannot place workload on an empty fleet")]
    EmptyFleet,
    /// Two node records in the fleet slice shared the same [`NodeId`].
    #[error("duplicate node id `{node_id}` in fleet")]
    DuplicateNode {
        /// Duplicated node identifier.
        node_id: NodeId,
    },
    /// Every node in the fleet failed one or more eligibility checks.
    #[error("no eligible Ready node matched workload requirements ({} rejected)", rejections.len())]
    NoEligibleNode {
        /// Per-node rejection diagnostics sorted by [`NodeId`].
        rejections: Vec<NodeRejection>,
    },
}

impl PlacementError {
    /// Returns per-node rejection diagnostics when the error is [`PlacementError::NoEligibleNode`].
    #[must_use]
    pub fn rejections(&self) -> &[NodeRejection] {
        match self {
            Self::NoEligibleNode { rejections } => rejections,
            Self::EmptyFleet | Self::DuplicateNode { .. } => &[],
        }
    }
}

/// Top-level crate error unifying identifier, configuration, lifecycle, and placement errors.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum FleetError {
    /// Identifier, capability tag, or digest parsing failure.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Detector, hysteresis, or reconnect configuration failure.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Node lifecycle, clock monotonicity, or telemetry validation failure.
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
    /// Capability-aware placement failure.
    #[error(transparent)]
    Placement(#[from] PlacementError),
}
