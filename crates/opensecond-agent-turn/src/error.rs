//! Typed errors returned by identifier validation, limit configuration, roster edits, request
//! validation and lane bookkeeping.

use crate::id::{AgentId, MessageId};
use crate::lane::LaneKey;

/// Why a string is not a valid agent, person, Scope or Space identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    /// The input string is empty.
    #[error("identifier must not be empty")]
    Empty,
    /// The input is longer than [`ID_MAX_LEN`](crate::id::ID_MAX_LEN) bytes.
    #[error("identifier length {found} exceeds maximum {max} bytes")]
    TooLong {
        /// Maximum allowed length in bytes.
        max: usize,
        /// Observed length in bytes.
        found: usize,
    },
    /// The first character is not an ASCII letter or digit.
    #[error("invalid leading character {ch:?}")]
    LeadingCharacter {
        /// The rejected leading character.
        ch: char,
    },
    /// A character outside `[A-Za-z0-9._:-]` appeared.
    #[error("invalid character {ch:?} at byte {position}")]
    InvalidCharacter {
        /// The rejected character.
        ch: char,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
}

/// Why a [`TurnLimits`](crate::router::TurnLimits) value is refused.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum LimitsError {
    /// A limit that must be at least one is zero.
    #[error("limit `{field}` must be at least 1")]
    Zero {
        /// The name of the limit.
        field: &'static str,
    },
}

/// Why a roster edit is refused.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum RosterError {
    /// The agent is already a full member, so it cannot also be a thread guest.
    #[error("agent `{agent}` is already a member of this Scope")]
    AlreadyMember {
        /// The agent.
        agent: AgentId,
    },
    /// The agent is neither a member nor a guest.
    #[error("agent `{agent}` is not in this Scope's roster")]
    NotInRoster {
        /// The agent.
        agent: AgentId,
    },
}

/// Why a [`TurnRequest`](crate::router::TurnRequest) is refused before any state changes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum RouteError {
    /// The message log is not in strictly increasing id order.
    #[error("message log is not strictly increasing at index {index} (id {id})")]
    LogOutOfOrder {
        /// Index of the first message that is not newer than the one before it.
        index: usize,
        /// Its id.
        id: MessageId,
    },
    /// The trigger is not in the message log.
    #[error("trigger message {trigger} is not in the message log")]
    TriggerNotInLog {
        /// The missing trigger.
        trigger: MessageId,
    },
    /// A person's message or an event carries a hop other than zero, or an agent's message
    /// carries hop zero.
    #[error("message {message} has hop {hop}, which its author cannot produce")]
    InvalidHop {
        /// The message.
        message: MessageId,
        /// Its hop.
        hop: u32,
    },
    /// An ongoing Scope (a Channel) lists a thread guest. Sharing a whole Channel means making
    /// someone a member.
    #[error("agent `{agent}` is a thread guest of an ongoing Scope")]
    GuestInOngoingScope {
        /// The guest.
        agent: AgentId,
    },
}

/// Why a lane operation is refused.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum LaneError {
    /// [`finish_turn`](crate::router::TurnRouter::finish_turn) was called on a lane with no
    /// running turn.
    #[error("no turn is running on lane {lane}")]
    NotRunning {
        /// The idle lane.
        lane: LaneKey,
    },
}
