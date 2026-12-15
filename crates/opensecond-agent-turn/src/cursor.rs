//! Per-`(scope, agent)` read cursors with at-least-once semantics.
//!
//! A cursor records `last_seen_msg_id`: the newest message an agent's session has been shown in a
//! Scope. It moves to a turn's trigger only when the turn ends with a reply or `NO_REPLY`. A turn
//! that failed or was interrupted leaves it where it was, so the next slice repeats the same
//! messages: every message is shown at least once, and a crash can only cause a repeat, never a
//! gap. A cursor never moves backwards.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{AgentId, MessageId, ScopeId};

/// How a turn ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnOutcome {
    /// The agent posted a reply.
    Replied,
    /// The agent read the slice and chose `NO_REPLY`.
    NoReply,
    /// The model call or the tool loop failed.
    Failed,
    /// The turn was cancelled or the process stopped before it ended.
    Interrupted,
}

impl TurnOutcome {
    /// Whether the agent finished reading its slice, so the cursor may move.
    pub fn advances_cursor(self) -> bool {
        matches!(self, Self::Replied | Self::NoReply)
    }
}

/// Every agent's read cursor in every Scope.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CursorBook {
    cursors: BTreeMap<ScopeId, BTreeMap<AgentId, MessageId>>,
}

impl CursorBook {
    /// An empty book: every agent has seen nothing anywhere.
    pub fn new() -> Self {
        Self::default()
    }

    /// The newest message `agent` has been shown in `scope`, or `None` if it has seen nothing.
    pub fn get(&self, scope: &ScopeId, agent: &AgentId) -> Option<MessageId> {
        self.cursors.get(scope)?.get(agent).copied()
    }

    /// Moves the cursor forward to `through`. A cursor never moves backwards, so an older
    /// `through` is ignored. Returns whether the cursor moved.
    pub fn advance(&mut self, scope: &ScopeId, agent: &AgentId, through: MessageId) -> bool {
        if self.get(scope, agent).is_some_and(|seen| seen >= through) {
            return false;
        }
        self.cursors
            .entry(scope.clone())
            .or_default()
            .insert(agent.clone(), through);
        true
    }

    /// Records the end of a turn whose slice ran through `through`: the cursor moves only when
    /// `outcome` [advances it](TurnOutcome::advances_cursor). Returns whether it moved.
    pub fn complete(
        &mut self,
        scope: &ScopeId,
        agent: &AgentId,
        through: MessageId,
        outcome: TurnOutcome,
    ) -> bool {
        outcome.advances_cursor() && self.advance(scope, agent, through)
    }

    /// Forgets every cursor in `scope`, for when the Scope is deleted.
    pub fn forget_scope(&mut self, scope: &ScopeId) {
        self.cursors.remove(scope);
    }

    /// Every cursor as `(scope, agent, last_seen)`, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&ScopeId, &AgentId, MessageId)> {
        self.cursors.iter().flat_map(|(scope, agents)| {
            agents
                .iter()
                .map(move |(agent, &seen)| (scope, agent, seen))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_finished_turns_move_the_cursor() {
        let scope = ScopeId::new("launch").unwrap();
        let agent = AgentId::new("critic").unwrap();
        let mut book = CursorBook::new();
        assert_eq!(book.get(&scope, &agent), None);

        assert!(!book.complete(&scope, &agent, MessageId::new(5), TurnOutcome::Failed));
        assert!(!book.complete(&scope, &agent, MessageId::new(5), TurnOutcome::Interrupted));
        assert_eq!(book.get(&scope, &agent), None);

        assert!(book.complete(&scope, &agent, MessageId::new(5), TurnOutcome::NoReply));
        assert!(book.complete(&scope, &agent, MessageId::new(9), TurnOutcome::Replied));
        assert_eq!(book.get(&scope, &agent), Some(MessageId::new(9)));

        // Never backwards.
        assert!(!book.complete(&scope, &agent, MessageId::new(7), TurnOutcome::Replied));
        assert_eq!(book.get(&scope, &agent), Some(MessageId::new(9)));
        assert_eq!(book.iter().count(), 1);

        let json = serde_json::to_string(&book).unwrap();
        assert_eq!(serde_json::from_str::<CursorBook>(&json).unwrap(), book);

        book.forget_scope(&scope);
        assert_eq!(book.iter().count(), 0);
    }
}
