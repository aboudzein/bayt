//! The loop guard: a hop limit on agent-to-agent wake-ups and a turn budget per person's message.
//!
//! Every message carries a **hop**. A person's message or an event has hop 0. An agent's reply to
//! a slice whose trigger had hop `h` has hop `h + 1`. An agent's message may wake another agent
//! only while its hop is below [`MAX_AGENT_HOPS`]. Separately, no more than
//! [`MAX_AGENT_TURNS_PER_TRIGGER`] agent turns start in a Scope between two hop-0 messages, across
//! all hops. Either limit pauses the agents; the Scope then shows [`AGENTS_PAUSED_LINE`] once, and
//! the next person's message (or event) resets the count.
//!
//! Together the two limits make every chain of agent wake-ups finite: hops strictly increase
//! along a chain and are capped, and the number of turns per chain is capped even when many
//! agents fan out at the same hop.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{MessageId, ScopeId};
use crate::message::{Author, MessageMeta};

/// An agent's message wakes another agent only while its hop is below this.
pub const MAX_AGENT_HOPS: u32 = 3;

/// The most agent turns started in one Scope from one person's message, across all hops.
pub const MAX_AGENT_TURNS_PER_TRIGGER: u32 = 8;

/// The line the Scope shows when the loop guard pauses its agents.
pub const AGENTS_PAUSED_LINE: &str = "Agents paused here: reply to go on";

/// Why the loop guard held a turn back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseReason {
    /// The trigger is an agent's message at or above the hop limit.
    HopLimit,
    /// The Scope already started the most turns allowed since the last hop-0 message.
    TurnBudget,
}

/// The hop an agent's reply carries when its slice's trigger had hop `trigger_hop`.
pub fn reply_hop(trigger_hop: u32) -> u32 {
    trigger_hop.saturating_add(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Chain {
    origin: Option<MessageId>,
    started: u32,
    paused_shown: bool,
}

/// Per-Scope turn budgets since the latest hop-0 message.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HopGuard {
    chains: BTreeMap<ScopeId, Chain>,
}

impl HopGuard {
    /// A guard with every budget full.
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes a message arriving in `scope`. A hop-0 message newer than the current chain's
    /// origin starts a new chain with a full budget; anything else changes nothing, so seeing
    /// the same message twice is harmless.
    pub fn observe(&mut self, scope: &ScopeId, message: &MessageMeta) {
        if message.hop != 0 || matches!(message.author, Author::Agent(_)) {
            return;
        }
        let chain = self.chains.entry(scope.clone()).or_default();
        if chain.origin.is_none_or(|origin| message.id > origin) {
            *chain = Chain {
                origin: Some(message.id),
                started: 0,
                paused_shown: false,
            };
        }
    }

    /// Whether a turn triggered by `message` in `scope` may start.
    ///
    /// # Errors
    ///
    /// [`PauseReason::HopLimit`] when an agent's message has `hop >= max_hops`, and
    /// [`PauseReason::TurnBudget`] when `max_turns` turns already started in this chain.
    pub fn check(
        &self,
        scope: &ScopeId,
        message: &MessageMeta,
        max_hops: u32,
        max_turns: u32,
    ) -> Result<(), PauseReason> {
        if matches!(message.author, Author::Agent(_)) && message.hop >= max_hops {
            return Err(PauseReason::HopLimit);
        }
        if self.started(scope) >= max_turns {
            return Err(PauseReason::TurnBudget);
        }
        Ok(())
    }

    /// Counts one started turn against `scope`'s budget.
    pub fn record_start(&mut self, scope: &ScopeId) {
        let chain = self.chains.entry(scope.clone()).or_default();
        chain.started = chain.started.saturating_add(1);
    }

    /// Turns started in `scope` since its latest hop-0 message.
    pub fn started(&self, scope: &ScopeId) -> u32 {
        self.chains.get(scope).map_or(0, |chain| chain.started)
    }

    /// Returns `true` the first time it is called for the current chain in `scope`, so the pause
    /// line is shown once per chain.
    pub fn take_pause_notice(&mut self, scope: &ScopeId) -> bool {
        let chain = self.chains.entry(scope.clone()).or_default();
        !std::mem::replace(&mut chain.paused_shown, true)
    }

    /// Forgets `scope`'s budget, for when the Scope is deleted.
    pub fn forget_scope(&mut self, scope: &ScopeId) {
        self.chains.remove(scope);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{AgentId, PersonId};

    #[test]
    fn hop_limit_and_budget() {
        let scope = ScopeId::new("launch").unwrap();
        let critic = AgentId::new("critic").unwrap();
        let mut guard = HopGuard::new();
        let person = MessageMeta::person(MessageId::new(1), PersonId::new("dana").unwrap(), 5);
        guard.observe(&scope, &person);

        for hop in 1..MAX_AGENT_HOPS {
            let m = MessageMeta::agent(MessageId::new(2), critic.clone(), hop, 5);
            assert_eq!(guard.check(&scope, &m, MAX_AGENT_HOPS, 8), Ok(()));
        }
        let at_limit = MessageMeta::agent(MessageId::new(3), critic, MAX_AGENT_HOPS, 5);
        assert_eq!(
            guard.check(&scope, &at_limit, MAX_AGENT_HOPS, 8),
            Err(PauseReason::HopLimit)
        );

        for _ in 0..MAX_AGENT_TURNS_PER_TRIGGER {
            guard.record_start(&scope);
        }
        assert_eq!(
            guard.check(&scope, &person, MAX_AGENT_HOPS, MAX_AGENT_TURNS_PER_TRIGGER),
            Err(PauseReason::TurnBudget)
        );
        assert!(guard.take_pause_notice(&scope));
        assert!(!guard.take_pause_notice(&scope));

        // Seeing the same person's message again does not refill the budget...
        guard.observe(&scope, &person);
        assert_eq!(guard.started(&scope), MAX_AGENT_TURNS_PER_TRIGGER);
        // ...but the next one does.
        let next = MessageMeta::person(MessageId::new(9), PersonId::new("dana").unwrap(), 5);
        guard.observe(&scope, &next);
        assert_eq!(guard.started(&scope), 0);
        assert!(guard.take_pause_notice(&scope));
        assert_eq!(reply_hop(2), 3);
    }
}
