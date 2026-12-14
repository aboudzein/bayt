//! The metadata the router reads from a message: its id, author, agent mentions, hop count and
//! length. The router never sees message text.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::id::{AgentId, MessageId, PersonId};

/// Who wrote a message.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "id")]
pub enum Author {
    /// A person.
    Person(PersonId),
    /// An agent's reply.
    Agent(AgentId),
    /// An event addressed to the Scope (a webhook, a schedule, a status change).
    Event,
}

impl Author {
    /// The agent that wrote the message, if an agent did.
    pub fn agent(&self) -> Option<&AgentId> {
        match self {
            Self::Agent(agent) => Some(agent),
            Self::Person(_) | Self::Event => None,
        }
    }
}

/// One message as the router sees it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageMeta {
    /// Its position in the Scope's log.
    pub id: MessageId,
    /// Who wrote it.
    pub author: Author,
    /// The agents it `@mention`s. People's mentions do not route turns, so they are not listed.
    pub mentions: BTreeSet<AgentId>,
    /// Zero for a person's message or an event; `h + 1` for an agent's reply to a slice whose
    /// trigger had hop `h`.
    pub hop: u32,
    /// Its length in characters, used to bound the delta slice.
    pub chars: u32,
}

impl MessageMeta {
    /// A person's message, hop 0, with no mentions.
    pub fn person(id: MessageId, person: PersonId, chars: u32) -> Self {
        Self {
            id,
            author: Author::Person(person),
            mentions: BTreeSet::new(),
            hop: 0,
            chars,
        }
    }

    /// An event addressed to the Scope, hop 0, with no mentions.
    pub fn event(id: MessageId, chars: u32) -> Self {
        Self {
            id,
            author: Author::Event,
            mentions: BTreeSet::new(),
            hop: 0,
            chars,
        }
    }

    /// An agent's reply with the given hop and no mentions.
    pub fn agent(id: MessageId, agent: AgentId, hop: u32, chars: u32) -> Self {
        Self {
            id,
            author: Author::Agent(agent),
            mentions: BTreeSet::new(),
            hop,
            chars,
        }
    }

    /// The same message, also mentioning `agents`.
    #[must_use]
    pub fn mentioning(mut self, agents: impl IntoIterator<Item = AgentId>) -> Self {
        self.mentions.extend(agents);
        self
    }

    /// Whether the hop is one its author can produce: zero for people and events, at least one
    /// for agents.
    pub fn hop_is_consistent(&self) -> bool {
        match self.author {
            Author::Person(_) | Author::Event => self.hop == 0,
            Author::Agent(_) => self.hop >= 1,
        }
    }
}

/// The caller's relevance verdict for one `listen`-mode agent and one message.
///
/// The router never computes relevance itself; a missing verdict counts as
/// [`ListenVerdict::Quiet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenVerdict {
    /// The message passed the relevance threshold: take a turn.
    Respond,
    /// Stay quiet.
    Quiet,
}

/// Verdicts for the message being routed, keyed by agent.
pub type ListenVerdicts = BTreeMap<AgentId, ListenVerdict>;
