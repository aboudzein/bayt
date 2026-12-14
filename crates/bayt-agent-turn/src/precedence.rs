//! The mention precedence rules: for one message and one agent, does the agent answer, stay
//! quiet, or need an invitation first?
//!
//! The rules are applied in order and the first that matches decides:
//!
//! 1. A message from an agent wakes another agent **only** by `@mention`. `active` and `listen`
//!    never react to an agent's message.
//! 2. A message that `@mention`s one or more agents is answered by exactly those agents. The
//!    others stay quiet for that message; their cursors do not move, so they see it in their next
//!    slice.
//! 3. Mentioning an agent that is not in the roster never starts a turn silently. In a Channel it
//!    asks the person to add the agent. In a Thread or Task, a person's mention makes the agent a
//!    thread guest, which then answers; an agent's or an event's mention only asks.
//! 4. With no mention, `active` agents answer, `listen` agents answer when their verdict is
//!    [`Respond`](crate::message::ListenVerdict::Respond), and `mention` agents answer only in a
//!    Task they own.
//! 5. An agent never wakes itself.
//!
//! Rule 5 has no exceptions, so it is checked first: an agent that mentions itself still does not
//! wake. This module is pure: the hop limit, the turn budget, the cursor and the lane are applied
//! afterwards by [`TurnRouter`](crate::router::TurnRouter).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::id::AgentId;
use crate::message::{Author, ListenVerdict, MessageMeta};
use crate::roster::{ParticipationMode, Roster};
use crate::scope::ScopeContext;

/// Why an agent answers a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerReason {
    /// It was `@mention`ed and is a member or a guest (rule 2).
    Mentioned,
    /// A person mentioned it in a Thread or Task it was not in, so it is now a thread guest
    /// (rule 3).
    InvitedAsGuest,
    /// It is `active` and nobody was mentioned (rule 4).
    Active,
    /// It is `listen` and its verdict is `respond` (rule 4).
    ListenRespond,
    /// It is `mention` and owns the Task the message is in (rule 4).
    TaskOwner,
}

/// Why an agent stays quiet for a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuietReason {
    /// The agent wrote the message (rule 5).
    OwnMessage,
    /// Another agent wrote it without mentioning this one (rule 1).
    AgentMessageWithoutMention,
    /// The message mentions other agents, not this one (rule 2).
    MentionedOthers,
    /// `listen` mode and the verdict is quiet or missing (rule 4).
    ListenQuiet,
    /// `mention` mode, not mentioned, and not the Task's owner (rule 4).
    MentionOnly,
    /// Not in the roster and not mentioned.
    NotInRoster,
}

/// What an invitation asks for (rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationKind {
    /// Ask the person whether to add the agent to the Channel. No turn starts until they do.
    AskToAddMember,
    /// The agent becomes a thread guest of this one bounded Scope and answers now.
    ThreadGuest,
    /// An agent or an event mentioned an outsider in a Thread or Task. Only a person may let a
    /// guest in, so the person is asked and no turn starts.
    AskToAddGuest,
}

/// The result of the precedence rules for one agent and one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "outcome", content = "reason")]
pub enum Addressing {
    /// The agent should take a turn (subject to the loop guard and its lane).
    Answer(AnswerReason),
    /// The agent stays quiet; its cursor does not move.
    Quiet(QuietReason),
    /// The agent was mentioned but is not in the roster and must be invited first.
    Invite(InvitationKind),
}

impl Addressing {
    /// The invitation this outcome carries, if any.
    pub fn invitation(self) -> Option<InvitationKind> {
        match self {
            Self::Answer(AnswerReason::InvitedAsGuest) => Some(InvitationKind::ThreadGuest),
            Self::Invite(kind) => Some(kind),
            Self::Answer(_) | Self::Quiet(_) => None,
        }
    }
}

/// Every agent the precedence rules have to consider for `message`: the roster's members and
/// guests, and every mentioned agent. Returned in id order.
pub fn candidates<'a>(roster: &'a Roster, message: &'a MessageMeta) -> BTreeSet<&'a AgentId> {
    let mut all = roster.agents();
    all.extend(message.mentions.iter());
    all
}

/// Applies the precedence rules for one agent.
///
/// `verdict` is the caller's relevance verdict for this agent and message; it is read only in
/// `listen` mode with no mention, and a missing verdict counts as quiet.
pub fn address(
    scope: &ScopeContext,
    roster: &Roster,
    message: &MessageMeta,
    agent: &AgentId,
    verdict: Option<ListenVerdict>,
) -> Addressing {
    // Rule 5: an agent never wakes itself.
    if message.author.agent() == Some(agent) {
        return Addressing::Quiet(QuietReason::OwnMessage);
    }
    let mentioned = message.mentions.contains(agent);
    // Rule 1: an agent's message wakes another agent only by mention.
    if matches!(message.author, Author::Agent(_)) && !mentioned {
        return Addressing::Quiet(QuietReason::AgentMessageWithoutMention);
    }
    let participation = roster.participation(agent);
    if !message.mentions.is_empty() {
        // Rule 2: exactly the mentioned agents answer.
        if !mentioned {
            return Addressing::Quiet(QuietReason::MentionedOthers);
        }
        if participation.is_some() {
            return Addressing::Answer(AnswerReason::Mentioned);
        }
        // Rule 3: a mentioned outsider is invited, never woken silently.
        return match invitation_for(scope, &message.author) {
            InvitationKind::ThreadGuest => Addressing::Answer(AnswerReason::InvitedAsGuest),
            kind => Addressing::Invite(kind),
        };
    }
    let Some(participation) = participation else {
        return Addressing::Quiet(QuietReason::NotInRoster);
    };
    // Rule 4: no mention.
    match participation.mode {
        ParticipationMode::Active => Addressing::Answer(AnswerReason::Active),
        ParticipationMode::Listen => match verdict {
            Some(ListenVerdict::Respond) => Addressing::Answer(AnswerReason::ListenRespond),
            Some(ListenVerdict::Quiet) | None => Addressing::Quiet(QuietReason::ListenQuiet),
        },
        ParticipationMode::Mention => {
            if scope.task_owner() == Some(agent) {
                Addressing::Answer(AnswerReason::TaskOwner)
            } else {
                Addressing::Quiet(QuietReason::MentionOnly)
            }
        }
    }
}

fn invitation_for(scope: &ScopeContext, author: &Author) -> InvitationKind {
    if scope.is_ongoing() {
        InvitationKind::AskToAddMember
    } else if matches!(author, Author::Person(_)) {
        InvitationKind::ThreadGuest
    } else {
        InvitationKind::AskToAddGuest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{MessageId, PersonId, ScopeId, SpaceId};
    use crate::roster::LanePolicy;
    use crate::scope::{ThreadParent, Visibility};

    fn agent(name: &str) -> AgentId {
        AgentId::new(name).unwrap()
    }

    fn channel() -> ScopeContext {
        ScopeContext::channel(
            SpaceId::new("team").unwrap(),
            ScopeId::new("launch").unwrap(),
            Visibility::Public,
        )
    }

    fn thread() -> ScopeContext {
        ScopeContext::thread(
            SpaceId::new("team").unwrap(),
            ScopeId::new("launch-t1").unwrap(),
            ThreadParent::Channel {
                scope: ScopeId::new("launch").unwrap(),
                visibility: Visibility::Public,
            },
        )
    }

    fn roster() -> Roster {
        Roster::new()
            .with_member(
                agent("assistant"),
                ParticipationMode::Active,
                LanePolicy::PerChannel,
            )
            .with_member(
                agent("critic"),
                ParticipationMode::Listen,
                LanePolicy::PerChannel,
            )
            .with_member(
                agent("scribe"),
                ParticipationMode::Mention,
                LanePolicy::PerChannel,
            )
    }

    fn from_person() -> MessageMeta {
        MessageMeta::person(MessageId::new(1), PersonId::new("dana").unwrap(), 20)
    }

    #[test]
    fn rule_4_modes_without_mentions() {
        let (s, r, m) = (channel(), roster(), from_person());
        assert_eq!(
            address(&s, &r, &m, &agent("assistant"), None),
            Addressing::Answer(AnswerReason::Active)
        );
        assert_eq!(
            address(&s, &r, &m, &agent("critic"), None),
            Addressing::Quiet(QuietReason::ListenQuiet)
        );
        assert_eq!(
            address(&s, &r, &m, &agent("critic"), Some(ListenVerdict::Respond)),
            Addressing::Answer(AnswerReason::ListenRespond)
        );
        assert_eq!(
            address(&s, &r, &m, &agent("scribe"), None),
            Addressing::Quiet(QuietReason::MentionOnly)
        );
    }

    #[test]
    fn rule_2_mentions_silence_everyone_else() {
        let (s, r) = (channel(), roster());
        let m = from_person().mentioning([agent("scribe")]);
        assert_eq!(
            address(&s, &r, &m, &agent("scribe"), None),
            Addressing::Answer(AnswerReason::Mentioned)
        );
        for other in ["assistant", "critic"] {
            assert_eq!(
                address(&s, &r, &m, &agent(other), Some(ListenVerdict::Respond)),
                Addressing::Quiet(QuietReason::MentionedOthers)
            );
        }
    }

    #[test]
    fn rule_1_agents_wake_agents_only_by_mention() {
        let (s, r) = (channel(), roster());
        let m = MessageMeta::agent(MessageId::new(2), agent("critic"), 1, 10);
        assert_eq!(
            address(&s, &r, &m, &agent("assistant"), None),
            Addressing::Quiet(QuietReason::AgentMessageWithoutMention)
        );
        let m = m.mentioning([agent("assistant")]);
        assert_eq!(
            address(&s, &r, &m, &agent("assistant"), None),
            Addressing::Answer(AnswerReason::Mentioned)
        );
    }

    #[test]
    fn rule_5_never_wakes_itself_even_when_self_mentioned() {
        let (s, r) = (channel(), roster());
        let m = MessageMeta::agent(MessageId::new(2), agent("critic"), 1, 10)
            .mentioning([agent("critic")]);
        assert_eq!(
            address(&s, &r, &m, &agent("critic"), Some(ListenVerdict::Respond)),
            Addressing::Quiet(QuietReason::OwnMessage)
        );
    }

    #[test]
    fn rule_3_outsiders_are_invited() {
        let r = roster();
        let m = from_person().mentioning([agent("auditor")]);
        assert_eq!(
            address(&channel(), &r, &m, &agent("auditor"), None),
            Addressing::Invite(InvitationKind::AskToAddMember)
        );
        assert_eq!(
            address(&thread(), &r, &m, &agent("auditor"), None),
            Addressing::Answer(AnswerReason::InvitedAsGuest)
        );
        let by_agent = MessageMeta::agent(MessageId::new(3), agent("assistant"), 1, 5)
            .mentioning([agent("auditor")]);
        assert_eq!(
            address(&thread(), &r, &by_agent, &agent("auditor"), None),
            Addressing::Invite(InvitationKind::AskToAddGuest)
        );
    }

    #[test]
    fn task_owner_answers_in_mention_mode() {
        let s = ScopeContext::task(
            SpaceId::new("team").unwrap(),
            ScopeId::new("task-9").unwrap(),
            Some(agent("scribe")),
        );
        assert_eq!(
            address(&s, &roster(), &from_person(), &agent("scribe"), None),
            Addressing::Answer(AnswerReason::TaskOwner)
        );
    }
}
