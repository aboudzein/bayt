//! A Scope's roster: the agents that are members, each with a participation mode and a lane
//! policy, and the agents that are thread guests of this one bounded Scope.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::RosterError;
use crate::id::AgentId;

/// When a member agent takes a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipationMode {
    /// Every new message from a person or an event in the Scope.
    Active,
    /// When the caller's relevance verdict for this agent and message is
    /// [`ListenVerdict::Respond`](crate::message::ListenVerdict::Respond), or when mentioned.
    Listen,
    /// Only when `@mention`ed, or when it owns the Task the message is in.
    Mention,
}

/// Which lane a member agent asks for. The Scope's kind can override the request; see
/// [`resolve_lane`](crate::lane::resolve_lane).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum LanePolicy {
    /// One session per `(scope, agent)`. The default for every Channel.
    #[default]
    PerChannel,
    /// One session per `(space, agent)`, shared across the Space's public Channels.
    PerAgent,
}

/// How one agent takes part in a Scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Participation {
    /// When it takes a turn.
    pub mode: ParticipationMode,
    /// Which lane it asks for.
    pub lane_policy: LanePolicy,
    /// `true` for a thread guest, `false` for a member.
    pub guest: bool,
}

/// The agents in one Scope.
///
/// An agent is either a member (with a mode and a lane policy) or a thread guest, never both.
/// A guest takes part like a `mention`-mode member on its own lane.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Roster {
    members: BTreeMap<AgentId, (ParticipationMode, LanePolicy)>,
    guests: BTreeSet<AgentId>,
}

impl Roster {
    /// An empty roster.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or updates a member. An agent that was a thread guest becomes a member.
    pub fn add_member(&mut self, agent: AgentId, mode: ParticipationMode, lane_policy: LanePolicy) {
        self.guests.remove(&agent);
        self.members.insert(agent, (mode, lane_policy));
    }

    /// Builder form of [`Roster::add_member`].
    #[must_use]
    pub fn with_member(
        mut self,
        agent: AgentId,
        mode: ParticipationMode,
        lane_policy: LanePolicy,
    ) -> Self {
        self.add_member(agent, mode, lane_policy);
        self
    }

    /// Adds a thread guest.
    ///
    /// # Errors
    ///
    /// [`RosterError::AlreadyMember`] when the agent is already a member.
    pub fn add_guest(&mut self, agent: AgentId) -> Result<(), RosterError> {
        if self.members.contains_key(&agent) {
            return Err(RosterError::AlreadyMember { agent });
        }
        self.guests.insert(agent);
        Ok(())
    }

    /// Changes a member's mode.
    ///
    /// # Errors
    ///
    /// [`RosterError::NotInRoster`] when the agent is not a member.
    pub fn set_mode(
        &mut self,
        agent: &AgentId,
        mode: ParticipationMode,
    ) -> Result<(), RosterError> {
        let entry = self
            .members
            .get_mut(agent)
            .ok_or_else(|| RosterError::NotInRoster {
                agent: agent.clone(),
            })?;
        entry.0 = mode;
        Ok(())
    }

    /// Changes a member's lane policy.
    ///
    /// # Errors
    ///
    /// [`RosterError::NotInRoster`] when the agent is not a member.
    pub fn set_lane_policy(
        &mut self,
        agent: &AgentId,
        lane_policy: LanePolicy,
    ) -> Result<(), RosterError> {
        let entry = self
            .members
            .get_mut(agent)
            .ok_or_else(|| RosterError::NotInRoster {
                agent: agent.clone(),
            })?;
        entry.1 = lane_policy;
        Ok(())
    }

    /// Removes a member or a guest. Returns whether the agent was in the roster.
    pub fn remove(&mut self, agent: &AgentId) -> bool {
        self.members.remove(agent).is_some() | self.guests.remove(agent)
    }

    /// How `agent` takes part here, or `None` when it is not in the roster.
    pub fn participation(&self, agent: &AgentId) -> Option<Participation> {
        if let Some(&(mode, lane_policy)) = self.members.get(agent) {
            return Some(Participation {
                mode,
                lane_policy,
                guest: false,
            });
        }
        self.guests.contains(agent).then_some(Participation {
            mode: ParticipationMode::Mention,
            lane_policy: LanePolicy::PerChannel,
            guest: true,
        })
    }

    /// Whether `agent` is a member or a guest.
    pub fn contains(&self, agent: &AgentId) -> bool {
        self.members.contains_key(agent) || self.guests.contains(agent)
    }

    /// Members in id order, with their mode and lane policy.
    pub fn members(&self) -> impl Iterator<Item = (&AgentId, ParticipationMode, LanePolicy)> {
        self.members
            .iter()
            .map(|(agent, &(mode, policy))| (agent, mode, policy))
    }

    /// Thread guests in id order.
    pub fn guests(&self) -> impl Iterator<Item = &AgentId> {
        self.guests.iter()
    }

    /// Every agent in the roster, members and guests, in id order.
    pub fn agents(&self) -> BTreeSet<&AgentId> {
        self.members.keys().chain(self.guests.iter()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(name: &str) -> AgentId {
        AgentId::new(name).unwrap()
    }

    #[test]
    fn member_and_guest_are_exclusive() {
        let mut roster = Roster::new();
        roster.add_guest(agent("critic")).unwrap();
        assert!(roster.participation(&agent("critic")).unwrap().guest);

        roster.add_member(
            agent("critic"),
            ParticipationMode::Listen,
            LanePolicy::PerChannel,
        );
        let p = roster.participation(&agent("critic")).unwrap();
        assert!(!p.guest);
        assert_eq!(p.mode, ParticipationMode::Listen);
        assert_eq!(roster.guests().count(), 0);

        assert_eq!(
            roster.add_guest(agent("critic")),
            Err(RosterError::AlreadyMember {
                agent: agent("critic")
            })
        );
    }

    #[test]
    fn guests_take_part_in_mention_mode_on_their_own_lane() {
        let mut roster = Roster::new();
        roster.add_guest(agent("auditor")).unwrap();
        let p = roster.participation(&agent("auditor")).unwrap();
        assert_eq!(p.mode, ParticipationMode::Mention);
        assert_eq!(p.lane_policy, LanePolicy::PerChannel);
    }

    #[test]
    fn edits_need_a_member() {
        let mut roster = Roster::new().with_member(
            agent("assistant"),
            ParticipationMode::Active,
            LanePolicy::PerChannel,
        );
        roster
            .set_mode(&agent("assistant"), ParticipationMode::Mention)
            .unwrap();
        roster
            .set_lane_policy(&agent("assistant"), LanePolicy::PerAgent)
            .unwrap();
        assert!(
            roster
                .set_mode(&agent("nobody"), ParticipationMode::Active)
                .is_err()
        );
        assert!(roster.remove(&agent("assistant")));
        assert!(!roster.remove(&agent("assistant")));
        assert!(roster.agents().is_empty());
    }
}
