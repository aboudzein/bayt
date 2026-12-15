//! Session lanes and single-flight admission.
//!
//! A **lane** is the key one model session runs under. The roster's lane policy and the Scope's
//! kind choose it:
//!
//! | Lane | Key | When |
//! | --- | --- | --- |
//! | `per_channel` | `(scope, agent)` | the default for every Channel; a Thread without guests uses its parent Channel's |
//! | `per_agent` | `(space, agent)` | opted in, and only in a public Channel without guests |
//! | `task` | `(task scope, agent)` | always for Task and Subtask work; never shared |
//!
//! A lane is **single-flight**: at most one turn runs on it. A message that should start a turn
//! on a busy lane sets the lane's **pending** mark for its Scope instead (a queue of depth one
//! per Scope that keeps only the newest trigger). When the turn ends, the pending marks are
//! handed back so the caller can route one follow-up turn, whose slice starts at the moved
//! cursor and so covers every message that arrived meanwhile.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::LaneError;
use crate::id::{AgentId, MessageId, ScopeId, SpaceId};
use crate::roster::LanePolicy;
use crate::scope::{ScopeContext, ScopeKind, ThreadParent, Visibility};

/// The key one session runs under.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "lane")]
pub enum LaneKey {
    /// One session for one agent in one Channel (and its guest-free Threads), or in one Thread
    /// with guests.
    PerChannel {
        /// The Channel, or the Thread with guests.
        scope: ScopeId,
        /// The agent.
        agent: AgentId,
    },
    /// One session for one agent across the public Channels of one Space.
    PerAgent {
        /// The Space.
        space: SpaceId,
        /// The agent.
        agent: AgentId,
    },
    /// One isolated session for one agent's work in one Task.
    Task {
        /// The Task's Scope.
        task: ScopeId,
        /// The agent.
        agent: AgentId,
    },
}

impl LaneKey {
    /// The agent whose session runs on this lane.
    pub fn agent(&self) -> &AgentId {
        match self {
            Self::PerChannel { agent, .. }
            | Self::PerAgent { agent, .. }
            | Self::Task { agent, .. } => agent,
        }
    }
}

impl fmt::Display for LaneKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PerChannel { scope, agent } => write!(f, "per_channel({scope}, {agent})"),
            Self::PerAgent { space, agent } => write!(f, "per_agent({space}, {agent})"),
            Self::Task { task, agent } => write!(f, "task({task}, {agent})"),
        }
    }
}

/// Why a Scope cannot use a `per_agent` lane. Sharing one session across Channels is safe only
/// when every one of them has the same audience: the public Channels of one Space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerAgentRefusal {
    /// A private Channel's audience is its own member list.
    PrivateChannel,
    /// A Thread runs on its parent Channel's lane or on its own.
    Thread,
    /// Task work always runs on its own `task` lane.
    Task,
    /// Guests narrow the audience to this Scope.
    HasGuests,
}

/// Why `scope` cannot use a `per_agent` lane, or `None` when it can.
pub fn per_agent_refusal(scope: &ScopeContext) -> Option<PerAgentRefusal> {
    match scope.kind {
        ScopeKind::Task { .. } => Some(PerAgentRefusal::Task),
        ScopeKind::Thread { .. } => Some(PerAgentRefusal::Thread),
        ScopeKind::Channel {
            visibility: Visibility::Private,
        } => Some(PerAgentRefusal::PrivateChannel),
        ScopeKind::Channel {
            visibility: Visibility::Public,
        } if scope.has_guests => Some(PerAgentRefusal::HasGuests),
        ScopeKind::Channel {
            visibility: Visibility::Public,
        } => None,
    }
}

/// The lane `agent` runs on in `scope` when it asks for `policy`.
///
/// A `per_agent` request is honoured only where [`per_agent_refusal`] allows it and falls back to
/// `per_channel` elsewhere, so a Channel that turns private or gains a guest stops sharing its
/// session at once. Task work always gets a `task` lane, whatever the policy says. A Thread
/// without guests runs on its parent Channel's `per_channel` lane; a Thread with guests, or under
/// a Task, gets its own.
pub fn resolve_lane(scope: &ScopeContext, agent: &AgentId, policy: LanePolicy) -> LaneKey {
    let agent = agent.clone();
    match &scope.kind {
        ScopeKind::Task { .. } => LaneKey::Task {
            task: scope.scope.clone(),
            agent,
        },
        ScopeKind::Thread {
            parent: ThreadParent::Channel { scope: parent, .. },
        } if !scope.has_guests => LaneKey::PerChannel {
            scope: parent.clone(),
            agent,
        },
        ScopeKind::Thread { .. } => LaneKey::PerChannel {
            scope: scope.scope.clone(),
            agent,
        },
        ScopeKind::Channel { .. } => {
            if policy == LanePolicy::PerAgent && per_agent_refusal(scope).is_none() {
                LaneKey::PerAgent {
                    space: scope.space.clone(),
                    agent,
                }
            } else {
                LaneKey::PerChannel {
                    scope: scope.scope.clone(),
                    agent,
                }
            }
        }
    }
}

/// The turn running on a lane.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RunningTurn {
    /// The Scope whose slice the turn reads.
    pub scope: ScopeId,
    /// The agent taking the turn.
    pub agent: AgentId,
    /// The slice's trigger: where the cursor moves if the turn finishes.
    pub through: MessageId,
}

/// A trigger that arrived while its lane was busy.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PendingTrigger {
    /// The lane.
    pub lane: LaneKey,
    /// The Scope the trigger is in.
    pub scope: ScopeId,
    /// The newest trigger that wanted a turn while the lane was busy.
    pub trigger: MessageId,
}

/// What [`LaneTable::admit`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Admission {
    /// The lane was idle; the turn is now running on it.
    Started,
    /// The lane was busy; its pending mark for the Scope now points at this trigger (or a newer
    /// one it already had).
    Queued,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LaneState {
    running: RunningTurn,
    pending: BTreeMap<ScopeId, MessageId>,
}

/// The busy lanes: which turn runs on each, and which triggers wait behind it.
///
/// Idle lanes are not stored, so the table only grows with the number of turns in flight.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LaneTable {
    #[serde(with = "entries")]
    lanes: BTreeMap<LaneKey, LaneState>,
}

impl LaneTable {
    /// A table with every lane idle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts `turn` on `lane` if the lane is idle; otherwise records `turn.through` as the
    /// lane's pending trigger for `turn.scope`, keeping the newer of the two marks.
    pub fn admit(&mut self, lane: &LaneKey, turn: RunningTurn) -> Admission {
        if let Some(state) = self.lanes.get_mut(lane) {
            let mark = state.pending.entry(turn.scope).or_insert(turn.through);
            *mark = (*mark).max(turn.through);
            return Admission::Queued;
        }
        self.lanes.insert(
            lane.clone(),
            LaneState {
                running: turn,
                pending: BTreeMap::new(),
            },
        );
        Admission::Started
    }

    /// Ends the turn running on `lane`, leaving the lane idle, and hands back its pending
    /// triggers in Scope order.
    ///
    /// # Errors
    ///
    /// [`LaneError::NotRunning`] when no turn is running on `lane`.
    pub fn finish(
        &mut self,
        lane: &LaneKey,
    ) -> Result<(RunningTurn, Vec<PendingTrigger>), LaneError> {
        let state = self
            .lanes
            .remove(lane)
            .ok_or_else(|| LaneError::NotRunning { lane: lane.clone() })?;
        let pending = state
            .pending
            .into_iter()
            .map(|(scope, trigger)| PendingTrigger {
                lane: lane.clone(),
                scope,
                trigger,
            })
            .collect();
        Ok((state.running, pending))
    }

    /// The turn running on `lane`, if any.
    pub fn running(&self, lane: &LaneKey) -> Option<&RunningTurn> {
        self.lanes.get(lane).map(|state| &state.running)
    }

    /// Whether a turn is running on `lane`.
    pub fn is_busy(&self, lane: &LaneKey) -> bool {
        self.lanes.contains_key(lane)
    }

    /// The pending triggers waiting on `lane`, in Scope order.
    pub fn pending(&self, lane: &LaneKey) -> Vec<(&ScopeId, MessageId)> {
        self.lanes
            .get(lane)
            .map(|state| state.pending.iter().map(|(s, &m)| (s, m)).collect())
            .unwrap_or_default()
    }

    /// Every busy lane and its running turn, in lane order.
    pub fn busy(&self) -> impl Iterator<Item = (&LaneKey, &RunningTurn)> {
        self.lanes
            .iter()
            .map(|(lane, state)| (lane, &state.running))
    }
}

/// JSON object keys must be strings, so the lane map is stored as a list of entries.
mod entries {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{LaneKey, LaneState};

    #[derive(Serialize, Deserialize)]
    struct Entry<S> {
        lane: LaneKey,
        state: S,
    }

    pub(super) fn serialize<S: Serializer>(
        map: &BTreeMap<LaneKey, LaneState>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let list: Vec<Entry<&LaneState>> = map
            .iter()
            .map(|(lane, state)| Entry {
                lane: lane.clone(),
                state,
            })
            .collect();
        list.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<LaneKey, LaneState>, D::Error> {
        let list = Vec::<Entry<LaneState>>::deserialize(deserializer)?;
        Ok(list.into_iter().map(|e| (e.lane, e.state)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> AgentId {
        AgentId::new("critic").unwrap()
    }

    fn space() -> SpaceId {
        SpaceId::new("team").unwrap()
    }

    fn scope(name: &str) -> ScopeId {
        ScopeId::new(name).unwrap()
    }

    #[test]
    fn per_agent_only_in_public_guest_free_channels() {
        let public = ScopeContext::channel(space(), scope("general"), Visibility::Public);
        assert_eq!(
            resolve_lane(&public, &agent(), LanePolicy::PerAgent),
            LaneKey::PerAgent {
                space: space(),
                agent: agent()
            }
        );
        let private = ScopeContext::channel(space(), scope("hiring"), Visibility::Private);
        assert_eq!(
            per_agent_refusal(&private),
            Some(PerAgentRefusal::PrivateChannel)
        );
        assert_eq!(
            resolve_lane(&private, &agent(), LanePolicy::PerAgent),
            LaneKey::PerChannel {
                scope: scope("hiring"),
                agent: agent()
            }
        );
        let shared = public.clone().with_guests(true);
        assert_eq!(per_agent_refusal(&shared), Some(PerAgentRefusal::HasGuests));
        assert!(matches!(
            resolve_lane(&shared, &agent(), LanePolicy::PerAgent),
            LaneKey::PerChannel { .. }
        ));
    }

    #[test]
    fn threads_and_tasks() {
        let parent = ThreadParent::Channel {
            scope: scope("general"),
            visibility: Visibility::Public,
        };
        let thread = ScopeContext::thread(space(), scope("general-t1"), parent);
        assert_eq!(
            resolve_lane(&thread, &agent(), LanePolicy::PerAgent),
            LaneKey::PerChannel {
                scope: scope("general"),
                agent: agent()
            }
        );
        assert_eq!(
            resolve_lane(
                &thread.clone().with_guests(true),
                &agent(),
                LanePolicy::PerChannel
            ),
            LaneKey::PerChannel {
                scope: scope("general-t1"),
                agent: agent()
            }
        );
        let task = ScopeContext::task(space(), scope("task-7"), None);
        assert_eq!(
            resolve_lane(&task, &agent(), LanePolicy::PerAgent),
            LaneKey::Task {
                task: scope("task-7"),
                agent: agent()
            }
        );
        let under_task = ScopeContext::thread(
            space(),
            scope("task-7-t1"),
            ThreadParent::Task {
                scope: scope("task-7"),
            },
        );
        assert_eq!(
            resolve_lane(&under_task, &agent(), LanePolicy::PerChannel),
            LaneKey::PerChannel {
                scope: scope("task-7-t1"),
                agent: agent()
            }
        );
    }

    #[test]
    fn single_flight_with_one_pending_mark_per_scope() {
        let lane = LaneKey::PerAgent {
            space: space(),
            agent: agent(),
        };
        let mut table = LaneTable::new();
        let turn = |s: &str, m: u64| RunningTurn {
            scope: scope(s),
            agent: agent(),
            through: MessageId::new(m),
        };

        assert_eq!(table.admit(&lane, turn("general", 1)), Admission::Started);
        assert_eq!(table.admit(&lane, turn("general", 3)), Admission::Queued);
        assert_eq!(table.admit(&lane, turn("general", 2)), Admission::Queued);
        assert_eq!(table.admit(&lane, turn("random", 5)), Admission::Queued);
        assert_eq!(table.pending(&lane).len(), 2);

        let json = serde_json::to_string(&table).unwrap();
        assert_eq!(serde_json::from_str::<LaneTable>(&json).unwrap(), table);

        let (running, pending) = table.finish(&lane).unwrap();
        assert_eq!(running.through, MessageId::new(1));
        assert_eq!(
            pending
                .iter()
                .map(|p| (p.scope.as_str(), p.trigger.get()))
                .collect::<Vec<_>>(),
            [("general", 3), ("random", 5)]
        );
        assert!(!table.is_busy(&lane));
        assert_eq!(
            table.finish(&lane),
            Err(LaneError::NotRunning { lane: lane.clone() })
        );
    }
}
