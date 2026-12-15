//! [`TurnRouter`]: one message in, a list of turn decisions out.
//!
//! For each message the router applies, per agent and in this order:
//!
//! 1. the [precedence rules](crate::precedence) (answer, stay quiet, or invite);
//! 2. the cursor: a trigger the agent has already been shown is skipped;
//! 3. the [loop guard](crate::guard) (hop limit and turn budget);
//! 4. the [lane](crate::lane): an idle lane starts a turn with the agent's
//!    [delta slice](mod@crate::slice); a busy lane takes a pending mark instead.
//!
//! When a turn ends, [`TurnRouter::finish_turn`] moves the cursor (only for a reply or
//! `NO_REPLY`), frees the lane and hands back the pending triggers; the caller routes each with
//! [`TurnRouter::resume`]. The router holds no clock, does no I/O, and returns the same decisions
//! for the same state and request.

use serde::{Deserialize, Serialize};

use crate::cursor::{CursorBook, TurnOutcome};
use crate::error::{LaneError, LimitsError, RouteError};
use crate::guard::{HopGuard, MAX_AGENT_HOPS, MAX_AGENT_TURNS_PER_TRIGGER, PauseReason};
use crate::id::{AgentId, MessageId, ScopeId};
use crate::lane::{Admission, LaneKey, LaneTable, PendingTrigger, RunningTurn, resolve_lane};
use crate::message::{ListenVerdicts, MessageMeta};
use crate::precedence::{
    Addressing, AnswerReason, InvitationKind, QuietReason, address, candidates,
};
use crate::roster::{LanePolicy, Roster};
use crate::scope::ScopeContext;
use crate::slice::{DeltaLimits, DeltaSlice, slice_at, validate_log};

/// Every bound the router enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TurnLimits {
    /// The delta slice bounds.
    pub delta: DeltaLimits,
    /// An agent's message wakes another agent only while its hop is below this.
    pub max_agent_hops: u32,
    /// The most agent turns started in a Scope between two hop-0 messages.
    pub max_agent_turns_per_trigger: u32,
}

impl Default for TurnLimits {
    fn default() -> Self {
        Self {
            delta: DeltaLimits::default(),
            max_agent_hops: MAX_AGENT_HOPS,
            max_agent_turns_per_trigger: MAX_AGENT_TURNS_PER_TRIGGER,
        }
    }
}

impl TurnLimits {
    /// Checks that every limit is at least one.
    ///
    /// # Errors
    ///
    /// [`LimitsError::Zero`] naming the first limit that is zero.
    pub fn validate(&self) -> Result<(), LimitsError> {
        for (field, value) in [
            ("delta.max_messages", self.delta.max_messages),
            ("delta.max_chars", self.delta.max_chars),
            ("max_agent_hops", self.max_agent_hops),
            (
                "max_agent_turns_per_trigger",
                self.max_agent_turns_per_trigger,
            ),
        ] {
            if value == 0 {
                return Err(LimitsError::Zero { field });
            }
        }
        Ok(())
    }
}

/// One message to route, with everything the router reads about its Scope.
#[derive(Clone, Copy, Debug)]
pub struct TurnRequest<'a> {
    /// The Scope the message arrived in.
    pub scope: &'a ScopeContext,
    /// The Scope's roster.
    pub roster: &'a Roster,
    /// The Scope's messages in strictly increasing id order. It must contain the trigger and the
    /// unread messages before it that slices should include.
    pub log: &'a [MessageMeta],
    /// The message being routed.
    pub trigger: MessageId,
    /// Relevance verdicts for `listen` agents on this message. Missing means quiet.
    pub verdicts: &'a ListenVerdicts,
}

/// Why an agent does not take a turn for this message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "skip", content = "why")]
pub enum SkipReason {
    /// The precedence rules keep it quiet.
    Quiet(QuietReason),
    /// It was mentioned but must be invited first; see [`Routing::invitations`].
    AwaitingInvitation(InvitationKind),
    /// Its cursor is already at or past the trigger.
    AlreadySeen,
    /// The loop guard paused it.
    Paused(PauseReason),
}

/// What happens for one agent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "decision")]
pub enum Decision {
    /// Run a turn now on an idle lane, reading `slice`.
    Start {
        /// The lane, now busy until [`TurnRouter::finish_turn`].
        lane: LaneKey,
        /// The agent.
        agent: AgentId,
        /// The turn's input.
        slice: DeltaSlice,
        /// Why it answers.
        why: AnswerReason,
    },
    /// The lane is busy; a pending mark now holds this trigger.
    Queue {
        /// The busy lane.
        lane: LaneKey,
        /// The agent.
        agent: AgentId,
    },
    /// No turn.
    Skip {
        /// The agent.
        agent: AgentId,
        /// Why not.
        reason: SkipReason,
    },
}

impl Decision {
    /// The agent this decision is about.
    pub fn agent(&self) -> &AgentId {
        match self {
            Self::Start { agent, .. } | Self::Queue { agent, .. } | Self::Skip { agent, .. } => {
                agent
            }
        }
    }
}

/// An agent mentioned in a Scope it is not in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Invitation {
    /// The mentioned agent.
    pub agent: AgentId,
    /// The Scope it was mentioned in.
    pub scope: ScopeId,
    /// Whether to ask the person, or record the agent as a thread guest now.
    pub kind: InvitationKind,
}

/// The router's answer for one message.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Routing {
    /// One decision per candidate agent, in agent id order.
    pub decisions: Vec<Decision>,
    /// Invitations for mentioned agents outside the roster, in agent id order.
    pub invitations: Vec<Invitation>,
    /// `true` when the loop guard paused an agent and the Scope has not shown
    /// [`AGENTS_PAUSED_LINE`](crate::guard::AGENTS_PAUSED_LINE) for this chain yet.
    pub show_pause_line: bool,
}

impl Routing {
    /// The decisions that start a turn now.
    pub fn started(&self) -> impl Iterator<Item = &Decision> {
        self.decisions
            .iter()
            .filter(|d| matches!(d, Decision::Start { .. }))
    }

    /// The decision for `agent`, if it was a candidate.
    pub fn for_agent(&self, agent: &AgentId) -> Option<&Decision> {
        self.decisions.iter().find(|d| d.agent() == agent)
    }
}

/// What [`TurnRouter::finish_turn`] did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnFinished {
    /// The lane that is now idle.
    pub lane: LaneKey,
    /// The turn that ended.
    pub turn: RunningTurn,
    /// How it ended.
    pub outcome: TurnOutcome,
    /// Whether the agent's cursor moved to `turn.through`.
    pub cursor_moved: bool,
    /// Triggers that arrived while the turn ran. Route each with [`TurnRouter::resume`].
    pub pending: Vec<PendingTrigger>,
}

/// The routing state: read cursors, busy lanes and loop-guard budgets.
///
/// The whole state is plain data and round-trips through serde, so a server can persist it and
/// rebuild the router after a restart. Turns that were running when the process stopped should
/// then be ended with [`TurnOutcome::Interrupted`], which leaves their cursors in place.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnRouter {
    limits: TurnLimits,
    cursors: CursorBook,
    lanes: LaneTable,
    guard: HopGuard,
}

impl TurnRouter {
    /// A router with empty state and the given limits.
    ///
    /// # Errors
    ///
    /// [`LimitsError`] when a limit is zero.
    pub fn new(limits: TurnLimits) -> Result<Self, LimitsError> {
        limits.validate()?;
        Ok(Self {
            limits,
            ..Self::default()
        })
    }

    /// The limits in force.
    pub fn limits(&self) -> TurnLimits {
        self.limits
    }

    /// The read cursors.
    pub fn cursors(&self) -> &CursorBook {
        &self.cursors
    }

    /// The busy lanes.
    pub fn lanes(&self) -> &LaneTable {
        &self.lanes
    }

    /// The loop-guard budgets.
    pub fn guard(&self) -> &HopGuard {
        &self.guard
    }

    /// Marks everything up to `through` in `scope` as already seen by `agent`, for example when
    /// an agent joins a Channel and should not read its history as unread. Never moves a cursor
    /// backwards. Returns whether it moved.
    pub fn mark_seen(&mut self, scope: &ScopeId, agent: &AgentId, through: MessageId) -> bool {
        self.cursors.advance(scope, agent, through)
    }

    /// Routes a newly arrived message to every candidate agent.
    ///
    /// # Errors
    ///
    /// [`RouteError`] when the request is malformed. Nothing changes in that case.
    pub fn route(&mut self, request: &TurnRequest<'_>) -> Result<Routing, RouteError> {
        let trigger_index = validate(request)?;
        let trigger = &request.log[trigger_index];
        self.guard.observe(&request.scope.scope, trigger);

        let addressed: Vec<(&AgentId, Addressing)> = candidates(request.roster, trigger)
            .into_iter()
            .map(|agent| (agent, addressing_for(request, trigger, agent)))
            .collect();
        // A person's mention that lets a guest in narrows the audience for this very message.
        let new_guest = addressed
            .iter()
            .any(|(_, a)| *a == Addressing::Answer(AnswerReason::InvitedAsGuest));
        let scope = request
            .scope
            .clone()
            .with_guests(request.scope.has_guests || new_guest);

        let mut routing = Routing::default();
        for (agent, addressing) in addressed {
            self.push(
                &mut routing,
                &scope,
                request,
                trigger_index,
                agent,
                addressing,
            );
        }
        self.finish_routing(&mut routing, &scope.scope);
        Ok(routing)
    }

    /// Routes a pending trigger for the one agent whose lane just became idle. Unlike
    /// [`route`](Self::route), it does not start a new loop-guard chain.
    ///
    /// # Errors
    ///
    /// [`RouteError`] when the request is malformed. Nothing changes in that case.
    pub fn resume(
        &mut self,
        request: &TurnRequest<'_>,
        agent: &AgentId,
    ) -> Result<Routing, RouteError> {
        let trigger_index = validate(request)?;
        let trigger = &request.log[trigger_index];
        let addressing = addressing_for(request, trigger, agent);
        let mut routing = Routing::default();
        self.push(
            &mut routing,
            request.scope,
            request,
            trigger_index,
            agent,
            addressing,
        );
        self.finish_routing(&mut routing, &request.scope.scope);
        Ok(routing)
    }

    /// Ends the turn running on `lane`. The cursor moves to the turn's trigger only when
    /// `outcome` is [`Replied`](TurnOutcome::Replied) or [`NoReply`](TurnOutcome::NoReply).
    ///
    /// # Errors
    ///
    /// [`LaneError::NotRunning`] when no turn is running on `lane`.
    pub fn finish_turn(
        &mut self,
        lane: &LaneKey,
        outcome: TurnOutcome,
    ) -> Result<TurnFinished, LaneError> {
        let (turn, pending) = self.lanes.finish(lane)?;
        let cursor_moved = self
            .cursors
            .complete(&turn.scope, &turn.agent, turn.through, outcome);
        Ok(TurnFinished {
            lane: lane.clone(),
            turn,
            outcome,
            cursor_moved,
            pending,
        })
    }

    fn push(
        &mut self,
        routing: &mut Routing,
        scope: &ScopeContext,
        request: &TurnRequest<'_>,
        trigger_index: usize,
        agent: &AgentId,
        addressing: Addressing,
    ) {
        if let Some(kind) = addressing.invitation() {
            routing.invitations.push(Invitation {
                agent: agent.clone(),
                scope: scope.scope.clone(),
                kind,
            });
        }
        let decision = self.decide(scope, request, trigger_index, agent, addressing);
        routing.decisions.push(decision);
    }

    fn decide(
        &mut self,
        scope: &ScopeContext,
        request: &TurnRequest<'_>,
        trigger_index: usize,
        agent: &AgentId,
        addressing: Addressing,
    ) -> Decision {
        let skip = |reason| Decision::Skip {
            agent: agent.clone(),
            reason,
        };
        let why = match addressing {
            Addressing::Quiet(reason) => return skip(SkipReason::Quiet(reason)),
            Addressing::Invite(kind) => return skip(SkipReason::AwaitingInvitation(kind)),
            Addressing::Answer(why) => why,
        };
        let trigger = &request.log[trigger_index];
        let cursor = self.cursors.get(&scope.scope, agent);
        if cursor.is_some_and(|seen| seen >= trigger.id) {
            return skip(SkipReason::AlreadySeen);
        }
        if let Err(pause) = self.guard.check(
            &scope.scope,
            trigger,
            self.limits.max_agent_hops,
            self.limits.max_agent_turns_per_trigger,
        ) {
            return skip(SkipReason::Paused(pause));
        }
        let policy = request
            .roster
            .participation(agent)
            .map_or(LanePolicy::PerChannel, |p| p.lane_policy);
        let lane = resolve_lane(scope, agent, policy);
        let turn = RunningTurn {
            scope: scope.scope.clone(),
            agent: agent.clone(),
            through: trigger.id,
        };
        match self.lanes.admit(&lane, turn) {
            Admission::Queued => Decision::Queue {
                lane,
                agent: agent.clone(),
            },
            Admission::Started => {
                self.guard.record_start(&scope.scope);
                let slice = slice_at(
                    &scope.scope,
                    request.log,
                    trigger_index,
                    agent,
                    cursor,
                    self.limits.delta,
                );
                Decision::Start {
                    lane,
                    agent: agent.clone(),
                    slice,
                    why,
                }
            }
        }
    }

    fn finish_routing(&mut self, routing: &mut Routing, scope: &ScopeId) {
        let paused = routing.decisions.iter().any(|d| {
            matches!(
                d,
                Decision::Skip {
                    reason: SkipReason::Paused(_),
                    ..
                }
            )
        });
        routing.show_pause_line = paused && self.guard.take_pause_notice(scope);
    }
}

fn validate(request: &TurnRequest<'_>) -> Result<usize, RouteError> {
    let trigger_index = validate_log(request.log, request.trigger)?;
    if let Some(bad) = request.log.iter().find(|m| !m.hop_is_consistent()) {
        return Err(RouteError::InvalidHop {
            message: bad.id,
            hop: bad.hop,
        });
    }
    if request.scope.is_ongoing()
        && let Some(guest) = request.roster.guests().next()
    {
        return Err(RouteError::GuestInOngoingScope {
            agent: guest.clone(),
        });
    }
    Ok(trigger_index)
}

fn addressing_for(request: &TurnRequest<'_>, trigger: &MessageMeta, agent: &AgentId) -> Addressing {
    let verdict = request.verdicts.get(agent).copied();
    address(request.scope, request.roster, trigger, agent, verdict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{PersonId, SpaceId};
    use crate::message::ListenVerdict;
    use crate::roster::ParticipationMode;
    use crate::scope::{ThreadParent, Visibility};

    fn agent(name: &str) -> AgentId {
        AgentId::new(name).unwrap()
    }

    fn launch() -> ScopeContext {
        ScopeContext::channel(
            SpaceId::new("team").unwrap(),
            ScopeId::new("launch").unwrap(),
            Visibility::Public,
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
                LanePolicy::PerAgent,
            )
            .with_member(
                agent("scribe"),
                ParticipationMode::Mention,
                LanePolicy::PerChannel,
            )
    }

    fn person(id: u64) -> MessageMeta {
        MessageMeta::person(MessageId::new(id), PersonId::new("dana").unwrap(), 40)
    }

    fn route(
        turns: &mut TurnRouter,
        scope: &ScopeContext,
        roster: &Roster,
        log: &[MessageMeta],
        verdicts: &ListenVerdicts,
    ) -> Routing {
        let trigger = log.last().unwrap().id;
        turns
            .route(&TurnRequest {
                scope,
                roster,
                log,
                trigger,
                verdicts,
            })
            .unwrap()
    }

    #[test]
    fn a_person_message_starts_active_and_listening_agents() {
        let mut turns = TurnRouter::default();
        let verdicts = ListenVerdicts::from([(agent("critic"), ListenVerdict::Respond)]);
        let r = route(&mut turns, &launch(), &roster(), &[person(1)], &verdicts);
        let started: Vec<_> = r.started().map(|d| d.agent().as_str()).collect();
        assert_eq!(started, ["assistant", "critic"]);
        assert_eq!(
            r.for_agent(&agent("scribe")),
            Some(&Decision::Skip {
                agent: agent("scribe"),
                reason: SkipReason::Quiet(QuietReason::MentionOnly)
            })
        );
        let Some(Decision::Start { lane, .. }) = r.for_agent(&agent("critic")) else {
            panic!("critic should start");
        };
        assert!(matches!(lane, LaneKey::PerAgent { .. }));
    }

    #[test]
    fn busy_lane_queues_then_resumes_with_the_whole_delta() {
        let mut turns = TurnRouter::default();
        let none = ListenVerdicts::new();
        let (scope, roster) = (launch(), roster());
        let mut log = vec![person(1)];
        let first = route(&mut turns, &scope, &roster, &log, &none);
        let Some(Decision::Start { lane, .. }) = first.for_agent(&agent("assistant")).cloned()
        else {
            panic!("assistant should start");
        };

        log.push(person(2));
        log.push(person(3));
        for trigger in [2, 3] {
            let request = TurnRequest {
                scope: &scope,
                roster: &roster,
                log: &log,
                trigger: MessageId::new(trigger),
                verdicts: &none,
            };
            let r = turns.route(&request).unwrap();
            assert!(matches!(
                r.for_agent(&agent("assistant")),
                Some(Decision::Queue { .. })
            ));
        }

        let done = turns.finish_turn(&lane, TurnOutcome::Replied).unwrap();
        assert!(done.cursor_moved);
        assert_eq!(done.pending.len(), 1);
        assert_eq!(done.pending[0].trigger, MessageId::new(3));

        let request = TurnRequest {
            scope: &scope,
            roster: &roster,
            log: &log,
            trigger: done.pending[0].trigger,
            verdicts: &none,
        };
        let r = turns.resume(&request, &agent("assistant")).unwrap();
        let Some(Decision::Start { slice, .. }) = r.for_agent(&agent("assistant")) else {
            panic!("resume should start");
        };
        assert_eq!(slice.messages, [MessageId::new(2), MessageId::new(3)]);
    }

    #[test]
    fn failed_turn_repeats_its_slice() {
        let mut turns = TurnRouter::default();
        let none = ListenVerdicts::new();
        let (scope, roster) = (launch(), roster());
        let log = vec![person(1), person(2)];
        let r = route(&mut turns, &scope, &roster, &log[..1], &none);
        let Some(Decision::Start { lane, .. }) = r.for_agent(&agent("assistant")).cloned() else {
            panic!("assistant should start");
        };
        let done = turns.finish_turn(&lane, TurnOutcome::Failed).unwrap();
        assert!(!done.cursor_moved);

        let r = route(&mut turns, &scope, &roster, &log, &none);
        let Some(Decision::Start { slice, .. }) = r.for_agent(&agent("assistant")) else {
            panic!("assistant should start again");
        };
        assert_eq!(slice.messages, [MessageId::new(1), MessageId::new(2)]);
    }

    #[test]
    fn mentioning_an_outsider_in_a_thread_makes_a_guest_on_its_own_lane() {
        let mut turns = TurnRouter::default();
        let thread = ScopeContext::thread(
            SpaceId::new("team").unwrap(),
            ScopeId::new("launch-t1").unwrap(),
            ThreadParent::Channel {
                scope: ScopeId::new("launch").unwrap(),
                visibility: Visibility::Public,
            },
        );
        let log = [person(1).mentioning([agent("auditor"), agent("assistant")])];
        let r = route(&mut turns, &thread, &roster(), &log, &ListenVerdicts::new());
        assert_eq!(
            r.invitations,
            [Invitation {
                agent: agent("auditor"),
                scope: ScopeId::new("launch-t1").unwrap(),
                kind: InvitationKind::ThreadGuest,
            }]
        );
        // The new guest narrows the audience, so the assistant leaves the parent's lane too.
        for name in ["assistant", "auditor"] {
            let Some(Decision::Start { lane, .. }) = r.for_agent(&agent(name)) else {
                panic!("{name} should start");
            };
            assert_eq!(
                lane,
                &LaneKey::PerChannel {
                    scope: ScopeId::new("launch-t1").unwrap(),
                    agent: agent(name)
                }
            );
        }
    }

    #[test]
    fn ping_pong_stops_at_the_hop_limit_with_one_pause_line() {
        let mut turns = TurnRouter::default();
        let (scope, roster) = (launch(), roster());
        let none = ListenVerdicts::new();
        let mut log = vec![person(1).mentioning([agent("critic")])];
        let mut speaker = agent("critic");
        let mut other = agent("scribe");
        let mut pause_lines = 0;
        for id in 1..20u64 {
            let r = route(&mut turns, &scope, &roster, &log, &none);
            pause_lines += usize::from(r.show_pause_line);
            let Some(Decision::Start { lane, slice, .. }) = r.started().next().cloned() else {
                break;
            };
            turns.finish_turn(&lane, TurnOutcome::Replied).unwrap();
            log.push(
                MessageMeta::agent(
                    MessageId::new(id + 1),
                    speaker.clone(),
                    slice.reply_hop(),
                    30,
                )
                .mentioning([other.clone()]),
            );
            std::mem::swap(&mut speaker, &mut other);
        }
        // Hops 0, 1 and 2 wake an agent; the reply with hop 3 does not.
        assert_eq!(log.len(), 4);
        assert_eq!(log.last().unwrap().hop, MAX_AGENT_HOPS);
        assert_eq!(pause_lines, 1);
    }

    #[test]
    fn malformed_requests_change_nothing() {
        let mut turns = TurnRouter::default();
        let none = ListenVerdicts::new();
        let mut roster = roster();
        roster.add_guest(agent("auditor")).unwrap();
        let log = [person(1)];
        let request = TurnRequest {
            scope: &launch(),
            roster: &roster,
            log: &log,
            trigger: MessageId::new(1),
            verdicts: &none,
        };
        assert!(matches!(
            turns.route(&request),
            Err(RouteError::GuestInOngoingScope { .. })
        ));
        let bad_hop = [MessageMeta::agent(MessageId::new(1), agent("critic"), 0, 1)];
        let request = TurnRequest {
            log: &bad_hop,
            roster: &Roster::new(),
            ..request
        };
        assert!(matches!(
            turns.route(&request),
            Err(RouteError::InvalidHop { .. })
        ));
        assert_eq!(turns, TurnRouter::default());
        assert_eq!(
            TurnRouter::new(TurnLimits {
                max_agent_hops: 0,
                ..TurnLimits::default()
            }),
            Err(LimitsError::Zero {
                field: "max_agent_hops"
            })
        );
    }
}
