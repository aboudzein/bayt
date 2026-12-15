//! Property-based (`proptest`) laws for `opensecond-agent-turn`:
//! 1. Mention precedence: who answers is exactly what the five rules say, and the router starts
//!    exactly those agents when nothing else holds them back.
//! 2. Delta slice bounds: newest contiguous run ending at the trigger, within both bounds, with
//!    an exact elision count.
//! 3. At-least-once cursors: a cursor never moves backwards, moves only on a finished turn, and
//!    every message at or below it was in (or elided from) a finished turn's slice.
//! 4. Single flight: at most one turn per lane, and a pending trigger is never lost.
//! 5. Hop-limit termination: agents that always mention each other stop within the turn budget,
//!    and nothing at or above the hop limit wakes an agent.
//! 6. Determinism and serde round-trips of the whole router state.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]
#![allow(clippy::panic, reason = "a panic is a failed test")]

use std::collections::{BTreeMap, BTreeSet};

use opensecond_agent_turn::{
    Addressing, AgentId, AnswerReason, Author, Decision, DeltaLimits, InvitationKind, LaneKey,
    LanePolicy, ListenVerdict, ListenVerdicts, MessageId, MessageMeta, ParticipationMode, PersonId,
    QuietReason, Roster, ScopeContext, ScopeId, ScopeKind, SkipReason, SpaceId, ThreadParent,
    TurnLimits, TurnOutcome, TurnRequest, TurnRouter, Visibility, address, build_delta_slice,
    candidates,
};
use proptest::prelude::*;

const AGENTS: usize = 4;

fn agent(i: usize) -> AgentId {
    AgentId::new(format!("a{i}")).unwrap()
}

fn person() -> PersonId {
    PersonId::new("dana").unwrap()
}

fn space() -> SpaceId {
    SpaceId::new("team").unwrap()
}

fn scope_id(name: &str) -> ScopeId {
    ScopeId::new(name).unwrap()
}

fn mode() -> impl Strategy<Value = ParticipationMode> {
    prop_oneof![
        Just(ParticipationMode::Active),
        Just(ParticipationMode::Listen),
        Just(ParticipationMode::Mention),
    ]
}

fn policy() -> impl Strategy<Value = LanePolicy> {
    prop_oneof![Just(LanePolicy::PerChannel), Just(LanePolicy::PerAgent)]
}

fn outcome() -> impl Strategy<Value = TurnOutcome> {
    prop_oneof![
        Just(TurnOutcome::Replied),
        Just(TurnOutcome::NoReply),
        Just(TurnOutcome::Failed),
        Just(TurnOutcome::Interrupted),
    ]
}

/// A Scope of any kind: 0 public Channel, 1 private Channel, 2 Thread, 3 Task.
fn scope_of(kind: u8, owner: Option<usize>) -> ScopeContext {
    match kind % 4 {
        0 => ScopeContext::channel(space(), scope_id("general"), Visibility::Public),
        1 => ScopeContext::channel(space(), scope_id("hiring"), Visibility::Private),
        2 => ScopeContext::thread(
            space(),
            scope_id("general-t1"),
            ThreadParent::Channel {
                scope: scope_id("general"),
                visibility: Visibility::Public,
            },
        ),
        _ => ScopeContext::task(space(), scope_id("task-1"), owner.map(agent)),
    }
}

/// Per agent: 0 absent, 1 member, 2 guest (guests only in bounded Scopes).
fn roster_of(scope: &ScopeContext, slots: &[(u8, ParticipationMode, LanePolicy)]) -> Roster {
    let mut roster = Roster::new();
    for (i, &(slot, mode, policy)) in slots.iter().enumerate() {
        match slot % 3 {
            1 => roster.add_member(agent(i), mode, policy),
            2 if !scope.is_ongoing() => roster.add_guest(agent(i)).unwrap(),
            _ => {}
        }
    }
    roster
}

fn author_of(code: usize) -> Author {
    match code {
        c if c < AGENTS => Author::Agent(agent(c)),
        c if c == AGENTS => Author::Event,
        _ => Author::Person(person()),
    }
}

fn message(
    id: u64,
    author: Author,
    mentions: &BTreeSet<usize>,
    hop: u32,
    chars: u32,
) -> MessageMeta {
    MessageMeta {
        id: MessageId::new(id),
        author,
        mentions: mentions.iter().copied().map(agent).collect(),
        hop,
        chars,
    }
}

fn expected(
    scope: &ScopeContext,
    roster: &Roster,
    msg: &MessageMeta,
    who: &AgentId,
    verdict: Option<ListenVerdict>,
) -> Addressing {
    if msg.author.agent() == Some(who) {
        return Addressing::Quiet(QuietReason::OwnMessage);
    }
    let mentioned = msg.mentions.contains(who);
    let from_agent = matches!(msg.author, Author::Agent(_));
    if from_agent && !mentioned {
        return Addressing::Quiet(QuietReason::AgentMessageWithoutMention);
    }
    if !msg.mentions.is_empty() {
        if !mentioned {
            return Addressing::Quiet(QuietReason::MentionedOthers);
        }
        if roster.contains(who) {
            return Addressing::Answer(AnswerReason::Mentioned);
        }
        if scope.is_ongoing() {
            return Addressing::Invite(InvitationKind::AskToAddMember);
        }
        if matches!(msg.author, Author::Person(_)) {
            return Addressing::Answer(AnswerReason::InvitedAsGuest);
        }
        return Addressing::Invite(InvitationKind::AskToAddGuest);
    }
    let Some(p) = roster.participation(who) else {
        return Addressing::Quiet(QuietReason::NotInRoster);
    };
    match p.mode {
        ParticipationMode::Active => Addressing::Answer(AnswerReason::Active),
        ParticipationMode::Listen if verdict == Some(ListenVerdict::Respond) => {
            Addressing::Answer(AnswerReason::ListenRespond)
        }
        ParticipationMode::Listen => Addressing::Quiet(QuietReason::ListenQuiet),
        ParticipationMode::Mention if scope.task_owner() == Some(who) => {
            Addressing::Answer(AnswerReason::TaskOwner)
        }
        ParticipationMode::Mention => Addressing::Quiet(QuietReason::MentionOnly),
    }
}

fn big_limits() -> TurnLimits {
    TurnLimits {
        max_agent_turns_per_trigger: 1_000,
        max_agent_hops: 1_000,
        ..TurnLimits::default()
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Law 1: the five precedence rules, and the router starting exactly the answering agents.
    #[test]
    fn precedence_rules_decide_who_answers(
        kind in 0u8..4,
        guests in any::<bool>(),
        owner in proptest::option::of(0..AGENTS),
        slots in proptest::collection::vec((0u8..3, mode(), policy()), AGENTS),
        author_code in 0..AGENTS + 2,
        mentions in proptest::collection::btree_set(0..AGENTS + 1, 0..3),
        respond in proptest::collection::vec(any::<bool>(), AGENTS + 1),
    ) {
        let scope = scope_of(kind, owner).with_guests(guests && kind % 4 != 0);
        let roster = roster_of(&scope, &slots);
        let author = author_of(author_code);
        let hop = u32::from(matches!(author, Author::Agent(_)));
        let msg = message(1, author, &mentions, hop, 10);
        let verdicts: ListenVerdicts = (0..=AGENTS)
            .map(|i| (agent(i), if respond[i] { ListenVerdict::Respond } else { ListenVerdict::Quiet }))
            .collect();

        let mut answering = BTreeSet::new();
        for who in candidates(&roster, &msg) {
            let got = address(&scope, &roster, &msg, who, verdicts.get(who).copied());
            prop_assert_eq!(got, expected(&scope, &roster, &msg, who, verdicts.get(who).copied()));
            // Rule 5: never itself.
            if msg.author.agent() == Some(who) {
                prop_assert!(!matches!(got, Addressing::Answer(_)));
            }
            if matches!(got, Addressing::Answer(_)) {
                answering.insert(who.clone());
            }
        }

        let mut router = TurnRouter::new(big_limits()).unwrap();
        let log = [msg];
        let routing = router
            .route(&TurnRequest { scope: &scope, roster: &roster, log: &log, trigger: MessageId::new(1), verdicts: &verdicts })
            .unwrap();
        let started: BTreeSet<AgentId> = routing.started().map(|d| d.agent().clone()).collect();
        prop_assert_eq!(&started, &answering);
        // Rule 2: with mentions, only mentioned agents start.
        if !log[0].mentions.is_empty() {
            prop_assert!(started.iter().all(|a| log[0].mentions.contains(a)));
        }
        // Rule 1: an agent's message starts nobody it did not mention.
        if matches!(log[0].author, Author::Agent(_)) {
            prop_assert!(started.iter().all(|a| log[0].mentions.contains(a)));
        }
        // Rule 3: an outsider never starts in a Channel.
        if scope.is_ongoing() {
            prop_assert!(started.iter().all(|a| roster.contains(a)));
        }
        // Lanes: Task work is isolated, `per_agent` only in a public Channel without guests, and
        // a new or existing guest moves every turn in a Thread onto the Thread's own lane.
        let new_guest = !routing.invitations.iter().all(|i| i.kind != InvitationKind::ThreadGuest);
        for decision in routing.started() {
            let Decision::Start { lane, .. } = decision else { continue };
            match (&scope.kind, lane) {
                (ScopeKind::Task { .. }, LaneKey::Task { task, .. }) => prop_assert_eq!(task, &scope.scope),
                (ScopeKind::Task { .. }, other) => prop_assert!(false, "task work on {other}"),
                (ScopeKind::Channel { visibility }, LaneKey::PerAgent { .. }) => {
                    prop_assert_eq!(*visibility, Visibility::Public);
                    prop_assert!(!scope.has_guests);
                }
                (ScopeKind::Thread { .. }, LaneKey::PerChannel { scope: keyed, .. }) => {
                    let own = scope.has_guests || new_guest;
                    prop_assert_eq!(keyed == &scope.scope, own);
                }
                (ScopeKind::Channel { .. }, LaneKey::PerChannel { scope: keyed, .. }) => prop_assert_eq!(keyed, &scope.scope),
                (_, other) => prop_assert!(false, "unexpected lane {other}"),
            }
        }
    }

    /// Law 2: delta slices keep the newest contiguous run within both bounds.
    #[test]
    fn delta_slices_are_bounded_and_newest_first(
        lengths in proptest::collection::vec(0u32..400, 1..60),
        cursor_at in 0usize..60,
        max_messages in 1u32..12,
        max_chars in 1u32..2_000,
    ) {
        let log: Vec<MessageMeta> = lengths
            .iter()
            .zip(1u64..)
            .map(|(&chars, id)| MessageMeta::person(MessageId::new(id), person(), chars))
            .collect();
        let trigger = log.last().unwrap().id;
        let after = (cursor_at < log.len() - 1).then(|| log[cursor_at].id);
        let limits = DeltaLimits { max_messages, max_chars };
        let slice = build_delta_slice(&scope_id("general"), &log, &agent(0), after, trigger, limits).unwrap();

        let unread: Vec<&MessageMeta> = log.iter().filter(|m| after.is_none_or(|c| m.id > c)).collect();
        prop_assert_eq!(*slice.messages.last().unwrap(), trigger);
        prop_assert!(slice.messages.len() <= max_messages as usize);
        prop_assert!(slice.chars <= u64::from(max_chars) || slice.messages.len() == 1);
        let tail: Vec<MessageId> = unread[unread.len() - slice.messages.len()..].iter().map(|m| m.id).collect();
        prop_assert_eq!(&slice.messages, &tail);
        let chars: u64 = unread[unread.len() - slice.messages.len()..].iter().map(|m| u64::from(m.chars)).sum();
        prop_assert_eq!(slice.chars, chars);
        let elided = slice.elided.map_or(0, |e| e.count as usize);
        prop_assert_eq!(elided + slice.messages.len(), unread.len());
        if let Some(e) = slice.elided {
            prop_assert_eq!(e.first, unread[0].id);
            prop_assert!(e.last < slice.messages[0]);
        }
    }

    /// Law 3: at-least-once cursors under any mix of arrivals and turn outcomes.
    #[test]
    fn cursors_are_at_least_once(
        ops in proptest::collection::vec(prop_oneof![
            (1u32..80).prop_map(Some),
            Just(None),
        ], 1..80),
        outcomes in proptest::collection::vec(outcome(), 80),
    ) {
        let scope = scope_of(0, None);
        let roster = Roster::new().with_member(agent(0), ParticipationMode::Active, LanePolicy::PerChannel);
        let limits = TurnLimits {
            delta: DeltaLimits { max_messages: 3, max_chars: 100 },
            ..big_limits()
        };
        let mut router = TurnRouter::new(limits).unwrap();
        let none = ListenVerdicts::new();
        let mut log: Vec<MessageMeta> = Vec::new();
        let mut running: Option<(LaneKey, BTreeSet<MessageId>)> = None;
        let mut acknowledged: BTreeSet<MessageId> = BTreeSet::new();
        let mut finished = 0usize;

        let covered = |slice: &opensecond_agent_turn::DeltaSlice, log: &[MessageMeta]| -> BTreeSet<MessageId> {
            let mut ids: BTreeSet<MessageId> = slice.messages.iter().copied().collect();
            if let Some(e) = slice.elided {
                ids.extend(log.iter().map(|m| m.id).filter(|id| *id >= e.first && *id <= e.last));
            }
            ids
        };

        for op in ops {
            let before = router.cursors().get(&scope.scope, &agent(0));
            if let Some(chars) = op {
                let id = MessageId::new(log.len() as u64 + 1);
                log.push(MessageMeta::person(id, person(), chars));
                let routing = router.route(&TurnRequest { scope: &scope, roster: &roster, log: &log, trigger: id, verdicts: &none }).unwrap();
                match routing.for_agent(&agent(0)).unwrap() {
                    Decision::Start { lane, slice, .. } => {
                        prop_assert!(running.is_none());
                        running = Some((lane.clone(), covered(slice, &log)));
                    }
                    Decision::Queue { .. } => prop_assert!(running.is_some()),
                    Decision::Skip { reason, .. } => prop_assert!(false, "unexpected skip {reason:?}"),
                }
                prop_assert_eq!(router.cursors().get(&scope.scope, &agent(0)), before);
            } else {
                let Some((lane, ids)) = running.take() else { continue };
                let how = outcomes[finished % outcomes.len()];
                finished += 1;
                let done = router.finish_turn(&lane, how).unwrap();
                let after = router.cursors().get(&scope.scope, &agent(0));
                prop_assert!(after >= before);
                // Only a reply or NO_REPLY means the agent read its slice.
                if matches!(how, TurnOutcome::Replied | TurnOutcome::NoReply) {
                    prop_assert_eq!(after, Some(done.turn.through));
                    acknowledged.extend(ids);
                } else {
                    prop_assert_eq!(after, before);
                }
                for pending in done.pending {
                    let r = router.resume(&TurnRequest { scope: &scope, roster: &roster, log: &log, trigger: pending.trigger, verdicts: &none }, &agent(0)).unwrap();
                    let Some(Decision::Start { lane, slice, .. }) = r.for_agent(&agent(0)) else {
                        panic!("a pending trigger must resume on the idle lane");
                    };
                    // The follow-up turn covers every message that arrived meanwhile.
                    prop_assert_eq!(slice.through, log.last().unwrap().id);
                    running = Some((lane.clone(), covered(slice, &log)));
                }
            }
            // Every message at or below the cursor was in a finished turn's slice or elision.
            if let Some(cursor) = router.cursors().get(&scope.scope, &agent(0)) {
                for m in log.iter().filter(|m| m.id <= cursor) {
                    prop_assert!(acknowledged.contains(&m.id), "message {} skipped", m.id);
                }
            }
        }
    }

    /// Law 4: single flight per lane, and pending triggers resume.
    #[test]
    fn lanes_are_single_flight(
        slots in proptest::collection::vec((mode(), policy()), AGENTS),
        ops in proptest::collection::vec((0u8..2, proptest::collection::btree_set(0..AGENTS, 0..3), 0usize..8, outcome()), 1..60),
    ) {
        let channels = [scope_of(0, None), ScopeContext::channel(space(), scope_id("random"), Visibility::Public)];
        let roster = slots.iter().enumerate().fold(Roster::new(), |r, (i, &(m, p))| r.with_member(agent(i), m, p));
        let verdicts: ListenVerdicts = (0..AGENTS).map(|i| (agent(i), ListenVerdict::Respond)).collect();
        let mut router = TurnRouter::new(big_limits()).unwrap();
        let mut logs: BTreeMap<ScopeId, Vec<MessageMeta>> = BTreeMap::new();
        let mut in_flight: BTreeMap<LaneKey, usize> = BTreeMap::new();
        for (next_id, (which, mentions, pick, how)) in (1u64..).zip(ops) {
            let scope = &channels[usize::from(which)];
            let log = logs.entry(scope.scope.clone()).or_default();
            log.push(message(next_id, Author::Person(person()), &mentions, 0, 10));
            let trigger = MessageId::new(next_id);
            let routing = router.route(&TurnRequest { scope, roster: &roster, log, trigger, verdicts: &verdicts }).unwrap();
            for decision in &routing.decisions {
                match decision {
                    Decision::Start { lane, .. } => *in_flight.entry(lane.clone()).or_default() += 1,
                    Decision::Queue { lane, .. } => prop_assert!(router.lanes().is_busy(lane)),
                    Decision::Skip { .. } => {}
                }
            }
            for (lane, &n) in &in_flight {
                prop_assert!(n <= 1, "lane {lane} runs {n} turns");
                prop_assert_eq!(n == 1, router.lanes().is_busy(lane));
            }

            // Finish one busy lane, then resume what waited behind it.
            let busy: Vec<LaneKey> = in_flight.iter().filter(|(_, n)| **n == 1).map(|(l, _)| l.clone()).collect();
            if busy.is_empty() { continue; }
            let lane = busy[pick % busy.len()].clone();
            let done = router.finish_turn(&lane, how).unwrap();
            in_flight.insert(lane.clone(), 0);
            for (i, pending) in done.pending.iter().enumerate() {
                let scope = channels.iter().find(|c| c.scope == pending.scope).unwrap();
                let log = &logs[&pending.scope];
                let r = router.resume(&TurnRequest { scope, roster: &roster, log, trigger: pending.trigger, verdicts: &verdicts }, lane.agent()).unwrap();
                let decision = r.for_agent(lane.agent()).unwrap();
                match decision {
                    Decision::Start { lane: l, .. } => {
                        prop_assert_eq!(l, &lane);
                        *in_flight.entry(l.clone()).or_default() += 1;
                    }
                    // A later Scope's mark waits behind the turn the first one just started.
                    Decision::Queue { .. } => prop_assert!(i > 0),
                    Decision::Skip { reason, .. } => prop_assert_eq!(*reason, SkipReason::AlreadySeen),
                }
            }
            for (lane, &n) in &in_flight {
                prop_assert!(n <= 1);
                prop_assert_eq!(n == 1, router.lanes().is_busy(lane));
            }
        }
    }

    /// Law 5: agents that keep mentioning each other stop within the budget and the hop limit.
    #[test]
    fn agent_loops_terminate(
        slots in proptest::collection::vec(mode(), AGENTS),
        first in proptest::collection::btree_set(0..AGENTS, 1..AGENTS),
        fan_out in proptest::collection::vec(proptest::collection::btree_set(0..AGENTS, 1..AGENTS), AGENTS),
        max_hops in 1u32..6,
        max_turns in 1u32..12,
    ) {
        let scope = scope_of(0, None);
        let roster = slots.iter().enumerate().fold(Roster::new(), |r, (i, &m)| r.with_member(agent(i), m, LanePolicy::PerChannel));
        let limits = TurnLimits { max_agent_hops: max_hops, max_agent_turns_per_trigger: max_turns, ..TurnLimits::default() };
        let mut router = TurnRouter::new(limits).unwrap();
        let none = ListenVerdicts::new();
        let mut log = vec![message(1, Author::Person(person()), &first, 0, 10)];
        let mut queue = vec![MessageId::new(1)];
        let mut starts = 0u32;
        let mut steps = 0;

        while let Some(trigger) = queue.pop() {
            steps += 1;
            prop_assert!(steps < 1_000, "routing did not terminate");
            let meta = log.iter().find(|m| m.id == trigger).unwrap().clone();
            let routing = router.route(&TurnRequest { scope: &scope, roster: &roster, log: &log, trigger, verdicts: &none }).unwrap();
            for decision in routing.decisions {
                let Decision::Start { lane, agent: who, slice, .. } = decision else { continue };
                starts += 1;
                prop_assert!(!matches!(meta.author, Author::Agent(_)) || meta.hop < max_hops);
                router.finish_turn(&lane, TurnOutcome::Replied).unwrap();
                let index: usize = who.as_str()[1..].parse().unwrap();
                let id = log.last().unwrap().id.get() + 1;
                let reply = message(id, Author::Agent(who), &fan_out[index], slice.reply_hop(), 10);
                prop_assert!(reply.hop <= max_hops);
                log.push(reply);
                queue.push(MessageId::new(id));
            }
        }
        prop_assert!(starts <= max_turns);
        prop_assert!(router.lanes().busy().next().is_none());
    }

    /// Law 6: the same requests give the same state, and the state survives serde.
    #[test]
    fn routing_is_deterministic_and_serializable(
        slots in proptest::collection::vec((mode(), policy()), AGENTS),
        arrivals in proptest::collection::vec(proptest::collection::btree_set(0..AGENTS, 0..2), 1..20),
        finish_every in 1usize..4,
    ) {
        let scope = scope_of(0, None);
        let roster = slots.iter().enumerate().fold(Roster::new(), |r, (i, &(m, p))| r.with_member(agent(i), m, p));
        let none = ListenVerdicts::new();
        let run = || {
            let mut router = TurnRouter::default();
            let mut log = Vec::new();
            let mut out = Vec::new();
            for (i, mentions) in arrivals.iter().enumerate() {
                let id = i as u64 + 1;
                log.push(message(id, Author::Person(person()), mentions, 0, 25));
                let r = router.route(&TurnRequest { scope: &scope, roster: &roster, log: &log, trigger: MessageId::new(id), verdicts: &none }).unwrap();
                if i % finish_every == 0 {
                    for d in r.started() {
                        if let Decision::Start { lane, .. } = d {
                            router.finish_turn(lane, TurnOutcome::Replied).unwrap();
                        }
                    }
                }
                out.push(r);
            }
            (router, out)
        };
        let (a, out_a) = run();
        let (b, out_b) = run();
        prop_assert_eq!(&a, &b);
        prop_assert_eq!(&out_a, &out_b);
        let json = serde_json::to_string(&a).unwrap();
        prop_assert_eq!(serde_json::from_str::<TurnRouter>(&json).unwrap(), a);
        let json = serde_json::to_string(&out_a).unwrap();
        prop_assert_eq!(serde_json::from_str::<Vec<opensecond_agent_turn::Routing>>(&json).unwrap(), out_a);
    }
}
