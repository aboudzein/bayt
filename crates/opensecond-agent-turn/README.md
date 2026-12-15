# `opensecond-agent-turn`

**Zero-I/O multi-agent turn routing.** When a message lands in a conversation several agents share, this crate decides who answers, on which session lane, with which slice of unread messages, and when the agents must stop talking to each other: participation modes (`active`, `listen`, `mention`), five ordered mention precedence rules, thread-guest invitations, per-`(scope, agent)` read cursors with at-least-once delivery, bounded unread delta slices, `per_channel` / `per_agent` / `task` lanes, single-flight queuing per lane, and a hop-limit loop guard.

## Input -> what happens -> output

Put two assistants in one channel and the obvious designs break. One session per room means two agents cannot share the room. Waking every agent on every message makes them answer each other forever. Marking messages read when a turn *starts* loses them when the turn crashes. Queuing every message for a busy agent replays a backlog one message at a time. And a session shared across rooms leaks a private room's text into a public one.

- **Input.** The Scope ([`ScopeContext`](src/scope.rs): a public or private Channel, a Thread or a Task, and whether it has guests), its [`Roster`](src/roster.rs) of agents with a [`ParticipationMode`](src/roster.rs) and a [`LanePolicy`](src/roster.rs) each, the message log as [`MessageMeta`](src/message.rs) (author, agent mentions, hop, length), and the caller's [`ListenVerdict`](src/message.rs)s for `listen` agents.
- **What happens.** [`address`](src/precedence.rs) applies the five precedence rules per agent. [`TurnRouter`](src/router.rs) then checks the agent's [cursor](src/cursor.rs), the [loop guard](src/guard.rs) (`MAX_AGENT_HOPS` = 3, `MAX_AGENT_TURNS_PER_TRIGGER` = 8), and [resolves its lane](src/lane.rs). An idle lane starts a turn with a [delta slice](src/slice.rs) (`MAX_DELTA_MESSAGES` = 40, `MAX_DELTA_CHARS` = 12 000, newest kept, an elision line for the rest); a busy lane takes one pending mark.
- **Output.** One [`Decision`](src/router.rs) per agent (`Start { lane, agent, slice }`, `Queue { lane }`, or `Skip { agent, reason }`), the [`Invitation`](src/router.rs)s for mentioned outsiders, and whether to show `Agents paused here: reply to go on`. [`TurnRouter::finish_turn`](src/router.rs) moves the cursor only for a reply or `NO_REPLY` and hands back the pending triggers.

## Use it

```rust
use opensecond_agent_turn::{
    AgentId, Decision, LanePolicy, ListenVerdict, ListenVerdicts, MessageId, MessageMeta,
    ParticipationMode, PersonId, Roster, ScopeContext, ScopeId, SkipReason, SpaceId,
    TurnOutcome, TurnRequest, TurnRouter, Visibility,
};

let (assistant, critic) = (AgentId::new("assistant")?, AgentId::new("critic")?);
let scope = ScopeContext::channel(SpaceId::new("team")?, ScopeId::new("launch")?, Visibility::Public);
let roster = Roster::new()
    .with_member(assistant.clone(), ParticipationMode::Active, LanePolicy::PerChannel)
    .with_member(critic.clone(), ParticipationMode::Listen, LanePolicy::PerAgent);
let dana = PersonId::new("dana")?;
let verdicts = ListenVerdicts::from([(critic.clone(), ListenVerdict::Respond)]);
let mut router = TurnRouter::default();

// #1 starts both agents, each on its own lane.
let mut log = vec![MessageMeta::person(MessageId::new(1), dana.clone(), 36)];
let first = router.route(&TurnRequest {
    scope: &scope, roster: &roster, log: &log, trigger: MessageId::new(1), verdicts: &verdicts,
})?;
assert_eq!(first.started().count(), 2);
let Some(Decision::Start { lane, .. }) = first.for_agent(&assistant).cloned() else {
    unreachable!("an active agent answers a person");
};

// #2 arrives while the assistant is still busy: its lane keeps one pending mark.
log.push(MessageMeta::person(MessageId::new(2), dana, 12));
let second = router.route(&TurnRequest {
    scope: &scope, roster: &roster, log: &log, trigger: MessageId::new(2), verdicts: &verdicts,
})?;
assert!(matches!(second.for_agent(&assistant), Some(Decision::Queue { .. })));

// The turn ends; the cursor moves to #1 and the pending trigger resumes with a slice of [#2].
let done = router.finish_turn(&lane, TurnOutcome::Replied)?;
let next = router.resume(
    &TurnRequest { scope: &scope, roster: &roster, log: &log, trigger: done.pending[0].trigger, verdicts: &verdicts },
    &assistant,
)?;
let Some(Decision::Start { slice, .. }) = next.for_agent(&assistant) else {
    unreachable!("the lane is idle again");
};
assert_eq!(slice.messages, [MessageId::new(2)]);

// An agent's message wakes nobody it does not mention.
log.push(MessageMeta::agent(MessageId::new(3), critic.clone(), slice.reply_hop(), 20));
let third = router.route(&TurnRequest {
    scope: &scope, roster: &roster, log: &log, trigger: MessageId::new(3), verdicts: &verdicts,
})?;
assert!(matches!(
    third.for_agent(&assistant),
    Some(Decision::Skip { reason: SkipReason::Quiet(_), .. })
));
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed errors for ids, limits, roster edits, malformed requests and lanes |
| 2 | [`src/id.rs`](src/id.rs) | Validated `AgentId`, `PersonId`, `ScopeId`, `SpaceId` and the ordered `MessageId` |
| 3 | [`src/scope.rs`](src/scope.rs) | `ScopeContext`, `ScopeKind` (Channel, Thread, Task), `Visibility`, `ThreadParent` |
| 4 | [`src/roster.rs`](src/roster.rs) | `Roster` of members and thread guests, `ParticipationMode`, `LanePolicy` |
| 5 | [`src/message.rs`](src/message.rs) | `MessageMeta` (author, mentions, hop, length) and `ListenVerdict` |
| 6 | [`src/precedence.rs`](src/precedence.rs) | The five mention precedence rules as the pure function `address` |
| 7 | [`src/cursor.rs`](src/cursor.rs) | `CursorBook` and `TurnOutcome`: monotone, at-least-once read cursors |
| 8 | [`src/slice.rs`](src/slice.rs) | `DeltaSlice`, `build_delta_slice` and the `Elision` line |
| 9 | [`src/lane.rs`](src/lane.rs) | `LaneKey`, `resolve_lane`, `per_agent_refusal` and the single-flight `LaneTable` |
| 10 | [`src/guard.rs`](src/guard.rs) | `HopGuard`: the hop limit, the per-trigger turn budget and the pause line |
| 11 | [`src/router.rs`](src/router.rs) | `TurnRouter`: `route`, `resume` and `finish_turn` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the formal model, the invariants with their proofs, and where they stop holding, [`docs/ADR-0001-turn-routing.md`](docs/ADR-0001-turn-routing.md) for the design decisions and their costs, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-agent-turn --example walkthrough`.

## What it doesn't do

- **Zero I/O, zero clock, zero global state.** The caller loads the roster and the log, persists the router (it round-trips through serde), and runs the turns.
- **No relevance model.** `listen` mode reads the verdict the caller computed; a missing verdict counts as quiet.
- **No access control.** Who may see a Scope, and writing a thread guest's access, belong to a relationship check such as [`opensecond-rebac`](../opensecond-rebac). The router only applies the consequences: a guest narrows the lane, and only a person's mention lets a guest in.
- **No rate ceiling or wake rule.** Hourly ceilings and a server's own wake rules run before the router is asked.
