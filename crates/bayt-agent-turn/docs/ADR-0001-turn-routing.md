# ADR-0001: Pure turn routing with ordered precedence, after-the-fact cursors, single-flight lanes and a two-part loop guard

- **Status:** Accepted
- **Date:** 2026-12-15
- **Context:** A conversation that several agents share needs one answer, per message, to four questions: which agents answer, what each one reads, which model session each one runs in, and when agents talking to agents must stop. Answering them inside a chat server mixes routing rules with database reads, model calls and timers, and the rules become impossible to test on their own.

## Decisions

### 1. One pure function over plain data, state passed in and out

[`TurnRouter`](../src/router.rs) takes a [`TurnRequest`](../src/router.rs) (the Scope, the roster, the log, the trigger and the `listen` verdicts) and returns one [`Decision`](../src/router.rs) per agent. Its state (cursors, busy lanes, budgets) is plain data that round-trips through serde.

*Instead of a service that reads the roster and calls the relevance model itself:* the router stays deterministic and can be checked with property tests over thousands of random conversations. The caller owns every side effect, including the relevance verdict, which is the expensive part.

### 2. Precedence as an ordered rule list, with "never wake yourself" checked first

[`address`](../src/precedence.rs) applies five rules in a fixed order and the first match decides. A mention selects exactly the mentioned agents; an agent's message wakes only agents it mentions; an outsider is invited, never woken silently.

*Instead of scoring agents or letting each mode decide independently:* an ordered list can be read and argued about, and the outcome for any message is explainable as "rule $n$ matched". The self-wake rule is checked before the mention rules, because applying the list literally in its written order would let an agent that mentions itself wake itself.

### 3. Only a person's mention lets a guest in

In a Thread or Task, a person mentioning an outsider makes it a thread guest that answers at once, and the guest's presence narrows the lane for every agent on that same message. An agent's or an event's mention of an outsider only produces an [`Invitation`](../src/router.rs) that asks the person.

*Instead of letting any mention invite:* agents pulling other agents into a Thread would widen who can read it without a person deciding. Reacting to the guest on the same message (not the next one) keeps a guest's first answer from running on the parent Channel's shared session.

### 4. Cursors move after the turn, never before

[`CursorBook`](../src/cursor.rs) moves `last_seen_msg_id` to the trigger only when a turn ends with `Replied` or `NoReply`. A failed or interrupted turn leaves it alone.

*Instead of moving the cursor when the turn starts:* a crash would silently drop the slice. The cost is that a crash after the reply was stored but before the cursor moved shows the agent the same messages again. Its session already holds the reply it posted, so it can answer `NO_REPLY`.

### 5. A lane keeps one pending mark per Scope, not a queue

[`LaneTable`](../src/lane.rs) runs one turn per lane. Triggers that arrive meanwhile set the lane's pending mark for their Scope to the newest trigger. When the turn ends, one follow-up turn per Scope reads everything since the moved cursor.

*Instead of a queue of every message:* the agent would answer a backlog one message at a time, each answer already out of date. *Instead of a single mark per lane:* a `per_agent` lane serves several Channels, and a newer trigger in one Channel would erase the other's.

### 6. The loop guard has two limits

[`HopGuard`](../src/guard.rs) refuses an agent's message at `hop >= MAX_AGENT_HOPS` (3) and refuses any turn once `MAX_AGENT_TURNS_PER_TRIGGER` (8) turns started in the Scope since the last hop-0 message. Either one shows `Agents paused here: reply to go on` once.

*Instead of the hop limit alone:* agents that each mention several others fan out exponentially within three hops. *Instead of the budget alone:* two agents could use the whole budget on one long exchange nobody asked for.

### 7. Lanes are resolved per message from the Scope, never stored

[`resolve_lane`](../src/lane.rs) computes the lane from the Scope's kind, visibility and guests and the agent's policy each time. Task work always gets an isolated `task` lane; `per_agent` is honoured only in a public Channel without guests and falls back to `per_channel` elsewhere.

*Instead of storing a lane per roster entry:* a Channel that turns private, or a Thread that gains a guest, would keep sharing a session with a wider audience until someone noticed.

## What this costs

- The caller must persist the router's state next to the messages and end interrupted turns after a restart.
- The router does not know about time, so "the agent has been busy for an hour" is the caller's problem.
- A `listen` agent costs the caller one relevance verdict per message.
- At-least-once delivery means agents must tolerate seeing a message twice.
