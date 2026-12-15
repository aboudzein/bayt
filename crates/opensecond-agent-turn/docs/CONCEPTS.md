# Concepts

The formal model, the invariants with their proofs, the literature they come from, and where they stop holding in `opensecond-agent-turn`.

## 1. Theoretical Foundations

`opensecond-agent-turn` combines five well-known results into one deterministic routing function:

1. **Addressing in group conversation.** Human group chat settles who should speak with explicit addressing (`@name`) and turn-taking norms (Sacks, Schegloff and Jefferson 1974: the current speaker may select the next one). The router makes that explicit: a mention *selects* the next speakers and silences everyone else (rule 2), and an agent may only hand the floor on by selecting someone (rule 1).
2. **At-least-once delivery with acknowledgement after processing.** Message queues that acknowledge only after the consumer finished (Kafka's commit-after-process, AMQP's manual `ack`) never lose a message to a crash; they may repeat one. The read cursor is that acknowledgement: it moves to the trigger only when the turn ended with a reply or `NO_REPLY` (Section 3.2).
3. **Coalescing single-flight execution.** Go's `singleflight`, and the "dirty bit" in interrupt-driven I/O, collapse many requests that arrive while one is in progress into one follow-up. A lane runs at most one turn and keeps one pending mark per Scope; the follow-up reads everything since the moved cursor, so no backlog is replayed one message at a time (Section 3.3).
4. **Time-to-live counters for loop freedom.** IP's TTL (RFC 791) and hop limits in routing protocols bound the length of any forwarding chain without global coordination. Every message carries `hop`; an agent's reply has `hop + 1`; nothing at the limit wakes anyone (Section 3.4).
5. **Audience containment as information flow.** Denning's lattice model (1976) says information may flow from a source to a reader only when the reader's audience is contained in the source's. A session shared across Scopes is an information channel, so `per_agent` lanes are allowed only across Scopes with the *same* audience: the public Channels of one Space (Section 3.5).

## 2. The Model

A **Scope** $S$ has an id, a Space, a kind ($\mathsf{Channel}(v)$ with $v \in \{\mathsf{public}, \mathsf{private}\}$, $\mathsf{Thread}(p)$ or $\mathsf{Task}(o)$) and a flag $g_S$ for guests. Its **roster** $R_S$ maps member agents to a mode $m \in \{\mathsf{active}, \mathsf{listen}, \mathsf{mention}\}$ and a lane policy, and holds a set $G_S$ of thread guests ($G_S = \emptyset$ for a Channel).

A **message** $x$ has an id $\mathrm{id}(x)$ (strictly increasing in its Scope), an author $\mathrm{au}(x) \in \mathsf{Person} \cup \mathsf{Agent} \cup \{\mathsf{Event}\}$, a set of mentioned agents $M(x)$, a hop $h(x)$ with $h(x) = 0 \iff \mathrm{au}(x) \notin \mathsf{Agent}$, and a length $\ell(x)$.

For agent $a$ and message $x$, the **addressing** $\alpha(a, x) \in \{\mathsf{Answer}, \mathsf{Quiet}, \mathsf{Invite}\}$ is the first matching rule:

| # | Condition | Result |
| --- | --- | --- |
| 5 | $\mathrm{au}(x) = a$ | $\mathsf{Quiet}$ |
| 1 | $\mathrm{au}(x) \in \mathsf{Agent}$ and $a \notin M(x)$ | $\mathsf{Quiet}$ |
| 2 | $M(x) \ne \emptyset$, $a \notin M(x)$ | $\mathsf{Quiet}$ |
| 2 | $a \in M(x)$, $a \in R_S \cup G_S$ | $\mathsf{Answer}$ |
| 3 | $a \in M(x)$, $a \notin R_S \cup G_S$ | $\mathsf{Invite}$ (Channel: ask; Thread or Task: a person's mention makes a guest who answers, any other author only asks) |
| 4 | $M(x) = \emptyset$ | $\mathsf{Answer}$ iff $m = \mathsf{active}$, or $m = \mathsf{listen}$ and the verdict is $\mathsf{respond}$, or $m = \mathsf{mention}$ and $a$ owns the Task |

Rule 5 is listed first because "an agent never wakes itself" has no exceptions; checking it after rule 2 would let an agent that mentions itself wake itself.

The router's **state** is a triple $(C, L, B)$: cursors $C(S, a) \in \mathsf{MessageId} \cup \{\bot\}$, a lane table $L$ mapping busy lanes to a running turn and pending marks, and per-Scope budgets $B(S) = (\mathrm{origin}, \mathrm{started})$.

## 3. Invariants and Proofs

### 3.1 Precedence is total and exact

**Theorem 1.** For every agent $a$ and message $x$, exactly one row of the table applies, and when $M(x) \ne \emptyset$ the set of answering agents is $M(x) \cap (R_S \cup G_S \cup \mathrm{guests}(x)) \setminus \{\mathrm{au}(x)\}$, where $\mathrm{guests}(x)$ are the outsiders a person's mention lets into a Thread or Task.

*Proof.* [`address`](../src/precedence.rs) is a chain of early returns that mirrors the rows in order, and its final `match` over the three modes is exhaustive, so exactly one result is produced. With $M(x) \ne \emptyset$, every non-mentioned agent returns at rule 5, 1 or 2 with $\mathsf{Quiet}$, and every mentioned agent other than the author returns $\mathsf{Answer}$ (a member, a guest, or a newly invited guest) or $\mathsf{Invite}$ without a turn. $\blacksquare$

The property test `precedence_rules_decide_who_answers` checks this against an independent re-implementation of the table on random rosters, authors, mentions and verdicts, and checks that the router starts exactly the answering agents.

### 3.2 Cursors are monotone and at-least-once

**Theorem 2 (monotone).** $C(S, a)$ never decreases.

*Proof.* The only writer is [`CursorBook::advance`](../src/cursor.rs), which returns early when the stored id is at least the new one. $\blacksquare$

**Theorem 3 (at-least-once).** If $C(S, a) = c$, then every message $y$ in $S$ with $\mathrm{id}(y) \le c$ not written by $a$ was either in the `messages` of, or inside the `elided` range of, a turn of $a$ that ended with $\mathsf{Replied}$ or $\mathsf{NoReply}$ (apart from messages the caller explicitly marked seen with `mark_seen`).

*Proof.* By induction on cursor moves. Initially $C = \bot$. A move happens only in `finish_turn` with an advancing outcome, for a turn whose slice was built from the cursor $c_0$ at its start through its trigger $t$; the cursor becomes $\max(c_1, t)$, where $c_1 \ge c_0$ is its value just before. [`slice_at`](../src/slice.rs) partitions every message $y$ with $c_0 < \mathrm{id}(y) \le t$ and $\mathrm{au}(y) \ne a$ into the kept suffix and the elided prefix, so this turn covers $(c_0, t] \supseteq (c_1, t]$, and the induction hypothesis covers everything up to $c_1$. A $\mathsf{Failed}$ or $\mathsf{Interrupted}$ turn moves nothing, so its messages fall into the next slice. The argument does not need turns of one agent in one Scope to be serial, which matters when a Thread gains a guest and moves from its parent's lane to its own while a turn is still running. $\blacksquare$

Skipped messages are not lost either: a `mention` agent that was not mentioned, or a `listen` agent whose verdict was quiet, keeps its cursor, so the next slice it gets starts before those messages.

### 3.3 Single flight and no lost wake-ups

**Theorem 4.** At every moment, each lane has at most one running turn.

*Proof.* [`LaneTable::admit`](../src/lane.rs) inserts a running turn only when the lane has no entry; otherwise it only updates a pending mark. [`LaneTable::finish`](../src/lane.rs) removes the entry. A `Start` decision is returned only when `admit` reported `Started`. $\blacksquare$

**Theorem 5.** If a trigger $t$ in Scope $S$ was queued on lane $\lambda$, then when the running turn ends, `finish_turn` returns a pending trigger $t' \ge t$ for $S$, and resuming it on the now idle lane starts a turn whose slice ends at $t'$ unless the cursor already covers $t'$.

*Proof.* `admit` keeps $\max$ of the old and new mark per Scope, and `finish` returns every mark. The lane has no entry after `finish`, so the first `resume` that answers is admitted as `Started`. $\blacksquare$

Keeping a mark *per Scope* matters for `per_agent` lanes, which serve several Channels: a single global mark would let a trigger in one Channel overwrite the other's, and that Channel would wait for its next message.

### 3.4 Agent loops terminate

**Theorem 6.** From one hop-0 message, at most $\mathrm{MAX\_AGENT\_TURNS\_PER\_TRIGGER}$ turns start in its Scope, and no agent's message with $h \ge \mathrm{MAX\_AGENT\_HOPS}$ wakes an agent. Hence every chain of agent replies is finite and has at most $\mathrm{MAX\_AGENT\_HOPS}$ agent links after the person's message.

*Proof.* [`HopGuard::check`](../src/guard.rs) refuses an agent trigger with $h \ge$ the hop limit, and refuses any trigger once `started` reached the budget. Every `Start` increments `started`; only a newer hop-0 message resets it, and agents cannot produce hop-0 messages (`hop_is_consistent`). A reply's hop is its trigger's hop plus one, so hops strictly increase along a chain. $\blacksquare$

The hop limit alone is not enough: with $n$ agents that each mention all the others, the number of turns at hop $k$ grows like $(n-1)^k$. The budget caps that fan-out. The property test `agent_loops_terminate` runs random rosters where every reply mentions a random set of agents and checks both bounds and termination.

### 3.5 Lanes never widen an audience

**Theorem 7.** A `per_agent` lane is returned only for a public Channel without guests; a Task always gets its own `task` lane; and a Thread shares its parent Channel's lane only when it has no guests, counting a guest invited by the message being routed.

*Proof.* By cases in [`resolve_lane`](../src/lane.rs) and [`per_agent_refusal`](../src/lane.rs). The router evaluates the precedence rules for every candidate first and, if any outcome is $\mathsf{Answer}(\mathsf{InvitedAsGuest})$, resolves every lane for that message with $g_S = \mathsf{true}$. $\blacksquare$

A `per_agent` request in a Channel that later turns private or gains a guest falls back to `per_channel` at once, without changing the roster: the decision is made per message, never stored.

## 4. Delta Slice Bounds

For a cursor $c$, trigger $t$ and limits $(N, K)$, let $U = (u_1, \dots, u_n)$ be the unread messages $c < \mathrm{id}(u_i) \le t$ not written by the reader, oldest first, with $u_n = t$. The slice is the longest suffix $(u_{n-k+1}, \dots, u_n)$ with $k \le N$ and $\sum \ell \le K$, and at least $k = 1$. The elision covers $(u_1, \dots, u_{n-k})$.

The suffix is contiguous on purpose: skipping one long message to fit older short ones would show the agent a conversation with a hole in it. The trigger is always included, even alone above $K$, because a turn without its trigger has nothing to answer.

## 5. Where It Stops Holding

- **The log must be complete between the cursor and the trigger.** The elision count is computed from the `log` the caller passes. If it starts after the cursor, older unread messages are neither shown nor counted.
- **State must survive with the cursors.** At-least-once holds only if the caller persists the [`CursorBook`](../src/cursor.rs) together with the record that a turn ended. A caller that stores a reply but crashes before `finish_turn` will show that slice again.
- **A lane left busy stays busy.** After a crash, the caller must end every turn that was running with `Interrupted`, or those lanes never start again.
- **The budget is per Scope, not per conversation tree.** An agent that replies in a Thread starts a chain in that Thread's budget, not its parent's. Cross-Scope mentions are not routed by this crate at all.
- **The verdict is trusted.** A `listen` agent answers whenever the caller says `respond`.
- **No fairness across lanes.** Different agents run in parallel; the crate does not limit how many lanes are busy at once.

## 6. References

- H. Sacks, E. A. Schegloff, G. Jefferson. *A Simplest Systematics for the Organization of Turn-Taking for Conversation.* Language 50(4), 1974.
- D. E. Denning. *A Lattice Model of Secure Information Flow.* Communications of the ACM 19(5), 1976.
- J. Postel. *Internet Protocol.* RFC 791, 1981 (Time to Live).
- J. Kreps, N. Narkhede, J. Rao. *Kafka: a Distributed Messaging System for Log Processing.* NetDB, 2011 (consumer offsets, commit after processing).
- The Go Authors. `golang.org/x/sync/singleflight` (duplicate call suppression).
