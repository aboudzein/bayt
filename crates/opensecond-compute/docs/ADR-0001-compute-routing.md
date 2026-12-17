# ADR-0001: Pure Space-scoped compute routing, hysteresis scoring, swarm gating, and cross-engine handoff

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Compute selection, fallback ranking, and multi-agent fan-out break down when split across per-channel overrides, single-family pools, hard utilization cutoffs, and runner-local defaults. Moving those rules into one zero-I/O library keeps server policy testable before any runner or database migration lands.

## Decisions

### 1. Unified `ActorKind` + explicit `SpaceComputeGrant` filtering

Both persistent Team Leads (`TeamLead { agent_id }`) and stateless Task Workers (`TaskWorker { profile, task_id }`) resolve through [`select_compute`](../src/router.rs). Every tier in a [`ComputePolicy`](../src/types.rs) must match an explicit `(space_id, device, instance_id)` tuple in `grants` before scoring; missing grants fail closed with `NoPermittedTargetsInSpace`.

*Instead of per-channel pickers or implicit default providers:* channels hold no model state, and each Space owns explicit compute entitlements.

### 2. Five-state hysteresis instead of a binary percentage cutoff

[`advance_health_state`](../src/hysteresis.rs) separates `Draining` entry (`85%` 5h / `90%` 7d) from exit (`70%` 5h / `80%` 7d), caps hard utilization at `95%`, applies exponential cooldown backoff (`15m -> 30m -> 60m`) on `QuotaHit`, and gates post-cooldown recovery behind a single-session warmup probe (`Recovering`).

*Instead of re-ranking on a single 90% cutoff:* active sessions retain `+12.0` `sticky_bonus` to protect prompt prefix caches while noisy utilization near the edge stops thrashing across accounts.

### 3. Three-way quota-aware `SwarmMode` gating

[`decide_swarm_mode`](../src/swarm.rs) inspects task demand, primary headroom, healthy pool breadth, and concurrency slots to emit `Single`, `NativeSwarm`, or `MacroDag`, scaling token budgets with headroom and setting `requires_owner_approval` past owner caps.

*Instead of a binary parallel toggle:* low-headroom pools degrade cleanly to `Single` or spread heterogeneous work across healthy providers via `MacroDag`.

### 4. First-user-turn `HandoffDirective` instead of shared transcript assumptions

When failover crosses incompatible `continuation_family` drivers, [`build_handoff_directive`](../src/handoff.rs) scrubs credentials, preserves the git worktree path/branch and plan checklist, trims within `MAX_HANDOFF_CHARS` (`12_000`), and targets the new session's first user turn.

*Instead of injecting state into system prompts or assuming compatible resume files:* system prefixes stay static and cacheable while git edits continue on the same worktree under a bumped fencing token.

## What this costs

- The server coordinator must hydrate `SpaceComputeGrant` tuples, track `AccountHealthState` transitions, advance fencing tokens, and emit `ComputeDirective` messages cleanly.
- Cross-engine failover starts a cold provider process and pays one `[Handoff]` user turn instead of resuming an in-family transcript.
