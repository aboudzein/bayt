# ADR-0001: Capability-based authority and algebraic elevation effects

- **Status:** Accepted
- **Date:** 2026-12-12
- **Context:** Tool-using agents mix low-risk local computations, job-scoped workspace edits, recurring external integrations, and high-consequence actions (payments, credentials, secrets, account security). Ad-hoc boolean approval checks scatter keyword heuristics, mutable spend counters, and interactive prompt plumbing across business logic, making authorization policies difficult to test deterministically and vulnerable to confused-deputy escalation or visual spoofing.

## Decisions

### 1. Capabilities + Reference Monitor over Ambient ACLs

Authorization centers on bounded [`CapabilityGrant`](../src/grant.rs) values mediated by [`ReferenceMonitor`](../src/monitor.rs), rather than role-based access lists alone.

*Instead of flat per-agent allowlists:* allowlists suffer from ambient authority—any sub-task running under an allowed agent can exercise permissions outside its scope. Scoping grants by `ExactPayload`, `JobScope`, or narrowed `Standing` patterns with `UseLimit` ceilings and monotonic `attenuate` containment enforces least privilege across sub-agents.

### 2. Algebraic Effects (`Decision::Elevate`) Instead of Blocking Callbacks

`ReferenceMonitor::evaluate` is completely pure and synchronous, returning `Decision::Allow`, `Decision::Deny`, or `Decision::Elevate(ElevationRequest)`.

*Instead of passing an `async fn ask_owner(...)` trait object into the monitor:* callbacks interleave policy evaluation with network/UI I/O, preventing deterministic replay, serialization across restarts, and property-based fuzzing. Representing elevation as an explicit data value (`ElevationRequest`) paired with the [`ElevationLifecycle`](../src/monitor.rs) FSM keeps the security kernel pure and lets hosts store or route approvals over any channel.

### 3. Non-Bypassable Fixed Core Enforced at Validation, Deserialization, and Evaluation

`Payment`, `Credential`, `SecretAccess`, and `AccountSecurity` always require `Authority::Owner` and single-use unattenuated `ExactPayload` grants. `PolicyTable` and `CapabilityGrant` enforce this in constructors, `validate()`, `Deserialize`, `covers_request()`, and `effective_authority()`.

*Instead of checking fixed-core rules only in UI or API handlers:* enforcing invariants inside the domain types guarantees that tampered JSON policies, broad job grants, attenuated sub-grants, and zero-width-obfuscated outward text cannot weaken owner control.

### 4. Exact-Payload SHA-256 Framing with Escaped Canonical Display

`EffectRequest::canonical_bytes` uses injective big-endian length-prefixed framing (`bayt-capability-payload-v1`) over raw bytes, while `CanonicalDisplay` escapes invisible Unicode format (`Cf`), bidi, and control characters into `[U+XXXX]` for human review.

*Instead of hashing a display-escaped string or raw JSON:* hashing raw JSON inherits field ordering and whitespace ambiguity, while hashing escaped display text would introduce collisions between literal `[U+202E]` text and actual `U+202E` bytes. Keeping raw injective canonical hashing separate from explicit `[U+XXXX]` rendering gives collision-free payload commitment alongside honest human display.

### 5. Deterministic Regex-Free Content Classifier (`raise_effect`)

Outward text classification uses explicit ASCII whole-word/phrase scanning and currency detection after stripping `Cf`/control codepoints, with zero `LazyLock` globals or regex dependencies.

*Instead of `regex` + `LazyLock`:* eliminating global state and regex compilation keeps the dependency graph minimal, guarantees deterministic zero-allocation-free startup behavior, and prevents silent regex backtracking edge cases while preserving exact whole-word precision.

### 6. Fail-Closed Spend Caps Evaluated Before Grant Matching

`BudgetLedger` checks require an explicit `BudgetCap` in matching currency, evaluate against UTC calendar periods (`PeriodKey`) before searching active grants, and fail closed with `NoCapConfigured` when absent.

*Instead of treating spend caps as optional soft limits checked after grants:* evaluating caps prior to grant matching ensures revocation and spend ceilings strictly dominate grants—an agent cannot bypass an exhausted monthly cap even with an unexpired grant.

## What this costs

- **Callers manage time, persistence, and authentication.** `opensecond-capability` requires explicit `now: u64` timestamps, external durable storage for `uses_consumed` / `BudgetLedger` / `RevocationSet`, and external authentication of decider signatures before invoking `ElevationLifecycle::grant`.
- **Upgrading broad grants to exact payloads requires the `EffectRequest`.** Because `PayloadDigest` is one-way, `CapabilityGrant::attenuate` forbids converting `JobScope` or `Standing` to `ExactPayload` blindly; callers must use `CapabilityGrant::attenuate_to_request` with the concrete request so containment and fixed-core constraints remain provable.
- **Lineage exhaustion requires parent registration.** `ReferenceMonitor::commit_use` decrements remaining uses across registered ancestors; if a caller inserts only an attenuated child grant without registering its parent in the same monitor, only the child's counter can be tracked there.
