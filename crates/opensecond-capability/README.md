# `opensecond-capability`

**Zero-I/O capability-based authority.** Unforgeable, monotonically attenuable grants, a non-bypassable fixed core, injective SHA-256 payload binding, invisible-Unicode display escaping, revocation sets, fail-closed period spend caps, and an algebraic-effect reference monitor.

## Input -> what happens -> output

An autonomous agent proposes side effects—reading local state, publishing a post, sending an external message, moving money, or accessing a credential—and a host needs deterministic, non-bypassable enforcement without baking wall clocks, databases, or prompt channels into its security core.

- **Input.** An explicit [`EffectRequest`](src/effect.rs) naming the acting [`PrincipalId`](src/principal.rs), declared [`EffectClass`](src/effect.rs), target, summary, optional outward text, optional [`ScopeId`](src/effect.rs), optional [`MoneyAmount`](src/effect.rs), and [`AttachmentDigest`](src/effect.rs) list, evaluated by a [`ReferenceMonitor`](src/monitor.rs) at timestamp `now: u64`.
- **What happens.** [`raise_effect`](src/fixed_core.rs) classifies structured money and outward message text (after stripping invisible Unicode characters) so sensitive actions always rise into the `Owner`-only fixed core, while leaving local and code-lifecycle actions (`Read`, `LocalCompute`, `WorkspaceWrite`, `CodePush`, `CodeMerge`, `Deploy`) untouched. The monitor checks revocations and fail-closed spend caps, searches valid monotonically bounded [`CapabilityGrant`](src/grant.rs) entries (preferring `ExactPayload`, then `JobScope`, then `Standing`), or checks [`PolicyTable`](src/fixed_core.rs) rules. Policy rules can also say *never* (`PolicyAction::Deny`, which only tightens and so is allowed on fixed-core classes too: "this agent can never pay") and can be scoped to a resource or connection and an action group (`connection:home-assistant` + `lights` allow, `lock_door` ask, `change_automations` never). A `Deny` anywhere wins over every grant and every more specific rule, and no scoped rule lowers a fixed-core class below `Owner`.
- **Output.** An algebraic-effect [`Decision`](src/monitor.rs): `Allow(Authorization)` ready for atomic commit via `commit_authorized_effect`, `Deny(DenyReason)` when invalidated by request errors, revocations, a never rule, or spend caps, or `Elevate(ElevationRequest)` carrying the canonical SHA-256 [`PayloadDigest`](src/effect.rs) and escaped [`CanonicalDisplay`](src/display.rs) for the [`ElevationLifecycle`](src/monitor.rs) state machine.

## Use it

```rust
use opensecond_capability::{
    Authority, BudgetCap, CurrencyCode, Decision, DEFAULT_GRANTED_TTL_SECS,
    DEFAULT_PENDING_TTL_SECS, EffectClass, EffectRequest, ElevationLifecycle, GrantId,
    MoneyAmount, PolicyTable, PrincipalId, ReferenceMonitor,
};

let mut policy = PolicyTable::new();
policy.set_rule(EffectClass::LocalCompute, Authority::Autonomous)?;

// Fixed-core classes reject any authority weaker than Owner.
assert!(policy.set_rule(EffectClass::Payment, Authority::Autonomous).is_err());

let mut monitor = ReferenceMonitor::new(policy)?;
let worker = PrincipalId::new("worker-01")?;
let usd = CurrencyCode::new("USD")?;
monitor.budget_mut().set_cap(worker.clone(), BudgetCap::new(10_000, usd.clone()));

let req = EffectRequest {
    actor: worker,
    declared_class: EffectClass::ExternalCreate,
    target: "vendor.example/checkout".to_owned(),
    summary: "Pay cloud invoice".to_owned(),
    text: None,
    scope_id: None,
    money: Some(MoneyAmount::new(2_500, usd)),
    attachments: Vec::new(),
    resource: None,
    action_group: None,
};

let now = 1_800_000_000_u64;
let elev = match monitor.evaluate(&req, now) {
    Decision::Elevate(elev) => elev,
    other => panic!("expected Elevate, got {other:?}"),
};
assert_eq!(elev.effective_class, EffectClass::Payment);
assert_eq!(elev.required_authority, Authority::Owner);

let mut life = ElevationLifecycle::new("elev-1", elev, now, DEFAULT_PENDING_TTL_SECS)?;
let grant = life.grant(
    Authority::Owner,
    GrantId::new("grant-pay-1")?,
    now + 5,
    DEFAULT_GRANTED_TTL_SECS,
)?;
monitor.add_grant(grant)?;

if let Decision::Allow(auth) = monitor.evaluate(&req, now + 10) {
    monitor.commit_authorized_effect(&req, &auth, now + 10)?;
    life.consume(&req.payload_digest(), now + 10)?;
}

// Replaying a single-use fixed-core grant requires fresh elevation.
assert!(matches!(monitor.evaluate(&req, now + 11), Decision::Elevate(_)));
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed errors for IDs, policies, attenuation, elevation, budgets, and monitor commits |
| 2 | [`src/principal.rs`](src/principal.rs) | Validated `PrincipalId` and ordered `Authority` tiers (`Owner`, `Issuer`, `Autonomous`) |
| 3 | [`src/effect.rs`](src/effect.rs) | `EffectClass`, constant-time `PayloadDigest`, `ScopeId`, `MoneyAmount`, `AttachmentDigest`, and canonical `EffectRequest` |
| 4 | [`src/fixed_core.rs`](src/fixed_core.rs) | Non-bypassable fixed core, deterministic `raise_effect` classifier, and `PolicyTable` |
| 5 | [`src/display.rs`](src/display.rs) | `escape_invisible` and `CanonicalDisplay` escaping invisible Unicode and controls as `[U+XXXX]` |
| 6 | [`src/grant.rs`](src/grant.rs) | `CapabilityGrant`, `ScopeConstraint`, `UseLimit`, exact glob containment, and monotonic `attenuate` |
| 7 | [`src/revocation.rs`](src/revocation.rs) | `RevocationSet` dominating grants by grant ID, ancestor, scope, principal, or epoch |
| 8 | [`src/budget.rs`](src/budget.rs) | `PeriodKey` (with UTC calendar math), `BudgetCap`, `check_budget`, and fail-closed `BudgetLedger` |
| 9 | [`src/monitor.rs`](src/monitor.rs) | Pure `ReferenceMonitor::evaluate`, algebraic `Decision`, `commit_use`, and `ElevationLifecycle` FSM |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the formal model, proofs, literature citations, and where the guarantees stop holding, [`docs/ADR-0001-capability-authority.md`](docs/ADR-0001-capability-authority.md) for architectural decisions, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-capability --example walkthrough`.

## What it doesn't do

- **Zero I/O, zero ambient clock, zero global state.** Callers pass `now: u64` explicitly and handle storage, transport, and interactive prompts outside the crate.
- **No cryptographic bearer signatures.** `PayloadDigest` and `CapabilityGrant::digest` produce deterministic canonical SHA-256 commitments; signing or authenticating external approval messages belongs to an identity or transport layer such as `opensecond-runtime-identity`.
- **No process or OS sandboxing.** `opensecond-capability` returns authorization decisions and updates in-memory consumption and budget ledgers; isolating tool execution remains the host runtime's responsibility.
