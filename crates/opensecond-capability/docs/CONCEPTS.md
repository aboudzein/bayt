# Concepts

Formal model, security invariants, proofs, literature grounding, and explicit boundaries of `opensecond-capability`.

## 1. Theoretical Foundations

`opensecond-capability` synthesizes three classical models of secure computation into one zero-I/O Rust core:

1. **Object-Capability (OCAP) Authority** (Dennis & Van Horn 1966; Lampson 1971; Hardy 1988; Miller 2006). Authority is never ambient or derived from a caller's mere identity on an access control list; executing an effect requires holding an unforgeable [`CapabilityGrant`](../src/grant.rs) (or an explicit [`PolicyTable`](../src/fixed_core.rs) rule for autonomous local work) bound to the exact subject, window, scope, and use count. Eliminating ambient authority closes the *confused deputy* problem (Hardy 1988) when an assistant or sub-agent acts on untrusted inputs: a broad job grant covers only its declared `ScopeId` and permitted non-fixed classes, never unrelated scopes or fixed-core operations. Delegation via `CapabilityGrant::attenuate` is strictly monotonic: a derived grant can only narrow authority, time bounds, scope, and invocation count.
2. **Reference Monitor** (Anderson 1972). [`ReferenceMonitor`](../src/monitor.rs) mediates every proposed [`EffectRequest`](../src/effect.rs) with three properties:
   - *Complete mediation*: every request is validated, content-classified, revocation-checked, budget-checked, and matched against grants/policy before execution (`evaluate`), and committed atomically (`commit_authorized_effect`).
   - *Tamper-resistance*: fixed-core rules reject loosening at both construction and `serde` deserialization time; grant digests and payload digests use injective framing and constant-time equality (`subtle`).
   - *Verifiability*: pure, deterministic, zero-I/O functions accept explicit timestamps (`now: u64`) so every invariant can be exhaustively checked by golden test vectors and `proptest` laws in memory.
3. **Algebraic Effects and Handlers** (Plotkin & Pretnar 2009). Rather than performing blocking I/O or embedding Slack/UI callbacks inside core policy logic, [`ReferenceMonitor::evaluate`](../src/monitor.rs) separates *deciding authorization* from *handling elevation* by returning an algebraic effect: `Decision::Allow(Authorization)`, `Decision::Deny(DenyReason)`, or `Decision::Elevate(ElevationRequest)`. An external runtime handles `Elevate` asynchronously, drives [`ElevationLifecycle`](../src/monitor.rs) through explicit state transitions, registers the resulting single-use grant, and re-evaluates cleanly without breaking purity.

## 2. Authority Lattice and the Non-Bypassable Fixed Core

Authorities form a partial order:

$$\text{Owner} \succ \text{Issuer}(p) \succ \text{Autonomous},$$

where `Issuer(a)` satisfies `Issuer(b)` if and only if `a == b`.

Four effect classes constitute the **fixed core**:
- `EffectClass::Payment`
- `EffectClass::Credential`
- `EffectClass::SecretAccess`
- `EffectClass::AccountSecurity`

**Fixed-Core Invariants.**

1. **Policy floor:** `PolicyTable::set_rule` and `PolicyTable::from_rules` reject assigning any fixed-core class to `Authority::Issuer(_)` or `Authority::Autonomous`, and `PolicyTable::Deserialize` re-runs `validate()`. Defense-in-depth in `PolicyTable::effective_authority` always returns `Authority::Owner` for fixed-core classes and owner-locked principals. Tightening is always allowed: `PolicyTable::set_deny` (or a scoped rule set to `PolicyAction::Deny`) makes a class never allowed, fixed-core classes included. `ReferenceMonitor::evaluate` resolves a `Deny` before it looks at any grant and returns `Decision::Deny(DenyReason::Never(_))`, and `commit_authorized_effect` refuses with `CapabilityError::PolicyDenied`, so no grant, elevation, or forged authorization bypasses it. Scoped rules (`PolicyScope` keyed by `ResourceId`, `ActionGroup`, and optionally `EffectClass`) set per-connection defaults for non-fixed-core actions: the most specific match wins, equally specific matches combine to the stricter requirement, a `Deny` at any level wins outright, and fixed-core classes and owner-locked principals still need the owner.
2. **Grant floor:** `ScopeConstraint::JobScope` and `ScopeConstraint::Standing` reject fixed-core classes at construction, validation, and deserialization. In `CapabilityGrant::covers_request`, a fixed-core request is authorized *only* by an unattenuated (`parent_grant_id == None`), `Owner`-issued, `UseLimit::SingleUse`, `ScopeConstraint::ExactPayload(digest)` grant matching the exact canonical SHA-256 digest.
3. **Deterministic upward raising:** `raise_effect` inspects structured `MoneyAmount` (raising any non-fixed class to `Payment`) and outward-text-inspectable classes (`ExternalCreate`, `ExternalSend`, `PublicPublish`, `Custom(_)`). Before tokenizing, invisible Unicode characters (`display::is_invisible`) are stripped so `"p\u{200B}assword"` cannot evade classification. Local and code-lifecycle classes (`Read`, `LocalCompute`, `WorkspaceWrite`, `CodePush`, `CodeMerge`, `Deploy`) are never raised on prose alone, avoiding false positives when source code or commit summaries mention security terms.

## 3. Injective Canonical Framing and Exact-Payload Binding

Let $\langle m \rangle_8$ denote the 8-byte big-endian encoding of $m \in [0, 2^{64})$, $\mathrm{put}(x) = \langle |x| \rangle_8 \,\|\, x$, and $T_{\text{req}} = \texttt{"bayt-capability-payload-v1"}$. For an [`EffectRequest`](../src/effect.rs), `canonical_bytes()` encodes:

$$E(r) = \mathrm{put}(T_{\text{req}}) \,\|\, \mathrm{put}(\text{actor}) \,\|\, \mathrm{put}(\text{declared}) \,\|\, \mathrm{put}(\text{effective}) \,\|\, \mathrm{put}(\text{target}) \,\|\, \mathrm{put}(\text{summary}) \,\|\, O(\text{text}) \,\|\, O(\text{scope}) \,\|\, M(\text{money}) \,\|\, F(\text{attachments}),$$

where optional values encode presence as `0x00` or `0x01 || payload`, `money` appends `u64_be(minor_units) || put(currency)`, and `attachments` sorts entries by `(sha256, name, size)` before prefixing the attachment count $\langle k \rangle_8$ and each `sha256 (32 B) || size (8 B) || put(name)`.

When a request carries a policy-selection `resource` or `action_group`, $E(r)$ is followed by the trailer `0x01 || O(resource) || O(action_group)`; with neither present nothing is appended, so older requests keep their exact bytes and digests. Because the base encoding is prefix-free (a decoder knows where it ends), appending the trailer cannot make two different requests collide, and an approval bound to one connection or action group never matches another.

**Theorem (Injectivity modulo attachment order).** Two validated requests $r_1, r_2$ yield $E(r_1) = E(r_2)$ if and only if every field is identical and their multisets of attachments coincide.

**Proof.** Starting from offset 0, every element of $E(r)$ is either fixed-width (`1`, `8`, or `32` bytes) or prefixed by its exact byte length $\langle |x| \rangle_8$. By structural induction over the field sequence, a decoder recovers each field offset uniquely from the length prefix and presence tag at the current cursor until reaching the sorted attachment sequence. Therefore $E(r_1) = E(r_2)$ implies field-by-field equality and equal sorted attachment tuples. Under collision resistance of SHA-256, any 1-byte modification in any field (including distinguishing `text: None` from `Some("")`, or swapping prefixes between `target` and `summary`) yields a distinct `PayloadDigest`. $\blacksquare$

Digest comparisons in `PayloadDigest::PartialEq` use `subtle::ConstantTimeEq` so external approval tokens cannot leak timing side channels.

## 4. Honest Display Escaping

Approval spoofing attacks exploit zero-width characters (`U+200B`, `U+FEFF`), Trojan Source bidirectional overrides/isolates (`U+202E`, `U+2066..U+2069`), tag characters (`U+E0020..U+E007F`), or control codes (`\r`, `\x1B`) to render one target or text visually while committing to different underlying bytes.

`CanonicalDisplay::from_request` renders every field and sorted attachment name through `escape_invisible_counted`, expanding every Unicode 16 General Category `Cf` format codepoint, `U+2028..U+2029`, `U+007F`, `C1` control, and non-`\n`/`\t` `C0` control into `[U+XXXX]`, while committing `payload_digest` to the *unmodified* canonical bytes. Thus the approver sees every hidden character explicitly while the execution check enforces exact byte-for-byte equality.

## 5. Monotonic Attenuation and Exact Glob Containment

`CapabilityGrant::attenuate` enforces monotonicity across all six dimensions:
1. Distinct child `GrantId`.
2. Subject equality (`child.subject == parent.subject`).
3. Issuer privilege non-widening (`parent.issuer.satisfies(&child.issuer)`).
4. Time-window containment (`parent.issued_at <= child.issued_at < child.expires_at <= parent.expires_at`).
5. Scope subset (`ScopeConstraint::is_narrower_or_equal`).
6. Remaining-use ceiling (`child.max_uses <= parent.remaining(parent.uses_consumed)`).

For `Standing` wildcard patterns (`*` matching any run of zero or more characters, case-insensitively), `target_pattern_is_narrower(parent, child)` collapses consecutive `*` atoms into canonical `GlobAtom::{Char, Star}` sequences and solves the two-dimensional containment dynamic program `dp[c][p]` deciding whether every string accepted by `child[c..]` is accepted by `parent[p..]`. Because `*` in `child` can expand to arbitrary characters outside any literal constraint, `GlobAtom::Star` in `child` is contained only when aligned with `GlobAtom::Star` in `parent`.

Narrowing a broad `JobScope` or `Standing` grant down to an `ExactPayload` grant requires the concrete `EffectRequest` via `CapabilityGrant::attenuate_to_request`, preventing an unverified digest from bypassing `JobScope` or fixed-core constraints.

## 6. Revocation Dominance, Lineage Consumption, and Spend Caps

- **Revocation dominance.** `RevocationSet` tracks revoked `GrantId`, `ScopeId`, `PrincipalId`, and a monotonic `issued_before` epoch cutoff. A matching revocation blocks evaluation (`PrincipalRevoked` and `ScopeRevoked` return `Decision::Deny`) and blocks `commit_use` along the entire registered `parent_grant_id` lineage chain (`AncestorRevoked`).
- **Lineage consumption.** `ReferenceMonitor::commit_use` verifies every ancestor along `parent_grant_id` is active, unrevoked, cycle-free, and unexhausted before incrementing `uses_consumed` across the entire chain atomically. Bounded parents cannot be amplified by spawning many attenuated `SingleUse` children.
- **Fail-closed spend caps.** `BudgetLedger` requires an explicit `BudgetCap` in the exact request currency for a principal to spend; missing caps return `NoCapConfigured`. `BudgetCap` is checked before grant lookup, so an over-cap payment is denied even if an `ExactPayload` owner grant exists.

## 7. Where It Stops Holding

- **Host enforcement and confused tools.** `opensecond-capability` judges only the `EffectRequest` constructed by the runtime. If the host lets a tool ignore `Authorization` or execute different bytes than those hashed into `payload_digest`, the reference monitor cannot prevent the mismatch.
- **Content-classifier completeness.** `raise_effect` closes known English keyword patterns, currency markers, and invisible-Unicode obfuscation, but cannot deterministically recognize arbitrary non-English phrasing, images inside attachments, or encrypted/encoded payloads. Untrusted external channels should keep `PolicyTable` rules gated by human/issuer authority rather than `Autonomous`.
- **Clock monotonicity and persistence.** `now: u64` is caller-supplied; rolling a clock backward re-opens expired `[issued_at, expires_at)` windows. Likewise, failing to persist committed `uses_consumed`, `RevocationSet`, or `BudgetLedger` across process restarts allows grant replay or budget reset.
- **Out-of-band authentication.** `ElevationLifecycle::grant` assumes the caller has cryptographically authenticated the `decider: Authority` (for example via `opensecond-runtime-identity` signatures, signed links, or authenticated chat sessions) before feeding the decision into the FSM.
- **No independent audit.** This crate has not yet undergone an independent third-party security audit.

## References

- Dennis, J. B., & Van Horn, E. C. (1966). *Programming Semantics for Multiprogrammed Computations*. Communications of the ACM, 9(3), 143–155.
- Lampson, B. W. (1971). *Protection*. Proceedings of the 5th Princeton Symposium on Information Sciences and Systems, 437–443.
- Anderson, J. P. (1972). *Computer Security Technology Planning Study* (ESD-TR-73-51). U.S. Air Force Electronic Systems Division.
- Hardy, N. (1988). *The Confused Deputy (or why capabilities might have been invented)*. ACM SIGOPS Operating Systems Review, 22(4), 36–38.
- Miller, M. S. (2006). *Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control*. PhD thesis, Johns Hopkins University.
- Plotkin, G., & Pretnar, M. (2009). *Handlers of Algebraic Effects*. Programming Languages and Systems (ESOP 2009), LNCS 5502, 80–94.
