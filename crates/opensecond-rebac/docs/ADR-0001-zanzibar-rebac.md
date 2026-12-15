# ADR-0001: Zero-I/O Zanzibar ReBAC with cycle-safe proof witnesses and causal Zookies

- **Status:** Accepted
- **Date:** 2026-12-13
- **Context:** Multi-tenant collaborative systems need expressive hierarchy inheritance (`org -> folder -> resource`), dynamic group usersets, negative blocklist exclusions, stale-read protection after revocations, and scoped expiring share links—all without embedding SQLite/Postgres drivers, global state, or application-specific role nouns inside the authorization core.

## Decisions

### 1. Domain-Agnostic Relationship Algebra (`RewriteExpr`) Over Hardcoded Roles

[`SchemaRegistry`](../src/schema.rs) lets callers declare arbitrary [`TypeName`](../src/id.rs) namespaces and [`RelationName`](../src/id.rs) rules using Zanzibar's six operators (`This`, `ComputedUserset`, `TupleToUserset`, `Union`, `Intersection`, `Exclusion`).

*Instead of hardcoding fixed `Space` / `Room` / `Admin` enums:* one crate serves completely different products (collaborative workspaces, room approvals, document folders) with zero schema forks, while keeping [`SchemaRegistry::validate`](../src/schema.rs) strictly structural.

### 2. Cycle-Safe Bounded Evaluation with Cycle-Free Memoization

[`Evaluator`](../src/eval.rs) tracks active `(object, relation)` pairs along the DFS stack to break cycles cleanly, enforces `EvalConfig { max_depth, max_nodes }` fail-closed, and caches `(object, relation)` results in `memo` **only when no cycle ancestor was encountered** (`!hit_cycle`).

*Instead of unmemoized exponential traversal or naive memoization of cycle-pruned negatives:* unmemoized traversal blows up on diamond DAGs, whereas caching a `None` caused by an active ancestor cycle can silently poison later non-cyclic evaluations of the same node. Gating `memo.insert` on `!hit_cycle` gives DAG sharing when acyclic while preserving soundness around cycles.

### 3. First-Class `ProofWitness` Instead of Bare Booleans

Every positive [`Evaluator::check`](../src/eval.rs) returns `Some(ProofWitness)` recording the exact tuple chain, wildcard expansion, or intersection bundle that justified access, along with an injective SHA-256 [`ProofWitness::digest`](../src/eval.rs).

*Instead of returning a bare `bool` (or ad-hoc debug strings):* explainable witnesses let audit logs, security reviews, and debugging tools inspect *which* group, parent hop, or share tuple granted access—and verify in property tests that every referenced tuple genuinely lives in the snapshot.

### 4. Explicit `Zookie` New-Enemy Guard Before Evaluation

[`TupleStore`](../src/store.rs) assigns a monotonic `u64` [`Zookie`](../src/id.rs) to every net state change, and `Evaluator` checks `snapshot.revision() >= min_zookie` up front on `check`, `expand`, and `list_objects`.

*Instead of reading whichever replica is fastest without causal watermarks:* enforcing `min_zookie` eliminates the New-Enemy anomaly across async replicas or cached views by failing closed (`CheckError::StaleSnapshot`) rather than guessing on stale permissions.

### 5. Constant-Time Attenuated Share Grants Separate From `TupleStore` Revocations

[`ShareLedger`](../src/share.rs) holds expiring, use-limited [`ShareGrant`](../src/share.rs) records keyed by [`ShareTokenId`](../src/id.rs) with domain-tagged SHA-256 token digests compared across the full ledger using `subtle::ConstantTimeEq`.

*Instead of writing unexpiring anonymous tuples directly or doing early-exit hash lookups:* separating bearer invitation state (`ShareLedger`) from relationship state (`TupleStore`) provides explicit expiry, use-budget enforcement, constant-time token verification, and single-call revocation (`revoke_object_shares`) without scanning raw user secrets.

## What this costs

- **Callers own persistence, transactions, and candidate indexing.** Hosts backed by SQLite or Postgres must implement [`SnapshotView`](../src/store.rs) (or hydrate [`TupleStore`](../src/store.rs)), persist `Zookie` watermarks alongside protected data, and add secondary indexes if `list_objects` must scale beyond linear scans over `objects_of_type`.
- **`ShareGrant` revocation stops future redemptions only.** Redeemed tuples live in [`TupleStore`](../src/store.rs) as regular direct tuples; callers wanting to revoke access from prior redeemers must remove those tuples separately (or add an exclusion rule).
- **Schema cycles in `TupleToUserset` / `ComputedUserset` are caught dynamically.** Direct `ComputedUserset` self-loops are rejected statically by `validate()`, while indirect cross-object cycles are broken deterministically at runtime up to `EvalConfig` budgets.
