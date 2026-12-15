# Concepts

Formal model, userset rewrite algebra, cycle termination, causal `Zookie` consistency, share-link invariants, literature grounding, and explicit limits of `opensecond-rebac`.

## 1. Theoretical Foundations

`opensecond-rebac` implements the core authorization model of **Google Zanzibar** (Pang et al., USENIX ATC 2019) combined with classic distributed consistency and least-privilege principles:

1. **Relationship-Based Access Control via Tuple Graphs** (Pang et al. 2019, Section 2.1). Every direct authorization fact is an immutable-grammar relation tuple `object#relation@subject`, where `object` is `<type>:<id>` and `subject` is either a direct entity (`<type>:<id>`), a nested userset indirection (`<type>:<id>#<relation>`), or a typed wildcard (`<type>:*`). Storing relationships as an edge-labeled graph decouples structural hierarchy (`parent`, `member`) from flat capability tables.
2. **Declarative Userset Rewrite Algebra** (Pang et al. 2019, Section 2.2). Rather than duplicating derived permissions across objects, [`SchemaRegistry`](../src/schema.rs) defines each relation declaratively using [`RewriteExpr`](../src/schema.rs):
   - `This`: direct tuples stored on `(object, relation)`.
   - `ComputedUserset(r')`: delegates to relation `r'` on the same `object`.
   - `TupleToUserset { tupleset, computed }`: dereferences every direct `ObjectRef` tuple under `(object, tupleset)` and evaluates `computed` on each target object.
   - `Union(B_1, ..., B_k)`, `Intersection(B_1, ..., B_k)`, and `Exclusion { base, subtract }`: monotonic set combinators plus explicit subtraction.
3. **Causal Consistency and the New-Enemy Problem** (Lamport 1978; Pang et al. 2019, Section 2.3 & 3.2). Suppose Alice removes Bob from `folder:secret#viewer` at logical revision $z_{\text{kick}}$, then Charlie updates a document inside `folder:secret` storing $z_{\text{doc}} \ge z_{\text{kick}}$. If a subsequent access check for Bob runs against a lagging read replica at $z_{\text{rep}} < z_{\text{kick}}$, Bob would falsely read post-revocation data—the **New-Enemy anomaly**. Attaching monotonic [`Zookie`](../src/id.rs) tokens (`u64`) to resources and enforcing `snapshot.revision() >= min_zookie` rejects stale snapshots fail-closed (`CheckError::StaleSnapshot`).
4. **Least Privilege and Attenuated Capabilities** (Saltzer & Schroeder 1975). [`ShareGrant`](../src/share.rs) replaces unbounded ambient sharing with finite-lifetime (`[issued_at, expires_at)`), use-capped (`max_uses`), object- and relation-scoped, revocable bearer grants verified against constant-time SHA-256 digests (`subtle::ConstantTimeEq`).

## 2. Formal Set Semantics

Given a validated schema $\mathcal{S}$ and snapshot $\Sigma$, let $\llbracket \mathcal{E} \rrbracket_{\Sigma}(o, r)$ denote the set of direct [`SubjectRef`](../src/id.rs) principals belonging to relation $r$ on object $o$:

- $\llbracket \mathsf{This} \rrbracket_{\Sigma}(o, r) = \{ u \mid (o, r, u) \in \Sigma \} \cup \{ t{:}id \mid (o, r, t{:}\ast) \in \Sigma \} \cup \bigcup_{(o, r, o'\#r') \in \Sigma} \llbracket \mathsf{rel}(o', r') \rrbracket_{\Sigma}(o', r')$
- $\llbracket \mathsf{ComputedUserset}(r') \rrbracket_{\Sigma}(o, r) = \llbracket \mathsf{rel}(o, r') \rrbracket_{\Sigma}(o, r')$
- $\llbracket \mathsf{TupleToUserset}(ts, c) \rrbracket_{\Sigma}(o, r) = \bigcup_{(o, ts, o') \in \Sigma,\; c \in \mathcal{S}(o'.ty)} \llbracket \mathsf{rel}(o', c) \rrbracket_{\Sigma}(o', c)$
- $\llbracket \mathsf{Union}(B_1, \dots, B_k) \rrbracket_{\Sigma}(o, r) = \bigcup_{i=1}^k \llbracket B_i \rrbracket_{\Sigma}(o, r)$
- $\llbracket \mathsf{Intersection}(B_1, \dots, B_k) \rrbracket_{\Sigma}(o, r) = \bigcap_{i=1}^k \llbracket B_i \rrbracket_{\Sigma}(o, r)$
- $\llbracket \mathsf{Exclusion}(B, S) \rrbracket_{\Sigma}(o, r) = \llbracket B \rrbracket_{\Sigma}(o, r) \setminus \llbracket S \rrbracket_{\Sigma}(o, r)$

## 3. Core Invariants and Theorems

**Theorem 1 (Exclusion Dominance).** For any relation defined as $\mathsf{Exclusion}(\text{base}, \text{subtract})$, if $\text{subtract}$ evaluates to allowed for subject $s$ on object $o$, then $\mathsf{Exclusion}(\text{base}, \text{subtract})$ returns `allowed = false` and `witness = None`.

*Proof.* In [`eval_exclusion`](../src/eval.rs), after obtaining any witness for `base`, [`Evaluator`](../src/eval.rs) evaluates `subtract`. If `subtract` errors (e.g., budget exceeded), evaluation propagates `Err` fail-closed; if `subtract` returns `Some(_)`, `eval_exclusion` unconditionally returns `(None, _)`. $\blacksquare$

**Theorem 2 (Bounded Cycle Termination).** For every finite snapshot $\Sigma$ and valid [`EvalConfig`](../src/eval.rs) `(max_depth, max_nodes)`, `check`, `expand`, and `list_objects` terminate in at most `max_nodes` node visits and recursion depth `max_depth`.

*Proof.* Every `eval_relation` / `expand_relation` entry checks membership in the active call-stack set `active: BTreeSet<(ObjectRef, RelationName)>` (breaking cycles immediately without recursing), then checks `next_depth <= max_depth` and `nodes_visited <= max_nodes` before expanding children. Since `max_nodes` strictly increments on every non-cycle call, total calls cannot exceed `max_nodes`. Moreover, results that observed a cycle (`hit_cycle == true`) are never written to `memo`, preventing cycle-pruned negatives from poisoning non-cyclic evaluation paths. $\blacksquare$

**Theorem 3 (New-Enemy Snapshot Monotonicity).** Let $z_k$ be the [`Zookie`](../src/id.rs) returned by any mutating [`TupleStore::write`](../src/store.rs) or [`TupleStore::remove_all_for_object`](../src/store.rs). Every `check`, `expand`, and `list_objects` query supplied `Some(min_zookie)` with `snapshot.revision() < min_zookie` fails with `CheckError::StaleSnapshot`.

*Proof.* Each public entry point on [`Evaluator`](../src/eval.rs) calls `ensure_fresh(snapshot, min_zookie)` before reading any tuple or relation rule, enforcing `snapshot.revision().satisfies(min_zookie)` (`actual >= required`). Every effective write in [`TupleStore`](../src/store.rs) advances `revision` strictly by `+1` (`Zookie::next`), while no-op writes leave both the tuple set and `revision` invariant. $\blacksquare$

**Theorem 4 (Proof Witness Soundness).** Whenever `Evaluator::check` returns `Ok(CheckOutcome { allowed: true, witness: Some(w), .. })`, every tuple in `w.referenced_tuples()` (and `w.leaf_tuples()`) exists in `snapshot`.

*Proof.* [`ProofWitness`](../src/eval.rs) constructs `DirectTuple` and `WildcardTuple` solely from tuples yielded by `snapshot.subjects_for(object, relation)`, and `UsersetMembership` / `TupleToUserset` `via_tuple` edges solely from `snapshot.subjects_for` results. Therefore every edge and leaf recorded in `w` was witnessed in `snapshot` at `evaluated_at`. $\blacksquare$

**Theorem 5 (`list_objects` Equivalence).** On any snapshot $\Sigma$ satisfying `min_zookie`, `Evaluator::list_objects(&snap, &subj, &rel, &ty, min_zookie)` yields the exact sorted set of objects $o \in \Sigma$ of type `ty` for which `Evaluator::check(&snap, &subj, &rel, &o, min_zookie)` returns `allowed == true`.

**Theorem 6 (Share-Link Use Linearity and Revocation).** For any [`ShareGrant`](../src/share.rs), successful [`redeem_share`](../src/share.rs) calls never exceed `max_uses`, every failed validation (`InvalidToken`, `Revoked`, `Expired`, `ClockRegression`, `UsesExhausted`) leaves both [`TupleStore`](../src/store.rs) and `uses_consumed` unchanged, and `redeem_share` scans the full [`ShareLedger`](../src/share.rs) via constant-time byte equality (`subtle::ConstantTimeEq`).

## 4. Canonical Framing and Constant-Time Hygiene

- [`TupleKey`](../src/id.rs) and [`ProofWitness`](../src/eval.rs) use domain-tagged (`bayt-rebac-tuple-v1`, `bayt-rebac-witness-v1`), length-prefixed big-endian encodings (`u64_be(len) || bytes`), making encodings injective across arbitrary tuple identifiers.
- [`ContentDigest`](../src/id.rs) implements equality via `subtle::ConstantTimeEq` and enforces strict 64-character lowercase hexadecimal parsing.
- Identifier alphabets forbid `:`, `#`, `@`, `*`, and `..` inside [`ObjectId`](../src/id.rs) so `<object>#<relation>@<subject>` string round-trips are 100% unambiguous.

## 5. Where It Stops Holding

- **Cross-replica causal propagation is the host's responsibility.** `opensecond-rebac` enforces `snapshot.revision() >= min_zookie` locally, but cannot prevent the New-Enemy anomaly if the host drops `Zookie` tokens between mutations and reads, resets `Zookie` counters across restarts, or fails to attach `object_zookie` to protected payloads.
- **Snapshot isolation across queries.** Each `check`, `expand`, or `list_objects` call assumes `SnapshotView` presents a consistent point-in-time view during the call. Mutating an underlying database concurrently mid-traversal without MVCC/read-snapshot isolation can observe torn edges.
- **`list_objects` is linear in stored objects of `object_type`.** The pure core scans `snapshot.objects_of_type(object_type)` and runs `check` per object without inverted secondary indexes or precomputed Leopard bitsets (Pang et al. 2019, Section 3.4). Large deployments with millions of objects should pair `opensecond-rebac` with a host-side candidate index.
- **Unstratified cyclic exclusions.** Acyclic exclusions (`can_view = viewer - blocked`) have unique standard set-difference semantics. Writing schemas where a relation subtracts *through itself* (cyclic negation such as `A = B - A`) has no well-founded unique model; [`Evaluator`](../src/eval.rs) breaks cycles as `None` (not in set) within `EvalConfig` bounds rather than rejecting indirect cycles at schema validation time.
- **Share-link bearer entropy and retroactive revocation.** [`ShareLedger`](../src/share.rs) assumes hosts generate high-entropy bearer tokens (at least 128 random bits) outside the crate. Moreover, revoking a [`ShareGrant`](../src/share.rs) prevents *future* redemptions, while previously redeemed `TupleKey` grants must be explicitly deleted from [`TupleStore`](../src/store.rs) if retroactive access removal is desired.
- **Monotonic host clock (`now: u64`).** Because `opensecond-rebac` performs zero clock I/O, host clocks that jump backward below `expires_at` can re-accept an expired share link until time advances again.

## References

- Pang, R., Caceres, R., Burrows, M., Chen, Z., Dave, P., Germer, N., Gubernatis, A., Guidi, T., Hammell, S., Hand, J., et al. (2019). *Zanzibar: Google's Consistent, Global Authorization System*. USENIX ATC '19, 33–46.
- Lamport, L. (1978). *Time, Clocks, and the Ordering of Events in a Distributed System*. Communications of the ACM, 21(7), 558–565.
- Saltzer, J. H., & Schroeder, M. D. (1975). *The Protection of Information in Computer Systems*. Proceedings of the IEEE, 63(9), 1278–1308.
- Lampson, B. W. (1974). *Protection*. ACM SIGOPS Operating Systems Review, 8(1), 18–24.
