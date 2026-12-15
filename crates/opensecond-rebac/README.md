# `opensecond-rebac`

**Zero-I/O Zanzibar-style Relationship-Based Access Control (`ReBAC`).** Typed relationship tuples, declarative userset rewrite algebra, cycle-safe proof witnesses, monotonic `Zookie` New-Enemy protection, full `expand` trees, reverse `list_objects` discovery, and attenuated revocable share links.

## Input -> what happens -> output

Modern collaborative workspaces, multi-tenant chat rooms, and agent environments combine hierarchical inheritance, nested group memberships, explicit blocklists, and short-lived invite links. Storing flat ACL rows or evaluating stale read replicas breaks down on recursive sharing, silently bypasses negative exclusions, and causes the classic **New-Enemy anomaly** where a newly revoked user still reads content written after their removal.

- **Input.** A validated [`SchemaRegistry`](src/schema.rs) of [`NamespaceSchema`](src/schema.rs) rewrite rules, a [`SnapshotView`](src/store.rs) (such as the in-memory [`TupleStore`](src/store.rs)), an optional causal [`Zookie`](src/id.rs) freshness floor (`min_zookie`), and for invite links a [`ShareLedger`](src/share.rs) checked at caller-supplied timestamp `now: u64`.
- **What happens.** [`Evaluator`](src/eval.rs) first enforces `snapshot.revision() >= min_zookie` (rejecting stale snapshots fail-closed with `CheckError::StaleSnapshot`), then evaluates `This`, `ComputedUserset`, `TupleToUserset`, `Union`, `Intersection`, and `Exclusion` (`base - subtract`) under strict depth/node budgets and cycle-safe memoization. Meanwhile [`redeem_share`](src/share.rs) scans [`ShareLedger`](src/share.rs) in constant time (`subtle::ConstantTimeEq`), checks expiry, revocation, and remaining uses, writes one attenuated direct tuple, and advances the store `Zookie`.
- **Output.** Either typed errors (`CheckError`, `ShareError`, `SchemaError`, `IdError`) or deterministic [`CheckOutcome`](src/eval.rs) results carrying an inspectable canonical [`ProofWitness`](src/eval.rs), an expanded [`UsersetTree`](src/eval.rs), sorted [`ObjectRef`](src/id.rs) lists, or a [`ShareRedemption`](src/share.rs).

## Use it

```rust
use opensecond_rebac::{
    EvalConfig, Evaluator, NamespaceSchema, ObjectRef, RelationName, RewriteExpr,
    SchemaRegistry, ShareGrant, ShareGrantSpec, ShareLedger, ShareTokenId, SubjectRef,
    TupleKey, TupleStore, TypeName, hash_share_token, redeem_share,
};

let t_user = TypeName::new("user")?;
let t_folder = TypeName::new("folder")?;
let t_doc = TypeName::new("document")?;
let r_parent = RelationName::new("parent")?;
let r_viewer = RelationName::new("viewer")?;
let r_blocked = RelationName::new("blocked")?;
let r_can_view = RelationName::new("can_view")?;

let schema = SchemaRegistry::new()
    .with_namespace(NamespaceSchema::new(t_user))?
    .with_namespace(
        NamespaceSchema::new(t_folder).with_relation(r_viewer.clone(), RewriteExpr::this())?,
    )?
    .with_namespace(
        NamespaceSchema::new(t_doc.clone())
            .with_relation(r_parent.clone(), RewriteExpr::this())?
            .with_relation(r_blocked.clone(), RewriteExpr::this())?
            .with_relation(
                r_viewer.clone(),
                RewriteExpr::union([
                    RewriteExpr::this(),
                    RewriteExpr::tuple_to_userset(r_parent, r_viewer),
                ]),
            )?
            .with_relation(
                r_can_view.clone(),
                RewriteExpr::exclusion(
                    RewriteExpr::computed(RelationName::new("viewer")?),
                    RewriteExpr::computed(r_blocked),
                ),
            )?,
    )?;

let mut store = TupleStore::new();
let z1 = store.write(
    [
        TupleKey::parse("folder:design#viewer@user:alice")?,
        TupleKey::parse("document:spec#parent@folder:design")?,
    ],
    [],
)?;

let eval = Evaluator::new(&schema, EvalConfig::default())?;
let alice = SubjectRef::direct("user", "alice")?;
let spec = ObjectRef::parse("document:spec")?;
let out = eval.check(&store, &alice, &r_can_view, &spec, Some(z1))?;
assert!(out.allowed);
assert!(out.witness.is_some());

let mut ledger = ShareLedger::new();
ledger.insert(ShareGrant::new(ShareGrantSpec {
    id: ShareTokenId::new("invite-1")?,
    token_digest: hash_share_token(b"opaque-share-secret"),
    object: spec.clone(),
    granted_relation: RelationName::new("viewer")?,
    issuer: ObjectRef::parse("user:alice")?,
    issued_at: 1_000,
    expires_at: 2_000,
    max_uses: 1,
})?)?;
let redemption = redeem_share(
    &mut ledger,
    &mut store,
    &hash_share_token(b"opaque-share-secret"),
    ObjectRef::parse("user:bob")?,
    1_200,
)?;
assert_eq!(
    eval.list_objects(&store, &SubjectRef::direct("user", "bob")?, &r_can_view, &t_doc, Some(redemption.zookie))?,
    vec![spec]
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed errors (`IdError`, `SchemaError`, `CheckError`, `ShareError`, `RebacError`) |
| 2 | [`src/id.rs`](src/id.rs) | Validated identifiers (`TypeName`, `RelationName`, `ObjectId`, `ObjectRef`, `SubjectRef`, `TupleKey`, `ShareTokenId`), monotonic `Zookie`, and constant-time `ContentDigest` |
| 3 | [`src/schema.rs`](src/schema.rs) | Declarative `RewriteExpr` algebra, `NamespaceSchema`, and validated `SchemaRegistry` |
| 4 | [`src/store.rs`](src/store.rs) | Read-only `SnapshotView` trait and deterministic in-memory `TupleStore` |
| 5 | [`src/eval.rs`](src/eval.rs) | Bounded cycle-safe `Evaluator` (`check`, `expand`, `list_objects`) and `ProofWitness` |
| 6 | [`src/share.rs`](src/share.rs) | Attenuated expiring `ShareGrant`, `ShareLedger`, `redeem_share`, `revoke_share`, and `revoke_object_shares` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the formal model, proofs, Zanzibar citations, and where the guarantees stop holding, [`docs/ADR-0001-zanzibar-rebac.md`](docs/ADR-0001-zanzibar-rebac.md) for architectural decisions, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-rebac --example walkthrough`.

## What it doesn't do

- **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers pass `now: u64` explicitly, generate opaque share tokens outside the crate, and persist `TupleStore` and `ShareLedger` atomically.
- **No database storage engine or replication protocol.** Hosts implement `SnapshotView` or replicate serialized snapshots alongside monotonic `Zookie` causality tokens.
- **No application-specific schema assumptions.** All object namespaces and relation names are caller-defined.
