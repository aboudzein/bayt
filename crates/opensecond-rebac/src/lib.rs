//! # `opensecond-rebac`
//!
//! **Zero-I/O Zanzibar-style Relationship-Based Access Control (`ReBAC`)**: typed relation
//! tuples, declarative userset rewrite algebra, cycle-safe proof witnesses, causal [`Zookie`]
//! snapshot consistency preventing the New-Enemy problem, full tree expansion (`expand`),
//! reverse object discovery (`list_objects`), and attenuated revocable share links.
//!
//! Instead of scattering ad-hoc role checks or reading ambient wall clocks and database pools
//! inside authorization rules, `opensecond-rebac` evaluates declarative [`SchemaRegistry`] rewrites
//! deterministically against any [`SnapshotView`] at caller-supplied timestamp `now: u64`:
//!
//! ```
//! use opensecond_rebac::{
//!     EvalConfig, Evaluator, NamespaceSchema, ObjectRef, RelationName, RewriteExpr,
//!     SchemaRegistry, ShareGrant, ShareGrantSpec, ShareLedger, ShareTokenId, SubjectRef,
//!     TupleKey, TupleStore, TypeName, hash_share_token, redeem_share,
//! };
//!
//! let t_user = TypeName::new("user")?;
//! let t_folder = TypeName::new("folder")?;
//! let t_doc = TypeName::new("document")?;
//! let r_parent = RelationName::new("parent")?;
//! let r_viewer = RelationName::new("viewer")?;
//! let r_blocked = RelationName::new("blocked")?;
//! let r_can_view = RelationName::new("can_view")?;
//!
//! let schema = SchemaRegistry::new()
//!     .with_namespace(NamespaceSchema::new(t_user))?
//!     .with_namespace(
//!         NamespaceSchema::new(t_folder).with_relation(r_viewer.clone(), RewriteExpr::this())?,
//!     )?
//!     .with_namespace(
//!         NamespaceSchema::new(t_doc.clone())
//!             .with_relation(r_parent.clone(), RewriteExpr::this())?
//!             .with_relation(r_blocked.clone(), RewriteExpr::this())?
//!             .with_relation(
//!                 r_viewer.clone(),
//!                 RewriteExpr::union([
//!                     RewriteExpr::this(),
//!                     RewriteExpr::tuple_to_userset(r_parent, r_viewer),
//!                 ]),
//!             )?
//!             .with_relation(
//!                 r_can_view.clone(),
//!                 RewriteExpr::exclusion(
//!                     RewriteExpr::computed(RelationName::new("viewer")?),
//!                     RewriteExpr::computed(r_blocked),
//!                 ),
//!             )?,
//!     )?;
//!
//! let mut store = TupleStore::new();
//! let z1 = store.write(
//!     [
//!         TupleKey::parse("folder:design#viewer@user:alice")?,
//!         TupleKey::parse("document:spec#parent@folder:design")?,
//!     ],
//!     [],
//! )?;
//!
//! let eval = Evaluator::new(&schema, EvalConfig::default())?;
//! let alice = SubjectRef::direct("user", "alice")?;
//! let spec = ObjectRef::parse("document:spec")?;
//! let outcome = eval.check(&store, &alice, &r_can_view, &spec, Some(z1))?;
//! assert!(outcome.allowed);
//! assert!(outcome.witness.is_some());
//!
//! // Issue an attenuated single-use share link and redeem it for user:bob.
//! let mut ledger = ShareLedger::new();
//! ledger.insert(ShareGrant::new(ShareGrantSpec {
//!     id: ShareTokenId::new("share-1")?,
//!     token_digest: hash_share_token(b"opaque-invite-token"),
//!     object: spec.clone(),
//!     granted_relation: RelationName::new("viewer")?,
//!     issuer: ObjectRef::parse("user:alice")?,
//!     issued_at: 1_000,
//!     expires_at: 2_000,
//!     max_uses: 1,
//! })?)?;
//! let redemption = redeem_share(
//!     &mut ledger,
//!     &mut store,
//!     &hash_share_token(b"opaque-invite-token"),
//!     ObjectRef::parse("user:bob")?,
//!     1_100,
//! )?;
//! assert_eq!(
//!     eval.list_objects(&store, &SubjectRef::direct("user", "bob")?, &r_can_view, &t_doc, Some(redemption.zookie))?,
//!     vec![spec]
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules in this order, from core value types up to share links:
//!
//! 1. [`error`]: typed error enums for identifiers, schemas, checks/Zookies, and share links.
//! 2. [`id`]: validated [`TypeName`], [`RelationName`], [`ObjectId`], [`ObjectRef`],
//!    [`SubjectRef`], [`TupleKey`], monotonic [`Zookie`], [`ShareTokenId`], and constant-time
//!    SHA-256 [`ContentDigest`].
//! 3. [`schema`]: declarative [`RewriteExpr`], [`NamespaceSchema`], and [`SchemaRegistry`] with
//!    structural validation.
//! 4. [`store`]: read-only [`SnapshotView`] trait and deterministic in-memory [`TupleStore`].
//! 5. [`eval`]: cycle-safe bounded [`Evaluator`], structured [`ProofWitness`] trees,
//!    [`UsersetTree`] expansion, and `list_objects`.
//! 6. [`share`]: [`ShareGrant`], [`ShareLedger`], [`hash_share_token`], [`redeem_share`],
//!    [`revoke_share`], and [`revoke_object_shares`].
//!
//! Then run `cargo run -p opensecond-rebac --example walkthrough`, and read `docs/CONCEPTS.md` and
//! `docs/ADR-0001-zanzibar-rebac.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers pass `now: u64`
//!   explicitly, generate opaque share tokens via their own CSPRNG, and persist [`TupleStore`]
//!   and [`ShareLedger`] externally.
//! - **No database storage engine or distributed consensus.** Hosts execute atomic tuple writes
//!   and carry [`Zookie`] tokens across replicas (for instance, persisting a document's latest
//!   `object_zookie` alongside mutable content).
//! - **No opinionated application nouns.** Namespaces and relations are entirely caller-defined;
//!   `opensecond-rebac` encodes no app-specific types or roles.

pub mod error;
pub mod eval;
pub mod id;
pub mod schema;
pub mod share;
pub mod store;

pub use error::{CheckError, IdError, RebacError, SchemaError, ShareError};
pub use eval::{
    CheckOutcome, DEFAULT_MAX_DEPTH, DEFAULT_MAX_NODES, EvalConfig, Evaluator, ProofWitness,
    UsersetBranch, UsersetNode, UsersetTree,
};
pub use id::{
    CONTENT_DIGEST_TAG, ContentDigest, OBJECT_ID_MAX_LEN, ObjectId, ObjectRef,
    RELATION_NAME_MAX_LEN, RelationName, SHARE_TOKEN_DIGEST_TAG, SHARE_TOKEN_ID_MAX_LEN,
    ShareTokenId, SubjectRef, TUPLE_DIGEST_TAG, TYPE_NAME_MAX_LEN, TupleKey, TypeName,
    WITNESS_DIGEST_TAG, Zookie,
};
pub use schema::{NamespaceSchema, RewriteExpr, SchemaRegistry};
pub use share::{
    ShareGrant, ShareGrantSpec, ShareLedger, ShareRedemption, hash_share_token, redeem_share,
    revoke_object_shares, revoke_share,
};
pub use store::{SnapshotView, TupleStore};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
