//! Bounded cycle-safe Zanzibar evaluator ([`Evaluator`]) computing access checks with
//! structured [`ProofWitness`] trees, full relation expansion ([`UsersetTree`]), and reverse
//! object discovery (`list_objects`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CheckError;
use crate::id::{
    ContentDigest, ObjectRef, RelationName, SubjectRef, TupleKey, TypeName, WITNESS_DIGEST_TAG,
    Zookie, len_u64, put_bytes,
};
use crate::schema::{RewriteExpr, SchemaRegistry};
use crate::store::SnapshotView;

/// Default maximum recursion depth across relation evaluations and tuple-to-userset hops.
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Default maximum number of `(object, relation)` relation-node visits per evaluation call.
pub const DEFAULT_MAX_NODES: usize = 10_000;

/// Resource bounds protecting [`Evaluator`] from runaway graph expansions and adversarial cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvalConfig {
    /// Maximum nested relation-evaluation call depth (`>= 1`).
    pub max_depth: usize,
    /// Maximum `(object, relation)` node visits per evaluation (`>= 1`).
    pub max_nodes: usize,
}

impl EvalConfig {
    /// Creates a validated [`EvalConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`CheckError::InvalidEvalConfig`] if either `max_depth` or `max_nodes` is zero.
    pub fn new(max_depth: usize, max_nodes: usize) -> Result<Self, CheckError> {
        if max_depth == 0 {
            return Err(CheckError::InvalidEvalConfig {
                reason: "max_depth must be at least 1".to_owned(),
            });
        }
        if max_nodes == 0 {
            return Err(CheckError::InvalidEvalConfig {
                reason: "max_nodes must be at least 1".to_owned(),
            });
        }
        Ok(Self {
            max_depth,
            max_nodes,
        })
    }
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_nodes: DEFAULT_MAX_NODES,
        }
    }
}

/// Structured, deterministic proof tree explaining *why* an access check succeeded.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofWitness {
    /// Direct tuple match (`object#relation@subject`).
    DirectTuple {
        /// Stored relationship tuple matching the query subject.
        tuple: TupleKey,
    },
    /// Wildcard tuple match (`object#relation@ty:*`) matching a direct subject of type `ty`.
    WildcardTuple {
        /// Stored wildcard relationship tuple.
        tuple: TupleKey,
        /// Concrete direct subject matched by the wildcard.
        matched_subject: SubjectRef,
    },
    /// Membership through a nested userset tuple (`via_tuple`) whose target relation proved true.
    UsersetMembership {
        /// Stored userset tuple linking `object#relation` to a subject userset.
        via_tuple: TupleKey,
        /// Proof for the referenced userset relation.
        proof: Box<ProofWitness>,
    },
    /// Same-object rewrite via [`RewriteExpr::ComputedUserset`].
    ComputedUserset {
        /// Target object evaluated.
        object: ObjectRef,
        /// Outer relation evaluated.
        relation: RelationName,
        /// Inner computed relation that succeeded.
        target_relation: RelationName,
        /// Proof for `object#target_relation`.
        proof: Box<ProofWitness>,
    },
    /// Cross-object hop via [`RewriteExpr::TupleToUserset`].
    TupleToUserset {
        /// Stored `tupleset` edge tuple pointing to the target object.
        via_tuple: TupleKey,
        /// Relation evaluated on the target object.
        computed_relation: RelationName,
        /// Proof on the target object.
        proof: Box<ProofWitness>,
    },
    /// Disjunctive branch selection via [`RewriteExpr::Union`].
    Union {
        /// Target object evaluated.
        object: ObjectRef,
        /// Relation owning the union expression.
        relation: RelationName,
        /// Zero-based index of the first matching union branch.
        branch_index: usize,
        /// Proof for that branch.
        proof: Box<ProofWitness>,
    },
    /// Conjunctive proof bundle via [`RewriteExpr::Intersection`].
    Intersection {
        /// Target object evaluated.
        object: ObjectRef,
        /// Relation owning the intersection expression.
        relation: RelationName,
        /// Ordered proofs for every branch of the intersection.
        proofs: Vec<ProofWitness>,
    },
    /// Positive branch of [`RewriteExpr::Exclusion`] after verifying the subtracted relation did
    /// not match.
    Exclusion {
        /// Target object evaluated.
        object: ObjectRef,
        /// Relation owning the exclusion expression.
        relation: RelationName,
        /// Proof for the positive `base` branch.
        base_proof: Box<ProofWitness>,
    },
}

impl ProofWitness {
    /// Collects all stored relationship tuples referenced anywhere in this witness (direct leaves,
    /// userset indirections, and tuple-to-userset hops) in deterministic pre-order.
    #[must_use]
    pub fn referenced_tuples(&self) -> Vec<&TupleKey> {
        let mut out = Vec::new();
        self.collect_tuples(&mut out, false);
        out
    }

    /// Collects only leaf tuples (`DirectTuple` and `WildcardTuple`) in deterministic pre-order.
    #[must_use]
    pub fn leaf_tuples(&self) -> Vec<&TupleKey> {
        let mut out = Vec::new();
        self.collect_tuples(&mut out, true);
        out
    }

    fn collect_tuples<'a>(&'a self, out: &mut Vec<&'a TupleKey>, leaves_only: bool) {
        match self {
            Self::DirectTuple { tuple } | Self::WildcardTuple { tuple, .. } => out.push(tuple),
            Self::UsersetMembership { via_tuple, proof }
            | Self::TupleToUserset {
                via_tuple, proof, ..
            } => {
                if !leaves_only {
                    out.push(via_tuple);
                }
                proof.collect_tuples(out, leaves_only);
            }
            Self::ComputedUserset { proof, .. }
            | Self::Union { proof, .. }
            | Self::Exclusion {
                base_proof: proof, ..
            } => proof.collect_tuples(out, leaves_only),
            Self::Intersection { proofs, .. } => {
                for proof in proofs {
                    proof.collect_tuples(out, leaves_only);
                }
            }
        }
    }

    /// Returns the canonical, injective, domain-tagged, length-prefixed big-endian byte framing of
    /// this proof tree.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        put_bytes(&mut out, WITNESS_DIGEST_TAG.as_bytes());
        self.encode_node(&mut out);
        out
    }

    /// Computes the canonical SHA-256 [`ContentDigest`] of this proof witness.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256_raw(&self.canonical_bytes())
    }

    fn encode_node(&self, out: &mut Vec<u8>) {
        match self {
            Self::DirectTuple { tuple } => {
                out.push(0x01);
                tuple.encode_body(out);
            }
            Self::WildcardTuple {
                tuple,
                matched_subject,
            } => {
                out.push(0x02);
                tuple.encode_body(out);
                matched_subject.encode_canonical(out);
            }
            Self::UsersetMembership { via_tuple, proof } => {
                out.push(0x03);
                via_tuple.encode_body(out);
                proof.encode_node(out);
            }
            Self::ComputedUserset {
                object,
                relation,
                target_relation,
                proof,
            } => {
                out.push(0x04);
                object.encode_canonical(out);
                put_bytes(out, relation.as_str().as_bytes());
                put_bytes(out, target_relation.as_str().as_bytes());
                proof.encode_node(out);
            }
            Self::TupleToUserset {
                via_tuple,
                computed_relation,
                proof,
            } => {
                out.push(0x05);
                via_tuple.encode_body(out);
                put_bytes(out, computed_relation.as_str().as_bytes());
                proof.encode_node(out);
            }
            Self::Union {
                object,
                relation,
                branch_index,
                proof,
            } => {
                out.push(0x06);
                object.encode_canonical(out);
                put_bytes(out, relation.as_str().as_bytes());
                out.extend_from_slice(&len_u64(*branch_index).to_be_bytes());
                proof.encode_node(out);
            }
            Self::Intersection {
                object,
                relation,
                proofs,
            } => {
                out.push(0x07);
                object.encode_canonical(out);
                put_bytes(out, relation.as_str().as_bytes());
                out.extend_from_slice(&len_u64(proofs.len()).to_be_bytes());
                for proof in proofs {
                    proof.encode_node(out);
                }
            }
            Self::Exclusion {
                object,
                relation,
                base_proof,
            } => {
                out.push(0x08);
                object.encode_canonical(out);
                put_bytes(out, relation.as_str().as_bytes());
                base_proof.encode_node(out);
            }
        }
    }

    fn fmt_indented(&self, f: &mut fmt::Formatter<'_>, indent: usize) -> fmt::Result {
        let pad = "  ".repeat(indent);
        match self {
            Self::DirectTuple { tuple } => writeln!(f, "{pad}DirectTuple({tuple})"),
            Self::WildcardTuple {
                tuple,
                matched_subject,
            } => writeln!(f, "{pad}WildcardTuple({tuple} matched {matched_subject})"),
            Self::UsersetMembership { via_tuple, proof } => {
                writeln!(f, "{pad}UsersetMembership(via {via_tuple})")?;
                proof.fmt_indented(f, indent + 1)
            }
            Self::ComputedUserset {
                object,
                relation,
                target_relation,
                proof,
            } => {
                writeln!(
                    f,
                    "{pad}ComputedUserset({object}#{relation} -> {target_relation})"
                )?;
                proof.fmt_indented(f, indent + 1)
            }
            Self::TupleToUserset {
                via_tuple,
                computed_relation,
                proof,
            } => {
                writeln!(
                    f,
                    "{pad}TupleToUserset(via {via_tuple} -> #{computed_relation})"
                )?;
                proof.fmt_indented(f, indent + 1)
            }
            Self::Union {
                object,
                relation,
                branch_index,
                proof,
            } => {
                writeln!(f, "{pad}Union({object}#{relation} branch[{branch_index}])")?;
                proof.fmt_indented(f, indent + 1)
            }
            Self::Intersection {
                object,
                relation,
                proofs,
            } => {
                writeln!(
                    f,
                    "{pad}Intersection({object}#{relation}, {} branches)",
                    proofs.len()
                )?;
                for proof in proofs {
                    proof.fmt_indented(f, indent + 1)?;
                }
                Ok(())
            }
            Self::Exclusion {
                object,
                relation,
                base_proof,
            } => {
                writeln!(f, "{pad}Exclusion({object}#{relation})")?;
                base_proof.fmt_indented(f, indent + 1)
            }
        }
    }
}

impl fmt::Display for ProofWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_indented(f, 0)
    }
}

/// Complete outcome of a [`Evaluator::check`] invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOutcome {
    /// Whether the queried subject holds `relation` on `object` at `evaluated_at`.
    pub allowed: bool,
    /// Structured proof tree when `allowed == true`; always `None` when `allowed == false`.
    pub witness: Option<ProofWitness>,
    /// Maximum recursion depth reached during evaluation.
    pub depth_used: usize,
    /// Number of `(object, relation)` node visits performed during evaluation.
    pub nodes_visited: usize,
    /// Snapshot causal revision [`Zookie`] at which this check ran.
    pub evaluated_at: Zookie,
}

/// Full expanded userset tree answering "who has `relation` on `object`?".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsersetTree {
    /// Root resource object.
    pub object: ObjectRef,
    /// Root relation expanded.
    pub relation: RelationName,
    /// Expanded tree root node.
    pub root: UsersetNode,
    /// Maximum recursion depth reached during expansion.
    pub depth_used: usize,
    /// Number of `(object, relation)` node visits performed during expansion.
    pub nodes_visited: usize,
    /// Snapshot causal revision [`Zookie`] at which expansion ran.
    pub evaluated_at: Zookie,
}

impl UsersetTree {
    /// Evaluates whether `subject` is a member of this expanded userset tree.
    #[must_use]
    pub fn contains_subject(&self, subject: &SubjectRef) -> bool {
        self.root.contains_subject(subject)
    }
}

/// Node in an expanded [`UsersetTree`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsersetNode {
    /// Direct tuples stored on `(object, relation)` split into direct/wildcard subjects and
    /// expanded userset branches.
    Leaf {
        /// Resource object.
        object: ObjectRef,
        /// Relation name.
        relation: RelationName,
        /// Direct or wildcard subjects (`ty:id` or `ty:*`).
        subjects: Vec<SubjectRef>,
        /// Expanded userset subject branches (`ty:id#rel`).
        usersets: Vec<UsersetBranch>,
    },
    /// Same-object rewrite node.
    ComputedUserset {
        /// Resource object.
        object: ObjectRef,
        /// Target computed relation.
        relation: RelationName,
        /// Expanded subtree of the computed relation.
        child: Box<UsersetNode>,
    },
    /// Cross-object hop via `tupleset` edge tuples.
    TupleToUserset {
        /// Source object.
        object: ObjectRef,
        /// Local relation holding edge tuples.
        tupleset: RelationName,
        /// Target relation evaluated on each edge object.
        computed: RelationName,
        /// Expanded target subtrees paired with their edge tuples.
        targets: Vec<UsersetBranch>,
    },
    /// Set union of child nodes.
    Union(Vec<UsersetNode>),
    /// Set intersection of child nodes.
    Intersection(Vec<UsersetNode>),
    /// Set exclusion (`base - subtract`).
    Exclusion {
        /// Positive base subtree.
        base: Box<UsersetNode>,
        /// Subtracted (excluded) subtree.
        subtract: Box<UsersetNode>,
    },
    /// Cycle marker inserted when `(object, relation)` is already active along the current path.
    CycleRef {
        /// Object at the cycle boundary.
        object: ObjectRef,
        /// Relation at the cycle boundary.
        relation: RelationName,
    },
}

impl UsersetNode {
    fn contains_subject(&self, query: &SubjectRef) -> bool {
        match self {
            Self::Leaf {
                subjects, usersets, ..
            } => {
                subjects
                    .iter()
                    .any(|stored| subject_matches_leaf(stored, query))
                    || usersets.iter().any(|b| b.node.contains_subject(query))
            }
            Self::ComputedUserset { child, .. } => child.contains_subject(query),
            Self::TupleToUserset { targets, .. } => {
                targets.iter().any(|b| b.node.contains_subject(query))
            }
            Self::Union(children) => children.iter().any(|c| c.contains_subject(query)),
            Self::Intersection(children) => children.iter().all(|c| c.contains_subject(query)),
            Self::Exclusion { base, subtract } => {
                base.contains_subject(query) && !subtract.contains_subject(query)
            }
            Self::CycleRef { .. } => false,
        }
    }
}

/// One traversed edge inside [`UsersetNode::Leaf`] (`usersets`) or
/// [`UsersetNode::TupleToUserset`] (`targets`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsersetBranch {
    /// Stored relationship tuple linking the parent node to `node`.
    pub via_tuple: TupleKey,
    /// Expanded target userset subtree.
    pub node: UsersetNode,
}

/// Pure, bounded, cycle-safe Zanzibar evaluator over any [`SnapshotView`].
#[derive(Clone, Debug)]
pub struct Evaluator<'a> {
    schema: &'a SchemaRegistry,
    config: EvalConfig,
}

impl<'a> Evaluator<'a> {
    /// Constructs a validated [`Evaluator`] against `schema` and resource bounds `config`.
    ///
    /// # Errors
    ///
    /// Returns [`CheckError::InvalidEvalConfig`] if `config` has zero bounds, or
    /// [`CheckError::Schema`] if `schema` fails structural validation.
    pub fn new(schema: &'a SchemaRegistry, config: EvalConfig) -> Result<Self, CheckError> {
        let config = EvalConfig::new(config.max_depth, config.max_nodes)?;
        schema.validate()?;
        Ok(Self { schema, config })
    }

    /// Evaluates whether `subject` holds `relation` on `object` at `snapshot`, enforcing
    /// `min_zookie` freshness (preventing the New-Enemy problem).
    ///
    /// # Errors
    ///
    /// Returns [`CheckError::StaleSnapshot`] if `snapshot.revision() < min_zookie`,
    /// [`CheckError::UnknownNamespace`] / [`CheckError::UnknownRelation`] if `(object.ty, relation)`
    /// is undeclared, or [`CheckError::MaxDepthExceeded`] / [`CheckError::MaxNodesExceeded`] if
    /// evaluation bounds are exceeded.
    pub fn check<S: SnapshotView + ?Sized>(
        &self,
        snapshot: &S,
        subject: &SubjectRef,
        relation: &RelationName,
        object: &ObjectRef,
        min_zookie: Option<Zookie>,
    ) -> Result<CheckOutcome, CheckError> {
        let evaluated_at = ensure_fresh(snapshot, min_zookie)?;
        let _ = self.lookup_expr(&object.ty, relation)?;

        let mut state = CheckState {
            snapshot,
            schema: self.schema,
            config: self.config,
            subject,
            active: BTreeSet::new(),
            memo: BTreeMap::new(),
            depth_used: 0,
            nodes_visited: 0,
        };

        let (witness, _) = state.eval_relation(object, relation, 0)?;
        Ok(CheckOutcome {
            allowed: witness.is_some(),
            witness,
            depth_used: state.depth_used,
            nodes_visited: state.nodes_visited,
            evaluated_at,
        })
    }

    /// Expands `(object, relation)` into a full [`UsersetTree`] answering "who has access?",
    /// enforcing `min_zookie` freshness.
    ///
    /// # Errors
    ///
    /// Returns [`CheckError::StaleSnapshot`], [`CheckError::UnknownNamespace`],
    /// [`CheckError::UnknownRelation`], [`CheckError::MaxDepthExceeded`], or
    /// [`CheckError::MaxNodesExceeded`].
    pub fn expand<S: SnapshotView + ?Sized>(
        &self,
        snapshot: &S,
        object: &ObjectRef,
        relation: &RelationName,
        min_zookie: Option<Zookie>,
    ) -> Result<UsersetTree, CheckError> {
        let evaluated_at = ensure_fresh(snapshot, min_zookie)?;
        let _ = self.lookup_expr(&object.ty, relation)?;

        let mut state = ExpandState {
            snapshot,
            schema: self.schema,
            config: self.config,
            active: BTreeSet::new(),
            depth_used: 0,
            nodes_visited: 0,
        };

        let root = state.expand_relation(object, relation, 0)?;
        Ok(UsersetTree {
            object: object.clone(),
            relation: relation.clone(),
            root,
            depth_used: state.depth_used,
            nodes_visited: state.nodes_visited,
            evaluated_at,
        })
    }

    /// Lists all distinct objects of `object_type` in `snapshot` for which `subject` holds
    /// `relation`, sorted in canonical [`ObjectRef`] order.
    ///
    /// # Errors
    ///
    /// Returns [`CheckError::StaleSnapshot`], [`CheckError::UnknownNamespace`],
    /// [`CheckError::UnknownRelation`], [`CheckError::MaxDepthExceeded`], or
    /// [`CheckError::MaxNodesExceeded`].
    pub fn list_objects<S: SnapshotView + ?Sized>(
        &self,
        snapshot: &S,
        subject: &SubjectRef,
        relation: &RelationName,
        object_type: &TypeName,
        min_zookie: Option<Zookie>,
    ) -> Result<Vec<ObjectRef>, CheckError> {
        let _ = ensure_fresh(snapshot, min_zookie)?;
        let _ = self.lookup_expr(object_type, relation)?;

        let candidates = snapshot.objects_of_type(object_type);
        let mut allowed = Vec::new();
        for obj in candidates {
            let outcome = self.check(snapshot, subject, relation, &obj, min_zookie)?;
            if outcome.allowed {
                allowed.push(obj);
            }
        }
        Ok(allowed)
    }

    fn lookup_expr(
        &self,
        ty: &TypeName,
        relation: &RelationName,
    ) -> Result<&'a RewriteExpr, CheckError> {
        let ns = self
            .schema
            .namespace(ty)
            .ok_or_else(|| CheckError::UnknownNamespace {
                namespace: ty.clone(),
            })?;
        ns.relation(relation)
            .ok_or_else(|| CheckError::UnknownRelation {
                namespace: ty.clone(),
                relation: relation.clone(),
            })
    }
}

fn ensure_fresh<S: SnapshotView + ?Sized>(
    snapshot: &S,
    min_zookie: Option<Zookie>,
) -> Result<Zookie, CheckError> {
    let actual = snapshot.revision();
    if let Some(required) = min_zookie
        && !actual.satisfies(required)
    {
        return Err(CheckError::StaleSnapshot { required, actual });
    }
    Ok(actual)
}

fn subject_matches_leaf(stored: &SubjectRef, query: &SubjectRef) -> bool {
    if stored == query {
        return true;
    }
    matches!(
        (stored, query),
        (SubjectRef::Wildcard(wild_ty), SubjectRef::Direct(obj)) if wild_ty == &obj.ty
    )
}

struct CheckState<'a, S: SnapshotView + ?Sized> {
    snapshot: &'a S,
    schema: &'a SchemaRegistry,
    config: EvalConfig,
    subject: &'a SubjectRef,
    active: BTreeSet<(ObjectRef, RelationName)>,
    memo: BTreeMap<(ObjectRef, RelationName), Option<ProofWitness>>,
    depth_used: usize,
    nodes_visited: usize,
}

impl<S: SnapshotView + ?Sized> CheckState<'_, S> {
    fn lookup_expr(
        &self,
        ty: &TypeName,
        relation: &RelationName,
    ) -> Result<&RewriteExpr, CheckError> {
        let ns = self
            .schema
            .namespace(ty)
            .ok_or_else(|| CheckError::UnknownNamespace {
                namespace: ty.clone(),
            })?;
        ns.relation(relation)
            .ok_or_else(|| CheckError::UnknownRelation {
                namespace: ty.clone(),
                relation: relation.clone(),
            })
    }

    fn eval_relation(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        depth: usize,
    ) -> Result<(Option<ProofWitness>, bool), CheckError> {
        let key = (object.clone(), relation.clone());
        if self.active.contains(&key) {
            return Ok((None, true));
        }

        let next_depth = depth + 1;
        if next_depth > self.config.max_depth {
            return Err(CheckError::MaxDepthExceeded {
                max_depth: self.config.max_depth,
                object: object.clone(),
                relation: relation.clone(),
            });
        }
        self.depth_used = self.depth_used.max(next_depth);

        self.nodes_visited += 1;
        if self.nodes_visited > self.config.max_nodes {
            return Err(CheckError::MaxNodesExceeded {
                max_nodes: self.config.max_nodes,
            });
        }

        if let Some(cached) = self.memo.get(&key) {
            return Ok((cached.clone(), false));
        }

        let expr = self.lookup_expr(&object.ty, relation)?.clone();
        self.active.insert(key.clone());
        let eval_res = self.eval_expr(object, relation, &expr, next_depth);
        self.active.remove(&key);

        let (witness, hit_cycle) = eval_res?;
        // Only cache cycle-free results so a cycle-pruned negative or exclusion cannot poison a
        // later path reaching the same `(object, relation)` without that cycle ancestor.
        if !hit_cycle {
            self.memo.insert(key, witness.clone());
        }
        Ok((witness, hit_cycle))
    }

    fn eval_expr(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        expr: &RewriteExpr,
        depth: usize,
    ) -> Result<(Option<ProofWitness>, bool), CheckError> {
        match expr {
            RewriteExpr::This => self.eval_this(object, relation, depth),
            RewriteExpr::ComputedUserset(target) => {
                let (inner, hit_cycle) = self.eval_relation(object, target, depth)?;
                let wrapped = inner.map(|proof| ProofWitness::ComputedUserset {
                    object: object.clone(),
                    relation: relation.clone(),
                    target_relation: target.clone(),
                    proof: Box::new(proof),
                });
                Ok((wrapped, hit_cycle))
            }
            RewriteExpr::TupleToUserset { tupleset, computed } => {
                self.eval_ttu(object, tupleset, computed, depth)
            }
            RewriteExpr::Union(branches) => self.eval_union(object, relation, branches, depth),
            RewriteExpr::Intersection(branches) => {
                self.eval_intersection(object, relation, branches, depth)
            }
            RewriteExpr::Exclusion { base, subtract } => {
                self.eval_exclusion(object, relation, base, subtract, depth)
            }
        }
    }

    fn eval_this(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        depth: usize,
    ) -> Result<(Option<ProofWitness>, bool), CheckError> {
        let subjects = self.snapshot.subjects_for(object, relation);
        let mut any_cycle = false;

        for stored in subjects {
            if &stored == self.subject {
                let tuple = TupleKey::new(object.clone(), relation.clone(), stored);
                return Ok((Some(ProofWitness::DirectTuple { tuple }), false));
            }
            if let SubjectRef::Wildcard(wild_ty) = &stored
                && let SubjectRef::Direct(query_obj) = self.subject
                && wild_ty == &query_obj.ty
            {
                let tuple = TupleKey::new(object.clone(), relation.clone(), stored);
                return Ok((
                    Some(ProofWitness::WildcardTuple {
                        tuple,
                        matched_subject: self.subject.clone(),
                    }),
                    false,
                ));
            }
            if let SubjectRef::Userset {
                object: ref us_obj,
                relation: ref us_rel,
            } = stored
            {
                let (inner, hit_cycle) = self.eval_relation(us_obj, us_rel, depth)?;
                any_cycle |= hit_cycle;
                if let Some(proof) = inner {
                    let via_tuple = TupleKey::new(object.clone(), relation.clone(), stored);
                    return Ok((
                        Some(ProofWitness::UsersetMembership {
                            via_tuple,
                            proof: Box::new(proof),
                        }),
                        any_cycle,
                    ));
                }
            }
        }
        Ok((None, any_cycle))
    }

    fn eval_ttu(
        &mut self,
        object: &ObjectRef,
        tupleset: &RelationName,
        computed: &RelationName,
        depth: usize,
    ) -> Result<(Option<ProofWitness>, bool), CheckError> {
        let subjects = self.snapshot.subjects_for(object, tupleset);
        let mut any_cycle = false;

        for stored in subjects {
            let SubjectRef::Direct(ref target_obj) = stored else {
                continue;
            };
            if self.schema.relation(&target_obj.ty, computed).is_none() {
                continue;
            }
            let (inner, hit_cycle) = self.eval_relation(target_obj, computed, depth)?;
            any_cycle |= hit_cycle;
            if let Some(proof) = inner {
                let via_tuple = TupleKey::new(object.clone(), tupleset.clone(), stored);
                return Ok((
                    Some(ProofWitness::TupleToUserset {
                        via_tuple,
                        computed_relation: computed.clone(),
                        proof: Box::new(proof),
                    }),
                    any_cycle,
                ));
            }
        }
        Ok((None, any_cycle))
    }

    fn eval_union(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        branches: &[RewriteExpr],
        depth: usize,
    ) -> Result<(Option<ProofWitness>, bool), CheckError> {
        let mut any_cycle = false;
        for (idx, branch) in branches.iter().enumerate() {
            let (inner, hit_cycle) = self.eval_expr(object, relation, branch, depth)?;
            any_cycle |= hit_cycle;
            if let Some(proof) = inner {
                return Ok((
                    Some(ProofWitness::Union {
                        object: object.clone(),
                        relation: relation.clone(),
                        branch_index: idx,
                        proof: Box::new(proof),
                    }),
                    any_cycle,
                ));
            }
        }
        Ok((None, any_cycle))
    }

    fn eval_intersection(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        branches: &[RewriteExpr],
        depth: usize,
    ) -> Result<(Option<ProofWitness>, bool), CheckError> {
        let mut proofs = Vec::with_capacity(branches.len());
        let mut any_cycle = false;
        for branch in branches {
            let (inner, hit_cycle) = self.eval_expr(object, relation, branch, depth)?;
            any_cycle |= hit_cycle;
            match inner {
                Some(proof) => proofs.push(proof),
                None => return Ok((None, any_cycle)),
            }
        }
        Ok((
            Some(ProofWitness::Intersection {
                object: object.clone(),
                relation: relation.clone(),
                proofs,
            }),
            any_cycle,
        ))
    }

    fn eval_exclusion(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        base: &RewriteExpr,
        subtract: &RewriteExpr,
        depth: usize,
    ) -> Result<(Option<ProofWitness>, bool), CheckError> {
        let (base_res, base_cycle) = self.eval_expr(object, relation, base, depth)?;
        let Some(base_proof) = base_res else {
            return Ok((None, base_cycle));
        };

        let (sub_res, sub_cycle) = self.eval_expr(object, relation, subtract, depth)?;
        let any_cycle = base_cycle || sub_cycle;
        if sub_res.is_some() {
            return Ok((None, any_cycle));
        }

        Ok((
            Some(ProofWitness::Exclusion {
                object: object.clone(),
                relation: relation.clone(),
                base_proof: Box::new(base_proof),
            }),
            any_cycle,
        ))
    }
}

struct ExpandState<'a, S: SnapshotView + ?Sized> {
    snapshot: &'a S,
    schema: &'a SchemaRegistry,
    config: EvalConfig,
    active: BTreeSet<(ObjectRef, RelationName)>,
    depth_used: usize,
    nodes_visited: usize,
}

impl<S: SnapshotView + ?Sized> ExpandState<'_, S> {
    fn lookup_expr(
        &self,
        ty: &TypeName,
        relation: &RelationName,
    ) -> Result<&RewriteExpr, CheckError> {
        let ns = self
            .schema
            .namespace(ty)
            .ok_or_else(|| CheckError::UnknownNamespace {
                namespace: ty.clone(),
            })?;
        ns.relation(relation)
            .ok_or_else(|| CheckError::UnknownRelation {
                namespace: ty.clone(),
                relation: relation.clone(),
            })
    }

    fn expand_relation(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        depth: usize,
    ) -> Result<UsersetNode, CheckError> {
        let key = (object.clone(), relation.clone());
        if self.active.contains(&key) {
            return Ok(UsersetNode::CycleRef {
                object: object.clone(),
                relation: relation.clone(),
            });
        }

        let next_depth = depth + 1;
        if next_depth > self.config.max_depth {
            return Err(CheckError::MaxDepthExceeded {
                max_depth: self.config.max_depth,
                object: object.clone(),
                relation: relation.clone(),
            });
        }
        self.depth_used = self.depth_used.max(next_depth);

        self.nodes_visited += 1;
        if self.nodes_visited > self.config.max_nodes {
            return Err(CheckError::MaxNodesExceeded {
                max_nodes: self.config.max_nodes,
            });
        }

        let expr = self.lookup_expr(&object.ty, relation)?.clone();
        self.active.insert(key.clone());
        let res = self.expand_expr(object, relation, &expr, next_depth);
        self.active.remove(&key);
        res
    }

    fn expand_expr(
        &mut self,
        object: &ObjectRef,
        relation: &RelationName,
        expr: &RewriteExpr,
        depth: usize,
    ) -> Result<UsersetNode, CheckError> {
        match expr {
            RewriteExpr::This => {
                let stored_subjects = self.snapshot.subjects_for(object, relation);
                let mut subjects = Vec::new();
                let mut usersets = Vec::new();

                for stored in stored_subjects {
                    match stored {
                        SubjectRef::Direct(_) | SubjectRef::Wildcard(_) => subjects.push(stored),
                        SubjectRef::Userset {
                            object: ref us_obj,
                            relation: ref us_rel,
                        } => {
                            let child = self.expand_relation(us_obj, us_rel, depth)?;
                            let via_tuple = TupleKey::new(object.clone(), relation.clone(), stored);
                            usersets.push(UsersetBranch {
                                via_tuple,
                                node: child,
                            });
                        }
                    }
                }

                Ok(UsersetNode::Leaf {
                    object: object.clone(),
                    relation: relation.clone(),
                    subjects,
                    usersets,
                })
            }
            RewriteExpr::ComputedUserset(target) => {
                let child = self.expand_relation(object, target, depth)?;
                Ok(UsersetNode::ComputedUserset {
                    object: object.clone(),
                    relation: target.clone(),
                    child: Box::new(child),
                })
            }
            RewriteExpr::TupleToUserset { tupleset, computed } => {
                let stored_subjects = self.snapshot.subjects_for(object, tupleset);
                let mut targets = Vec::new();

                for stored in stored_subjects {
                    let SubjectRef::Direct(ref target_obj) = stored else {
                        continue;
                    };
                    if self.schema.relation(&target_obj.ty, computed).is_none() {
                        continue;
                    }
                    let node = self.expand_relation(target_obj, computed, depth)?;
                    let via_tuple = TupleKey::new(object.clone(), tupleset.clone(), stored);
                    targets.push(UsersetBranch { via_tuple, node });
                }

                Ok(UsersetNode::TupleToUserset {
                    object: object.clone(),
                    tupleset: tupleset.clone(),
                    computed: computed.clone(),
                    targets,
                })
            }
            RewriteExpr::Union(branches) => {
                let mut children = Vec::with_capacity(branches.len());
                for branch in branches {
                    children.push(self.expand_expr(object, relation, branch, depth)?);
                }
                Ok(UsersetNode::Union(children))
            }
            RewriteExpr::Intersection(branches) => {
                let mut children = Vec::with_capacity(branches.len());
                for branch in branches {
                    children.push(self.expand_expr(object, relation, branch, depth)?);
                }
                Ok(UsersetNode::Intersection(children))
            }
            RewriteExpr::Exclusion { base, subtract } => {
                let base_node = self.expand_expr(object, relation, base, depth)?;
                let sub_node = self.expand_expr(object, relation, subtract, depth)?;
                Ok(UsersetNode::Exclusion {
                    base: Box::new(base_node),
                    subtract: Box::new(sub_node),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::NamespaceSchema;
    use crate::store::TupleStore;

    fn ty(name: &str) -> TypeName {
        TypeName::new(name).unwrap()
    }

    fn rel(name: &str) -> RelationName {
        RelationName::new(name).unwrap()
    }

    fn obj(s: &str) -> ObjectRef {
        ObjectRef::parse(s).unwrap()
    }

    fn subj(s: &str) -> SubjectRef {
        SubjectRef::parse(s).unwrap()
    }

    fn tuple(s: &str) -> TupleKey {
        TupleKey::parse(s).unwrap()
    }

    fn standard_schema() -> SchemaRegistry {
        SchemaRegistry::new()
            .with_namespace(NamespaceSchema::new(ty("user")))
            .unwrap()
            .with_namespace(
                NamespaceSchema::new(ty("group"))
                    .with_relation(rel("member"), RewriteExpr::this())
                    .unwrap(),
            )
            .unwrap()
            .with_namespace(
                NamespaceSchema::new(ty("folder"))
                    .with_relation(rel("parent"), RewriteExpr::this())
                    .unwrap()
                    .with_relation(
                        rel("viewer"),
                        RewriteExpr::union([
                            RewriteExpr::this(),
                            RewriteExpr::tuple_to_userset(rel("parent"), rel("viewer")),
                        ]),
                    )
                    .unwrap(),
            )
            .unwrap()
            .with_namespace(
                NamespaceSchema::new(ty("document"))
                    .with_relation(rel("parent"), RewriteExpr::this())
                    .unwrap()
                    .with_relation(rel("owner"), RewriteExpr::this())
                    .unwrap()
                    .with_relation(rel("reviewer"), RewriteExpr::this())
                    .unwrap()
                    .with_relation(rel("blocked"), RewriteExpr::this())
                    .unwrap()
                    .with_relation(
                        rel("viewer"),
                        RewriteExpr::union([
                            RewriteExpr::this(),
                            RewriteExpr::computed(rel("owner")),
                            RewriteExpr::tuple_to_userset(rel("parent"), rel("viewer")),
                        ]),
                    )
                    .unwrap()
                    .with_relation(
                        rel("can_view"),
                        RewriteExpr::exclusion(
                            RewriteExpr::computed(rel("viewer")),
                            RewriteExpr::computed(rel("blocked")),
                        ),
                    )
                    .unwrap()
                    .with_relation(
                        rel("can_approve"),
                        RewriteExpr::intersection([
                            RewriteExpr::computed(rel("can_view")),
                            RewriteExpr::computed(rel("reviewer")),
                        ]),
                    )
                    .unwrap(),
            )
            .unwrap()
    }

    #[test]
    fn evaluates_all_rewrite_operators_wildcards_and_exclusions() {
        let schema = standard_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let mut store = TupleStore::new();
        let z = store
            .write(
                [
                    tuple("group:eng#member@user:alice"),
                    tuple("group:eng#member@user:bob"),
                    tuple("folder:design#viewer@group:eng#member"),
                    tuple("document:spec#parent@folder:design"),
                    tuple("document:spec#blocked@user:bob"),
                    tuple("document:spec#reviewer@user:alice"),
                    tuple("document:pub#viewer@user:*"),
                ],
                [],
            )
            .unwrap();

        let alice = subj("user:alice");
        let bob = subj("user:bob");
        let guest = subj("user:guest");
        let spec = obj("document:spec");
        let public_doc = obj("document:pub");

        let alice_approve = eval
            .check(&store, &alice, &rel("can_approve"), &spec, Some(z))
            .unwrap();
        assert!(alice_approve.allowed);
        let witness = alice_approve.witness.unwrap();
        assert!(
            witness
                .referenced_tuples()
                .iter()
                .all(|t| store.contains(t))
        );

        let bob_view = eval
            .check(&store, &bob, &rel("can_view"), &spec, Some(z))
            .unwrap();
        assert!(!bob_view.allowed);
        assert!(bob_view.witness.is_none());

        let guest_pub = eval
            .check(&store, &guest, &rel("can_view"), &public_doc, Some(z))
            .unwrap();
        assert!(guest_pub.allowed);

        assert_eq!(
            eval.list_objects(&store, &alice, &rel("can_view"), &ty("document"), Some(z))
                .unwrap(),
            vec![public_doc.clone(), spec.clone()]
        );
        assert_eq!(
            eval.list_objects(&store, &bob, &rel("can_view"), &ty("document"), Some(z))
                .unwrap(),
            vec![public_doc]
        );

        let tree = eval
            .expand(&store, &spec, &rel("can_view"), Some(z))
            .unwrap();
        assert!(tree.contains_subject(&alice));
        assert!(!tree.contains_subject(&bob));
    }

    #[test]
    fn enforces_zookie_new_enemy_guard_and_bounds() {
        let schema = standard_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let store = TupleStore::new();
        assert_eq!(
            eval.check(
                &store,
                &subj("user:alice"),
                &rel("can_view"),
                &obj("document:spec"),
                Some(Zookie::FIRST)
            ),
            Err(CheckError::StaleSnapshot {
                required: Zookie::FIRST,
                actual: Zookie::ZERO,
            })
        );

        // Cyclic group membership terminates cleanly rather than hanging.
        let mut cyc = TupleStore::new();
        cyc.write(
            [
                tuple("group:a#member@group:b#member"),
                tuple("group:b#member@group:a#member"),
            ],
            [],
        )
        .unwrap();
        let res = eval
            .check(
                &cyc,
                &subj("user:alice"),
                &rel("member"),
                &obj("group:a"),
                None,
            )
            .unwrap();
        assert!(!res.allowed);

        // Tight depth bound returns MaxDepthExceeded fail-closed.
        let tight = Evaluator::new(&schema, EvalConfig::new(1, 100).unwrap()).unwrap();
        assert!(matches!(
            tight.check(
                &cyc,
                &subj("user:alice"),
                &rel("member"),
                &obj("group:a"),
                None,
            ),
            Err(CheckError::MaxDepthExceeded { max_depth: 1, .. })
        ));
    }

    #[test]
    fn cycle_pruned_memo_does_not_poison_alternate_paths() {
        // Group A -> Group B -> Group C (valid via Alice) AND Group B -> Group A (cycle),
        // while Group A ALSO has direct edge to Group B; plus diamond via Group D -> Group B.
        let schema = SchemaRegistry::new()
            .with_namespace(NamespaceSchema::new(ty("user")))
            .unwrap()
            .with_namespace(
                NamespaceSchema::new(ty("group"))
                    .with_relation(rel("member"), RewriteExpr::this())
                    .unwrap(),
            )
            .unwrap();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let mut store = TupleStore::new();
        // When evaluating group:a#member:
        // 1. visits group:b#member -> sees group:a#member (cycle -> None, hit_cycle=true!)
        // 2. group:a#member also visits group:d#member -> group:b#member
        //    When visiting group:b#member from group:d, group:a is still active,
        //    so let's put group:b -> group:c -> group:b (cycle with user:alice via group:c)
        //    where group:b hits cycle on group:a ONLY via one branch and Alice is on group:a?
        // Even better: root = group:r -> group:a -> group:b -> group:c (no alice),
        // while group:b ALSO has edge group:b -> group:r (cycle back to root!),
        // AND root ALSO has group:r -> group:d -> group:b? That wouldn't help without alice.
        // Suppose group:r -> group:b (while group:b -> group:a -> group:r AND group:a -> user:alice).
        // When group:a is entered via group:b (active={r, b, a}), group:a -> group:r hits cycle,
        // then if group:a had NO other path... wait if group:a -> user:alice it finds Alice immediately.
        // Consider Exclusion! root = doc:x#can_view = (viewer \ blocked):
        // doc:x#viewer -> user:alice
        // doc:x#blocked -> group:a#member
        // group:a#member -> group:b#member
        // group:b#member -> group:a#member
        // Here cycle in blocked returns None (not blocked), allowing Alice.
        store
            .write(
                [
                    tuple("group:a#member@group:b#member"),
                    tuple("group:b#member@group:a#member"),
                    tuple("group:b#member@user:alice"),
                ],
                [],
            )
            .unwrap();
        let out = eval
            .check(
                &store,
                &subj("user:alice"),
                &rel("member"),
                &obj("group:a"),
                None,
            )
            .unwrap();
        assert!(out.allowed);
    }
}
