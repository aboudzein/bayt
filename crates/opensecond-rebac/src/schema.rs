//! Declarative userset rewrite schema algebra ([`RewriteExpr`], [`NamespaceSchema`], and
//! [`SchemaRegistry`]) following Google Zanzibar Section 2.2.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::SchemaError;
use crate::id::{RelationName, TypeName};

/// Declarative Zanzibar userset rewrite expression defining how membership in a relation is
/// computed from direct tuples, computed relations, cross-object traversals, and set operations.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RewriteExpr {
    /// Direct tuples stored on `(object, current_relation)` (`_this` in Zanzibar).
    This,
    /// Delegates to another relation on the same object (`computed_userset`).
    ComputedUserset(RelationName),
    /// Traverses direct object references stored under `tupleset` on the current object and
    /// evaluates `computed` on each referenced target object (`tuple_to_userset`).
    TupleToUserset {
        /// Local relation holding direct [`ObjectRef`](crate::id::ObjectRef) edge tuples.
        tupleset: RelationName,
        /// Relation evaluated on each referenced target object.
        computed: RelationName,
    },
    /// Set union (`A | B | ...`): any branch matching grants access.
    Union(Vec<RewriteExpr>),
    /// Set intersection (`A & B & ...`): every branch must match to grant access.
    Intersection(Vec<RewriteExpr>),
    /// Set difference (`base - subtract`): `base` must match and `subtract` must NOT match.
    Exclusion {
        /// Positive base rewrite expression.
        base: Box<RewriteExpr>,
        /// Subtracted (blocking) rewrite expression that dominates when present.
        subtract: Box<RewriteExpr>,
    },
}

impl RewriteExpr {
    /// Constructs [`RewriteExpr::This`].
    #[must_use]
    pub const fn this() -> Self {
        Self::This
    }

    /// Constructs [`RewriteExpr::ComputedUserset`].
    #[must_use]
    pub const fn computed(relation: RelationName) -> Self {
        Self::ComputedUserset(relation)
    }

    /// Constructs [`RewriteExpr::TupleToUserset`].
    #[must_use]
    pub const fn tuple_to_userset(tupleset: RelationName, computed: RelationName) -> Self {
        Self::TupleToUserset { tupleset, computed }
    }

    /// Constructs [`RewriteExpr::Union`].
    #[must_use]
    pub fn union(branches: impl IntoIterator<Item = Self>) -> Self {
        Self::Union(branches.into_iter().collect())
    }

    /// Constructs [`RewriteExpr::Intersection`].
    #[must_use]
    pub fn intersection(branches: impl IntoIterator<Item = Self>) -> Self {
        Self::Intersection(branches.into_iter().collect())
    }

    /// Constructs [`RewriteExpr::Exclusion`].
    #[must_use]
    pub fn exclusion(base: Self, subtract: Self) -> Self {
        Self::Exclusion {
            base: Box::new(base),
            subtract: Box::new(subtract),
        }
    }
}

/// Declarative schema for a single object namespace (for example, `document`, `folder`, or
/// `user`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceSchema {
    /// Unique namespace type name.
    pub name: TypeName,
    /// Relation rewrite definitions keyed by [`RelationName`].
    pub relations: BTreeMap<RelationName, RewriteExpr>,
}

impl NamespaceSchema {
    /// Creates an empty namespace schema for `name` (valid as-is for leaf principal types such as
    /// `user`).
    #[must_use]
    pub const fn new(name: TypeName) -> Self {
        Self {
            name,
            relations: BTreeMap::new(),
        }
    }

    /// Inserts a relation rewrite definition into this namespace.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::DuplicateRelation`] if `relation` is already defined.
    pub fn add_relation(
        &mut self,
        relation: RelationName,
        rewrite: RewriteExpr,
    ) -> Result<(), SchemaError> {
        if self.relations.contains_key(&relation) {
            return Err(SchemaError::DuplicateRelation {
                namespace: self.name.clone(),
                relation,
            });
        }
        self.relations.insert(relation, rewrite);
        Ok(())
    }

    /// Builder-style helper inserting a relation rewrite definition.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::DuplicateRelation`] if `relation` is already defined.
    pub fn with_relation(
        mut self,
        relation: RelationName,
        rewrite: RewriteExpr,
    ) -> Result<Self, SchemaError> {
        self.add_relation(relation, rewrite)?;
        Ok(self)
    }

    /// Returns the rewrite expression for `relation`, if defined on this namespace.
    #[must_use]
    pub fn relation(&self, relation: &RelationName) -> Option<&RewriteExpr> {
        self.relations.get(relation)
    }

    /// Validates all local relation references, non-empty set operations, and absence of direct
    /// computed-userset self-loops within this namespace.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError`] on unknown local relations, empty unions/intersections, or direct
    /// self-loops.
    pub fn validate(&self) -> Result<(), SchemaError> {
        for (rel_name, expr) in &self.relations {
            self.validate_expr(rel_name, expr)?;
        }
        Ok(())
    }

    fn validate_expr(
        &self,
        rel_name: &RelationName,
        expr: &RewriteExpr,
    ) -> Result<(), SchemaError> {
        match expr {
            RewriteExpr::This => Ok(()),
            RewriteExpr::ComputedUserset(target) => {
                if target == rel_name {
                    return Err(SchemaError::DirectSelfLoop {
                        namespace: self.name.clone(),
                        relation: rel_name.clone(),
                    });
                }
                if !self.relations.contains_key(target) {
                    return Err(SchemaError::UnknownRelation {
                        namespace: self.name.clone(),
                        relation: target.clone(),
                    });
                }
                Ok(())
            }
            RewriteExpr::TupleToUserset { tupleset, .. } => {
                if !self.relations.contains_key(tupleset) {
                    return Err(SchemaError::UnknownRelation {
                        namespace: self.name.clone(),
                        relation: tupleset.clone(),
                    });
                }
                Ok(())
            }
            RewriteExpr::Union(branches) => {
                if branches.is_empty() {
                    return Err(SchemaError::EmptySetExpr {
                        namespace: self.name.clone(),
                        relation: rel_name.clone(),
                        kind: "union".to_owned(),
                    });
                }
                for branch in branches {
                    self.validate_expr(rel_name, branch)?;
                }
                Ok(())
            }
            RewriteExpr::Intersection(branches) => {
                if branches.is_empty() {
                    return Err(SchemaError::EmptySetExpr {
                        namespace: self.name.clone(),
                        relation: rel_name.clone(),
                        kind: "intersection".to_owned(),
                    });
                }
                for branch in branches {
                    self.validate_expr(rel_name, branch)?;
                }
                Ok(())
            }
            RewriteExpr::Exclusion { base, subtract } => {
                self.validate_expr(rel_name, base)?;
                self.validate_expr(rel_name, subtract)
            }
        }
    }
}

/// Complete registry of [`NamespaceSchema`] definitions forming an authorization model.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaRegistry {
    namespaces: BTreeMap<TypeName, NamespaceSchema>,
}

impl SchemaRegistry {
    /// Creates an empty [`SchemaRegistry`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            namespaces: BTreeMap::new(),
        }
    }

    /// Registers a [`NamespaceSchema`].
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::DuplicateNamespace`] if a schema with the same [`TypeName`] is
    /// already present.
    pub fn register(&mut self, schema: NamespaceSchema) -> Result<(), SchemaError> {
        if self.namespaces.contains_key(&schema.name) {
            return Err(SchemaError::DuplicateNamespace {
                namespace: schema.name,
            });
        }
        self.namespaces.insert(schema.name.clone(), schema);
        Ok(())
    }

    /// Builder-style helper registering a [`NamespaceSchema`].
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::DuplicateNamespace`] if the namespace is already registered.
    pub fn with_namespace(mut self, schema: NamespaceSchema) -> Result<Self, SchemaError> {
        self.register(schema)?;
        Ok(self)
    }

    /// Returns the registered [`NamespaceSchema`] for `ty`, if any.
    #[must_use]
    pub fn namespace(&self, ty: &TypeName) -> Option<&NamespaceSchema> {
        self.namespaces.get(ty)
    }

    /// Returns the [`RewriteExpr`] for `(ty, relation)`, if both exist.
    #[must_use]
    pub fn relation(&self, ty: &TypeName, relation: &RelationName) -> Option<&RewriteExpr> {
        self.namespace(ty).and_then(|ns| ns.relation(relation))
    }

    /// Returns a read-only reference to all registered namespaces ordered by [`TypeName`].
    #[must_use]
    pub const fn namespaces(&self) -> &BTreeMap<TypeName, NamespaceSchema> {
        &self.namespaces
    }

    /// Validates every namespace in the registry and verifies cross-namespace
    /// `TupleToUserset::computed` references.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError`] if any namespace fails validation or if any `TupleToUserset`
    /// references a `computed` relation absent from every registered namespace.
    pub fn validate(&self) -> Result<(), SchemaError> {
        let mut defined_relations = BTreeSet::new();
        for ns in self.namespaces.values() {
            ns.validate()?;
            for rel in ns.relations.keys() {
                defined_relations.insert(rel);
            }
        }
        for ns in self.namespaces.values() {
            for (rel_name, expr) in &ns.relations {
                validate_computed_refs(&ns.name, rel_name, expr, &defined_relations)?;
            }
        }
        Ok(())
    }
}

fn validate_computed_refs(
    namespace: &TypeName,
    rel_name: &RelationName,
    expr: &RewriteExpr,
    defined_relations: &BTreeSet<&RelationName>,
) -> Result<(), SchemaError> {
    match expr {
        RewriteExpr::This | RewriteExpr::ComputedUserset(_) => Ok(()),
        RewriteExpr::TupleToUserset { computed, .. } => {
            if !defined_relations.contains(computed) {
                return Err(SchemaError::UnknownComputedRelation {
                    namespace: namespace.clone(),
                    relation: rel_name.clone(),
                    computed: computed.clone(),
                });
            }
            Ok(())
        }
        RewriteExpr::Union(branches) | RewriteExpr::Intersection(branches) => {
            for branch in branches {
                validate_computed_refs(namespace, rel_name, branch, defined_relations)?;
            }
            Ok(())
        }
        RewriteExpr::Exclusion { base, subtract } => {
            validate_computed_refs(namespace, rel_name, base, defined_relations)?;
            validate_computed_refs(namespace, rel_name, subtract, defined_relations)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ty(name: &str) -> TypeName {
        TypeName::new(name).unwrap()
    }

    fn rel(name: &str) -> RelationName {
        RelationName::new(name).unwrap()
    }

    #[test]
    fn valid_hierarchy_schema_with_leaf_principal_validates() {
        let registry = SchemaRegistry::new()
            .with_namespace(NamespaceSchema::new(ty("user")))
            .unwrap()
            .with_namespace(
                NamespaceSchema::new(ty("folder"))
                    .with_relation(rel("viewer"), RewriteExpr::this())
                    .unwrap(),
            )
            .unwrap()
            .with_namespace(
                NamespaceSchema::new(ty("document"))
                    .with_relation(rel("parent"), RewriteExpr::this())
                    .unwrap()
                    .with_relation(rel("owner"), RewriteExpr::this())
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
                    .unwrap(),
            )
            .unwrap();

        assert!(registry.validate().is_ok());
    }

    #[test]
    fn rejects_direct_self_loop_unknown_refs_and_empty_sets() {
        let self_loop = NamespaceSchema::new(ty("document"))
            .with_relation(
                rel("viewer"),
                RewriteExpr::union([RewriteExpr::this(), RewriteExpr::computed(rel("viewer"))]),
            )
            .unwrap();
        assert_eq!(
            self_loop.validate(),
            Err(SchemaError::DirectSelfLoop {
                namespace: ty("document"),
                relation: rel("viewer"),
            })
        );

        let empty_union = NamespaceSchema::new(ty("document"))
            .with_relation(rel("viewer"), RewriteExpr::union([]))
            .unwrap();
        assert_eq!(
            empty_union.validate(),
            Err(SchemaError::EmptySetExpr {
                namespace: ty("document"),
                relation: rel("viewer"),
                kind: "union".to_owned(),
            })
        );

        let empty_inter = NamespaceSchema::new(ty("document"))
            .with_relation(rel("viewer"), RewriteExpr::intersection([]))
            .unwrap();
        assert_eq!(
            empty_inter.validate(),
            Err(SchemaError::EmptySetExpr {
                namespace: ty("document"),
                relation: rel("viewer"),
                kind: "intersection".to_owned(),
            })
        );

        let missing_rel = NamespaceSchema::new(ty("document"))
            .with_relation(rel("viewer"), RewriteExpr::computed(rel("owner")))
            .unwrap();
        assert_eq!(
            missing_rel.validate(),
            Err(SchemaError::UnknownRelation {
                namespace: ty("document"),
                relation: rel("owner"),
            })
        );

        let missing_computed = SchemaRegistry::new()
            .with_namespace(
                NamespaceSchema::new(ty("document"))
                    .with_relation(rel("parent"), RewriteExpr::this())
                    .unwrap()
                    .with_relation(
                        rel("viewer"),
                        RewriteExpr::tuple_to_userset(rel("parent"), rel("nonexistent")),
                    )
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            missing_computed.validate(),
            Err(SchemaError::UnknownComputedRelation {
                namespace: ty("document"),
                relation: rel("viewer"),
                computed: rel("nonexistent"),
            })
        );
    }

    #[test]
    fn allows_mutual_computed_userset_cycle_for_runtime_cycle_breaker() {
        let registry = SchemaRegistry::new()
            .with_namespace(
                NamespaceSchema::new(ty("document"))
                    .with_relation(rel("a"), RewriteExpr::computed(rel("b")))
                    .unwrap()
                    .with_relation(rel("b"), RewriteExpr::computed(rel("a")))
                    .unwrap(),
            )
            .unwrap();
        assert!(registry.validate().is_ok());
    }
}
