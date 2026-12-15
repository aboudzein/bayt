//! Property-based (`proptest`) formal `ReBAC` laws for `opensecond-rebac`:
//! 1. Exclusion dominance (`blocked` always overrides positive access)
//! 2. Cycle termination within configured depth/node bounds
//! 3. New-Enemy `Zookie` monotonicity (`StaleSnapshot` whenever `revision < min_zookie`)
//! 4. Witness soundness (`allowed == witness.is_some()` & every referenced tuple exists in store)
//! 5. `list_objects` <-> `check` equivalence
//! 6. Share-link use linearity & revocation
//! 7. Evaluation determinism across insertion orders and JSON round-trips
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::BTreeSet;

use opensecond_rebac::{
    CheckError, EvalConfig, Evaluator, NamespaceSchema, ObjectRef, RelationName, RewriteExpr,
    SchemaRegistry, ShareError, ShareGrant, ShareGrantSpec, ShareLedger, ShareTokenId,
    SnapshotView, SubjectRef, TupleKey, TupleStore, TypeName, Zookie, hash_share_token,
    redeem_share, revoke_object_shares, revoke_share,
};
use proptest::prelude::*;

fn ty(name: &str) -> TypeName {
    TypeName::new(name).unwrap()
}

fn rel(name: &str) -> RelationName {
    RelationName::new(name).unwrap()
}

fn user_obj(idx: u8) -> ObjectRef {
    ObjectRef::from_parts("user", format!("u{idx}")).unwrap()
}

fn user_subj(idx: u8) -> SubjectRef {
    SubjectRef::Direct(user_obj(idx))
}

fn group_obj(idx: u8) -> ObjectRef {
    ObjectRef::from_parts("group", format!("g{idx}")).unwrap()
}

fn folder_obj(idx: u8) -> ObjectRef {
    ObjectRef::from_parts("folder", format!("f{idx}")).unwrap()
}

fn doc_obj(idx: u8) -> ObjectRef {
    ObjectRef::from_parts("document", format!("d{idx}")).unwrap()
}

fn build_rich_schema() -> SchemaRegistry {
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
                .with_relation(rel("approver"), RewriteExpr::this())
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
                        RewriteExpr::computed(rel("approver")),
                    ]),
                )
                .unwrap(),
        )
        .unwrap()
}

#[derive(Clone, Debug)]
enum TupleTemplate {
    DocViewerUser(u8, u8),
    DocViewerWildcard(u8),
    DocViewerGroup(u8, u8),
    DocOwnerUser(u8, u8),
    DocApproverUser(u8, u8),
    DocBlockedUser(u8, u8),
    DocBlockedGroup(u8, u8),
    DocParentFolder(u8, u8),
    FolderViewerUser(u8, u8),
    FolderViewerGroup(u8, u8),
    FolderParentFolder(u8, u8),
    GroupMemberUser(u8, u8),
    GroupMemberGroup(u8, u8),
}

impl TupleTemplate {
    fn into_tuple(self) -> TupleKey {
        match self {
            Self::DocViewerUser(d, u) => TupleKey::new(doc_obj(d), rel("viewer"), user_subj(u)),
            Self::DocViewerWildcard(d) => {
                TupleKey::new(doc_obj(d), rel("viewer"), SubjectRef::Wildcard(ty("user")))
            }
            Self::DocViewerGroup(d, g) => TupleKey::new(
                doc_obj(d),
                rel("viewer"),
                SubjectRef::Userset {
                    object: group_obj(g),
                    relation: rel("member"),
                },
            ),
            Self::DocOwnerUser(d, u) => TupleKey::new(doc_obj(d), rel("owner"), user_subj(u)),
            Self::DocApproverUser(d, u) => TupleKey::new(doc_obj(d), rel("approver"), user_subj(u)),
            Self::DocBlockedUser(d, u) => TupleKey::new(doc_obj(d), rel("blocked"), user_subj(u)),
            Self::DocBlockedGroup(d, g) => TupleKey::new(
                doc_obj(d),
                rel("blocked"),
                SubjectRef::Userset {
                    object: group_obj(g),
                    relation: rel("member"),
                },
            ),
            Self::DocParentFolder(d, f) => {
                TupleKey::new(doc_obj(d), rel("parent"), SubjectRef::Direct(folder_obj(f)))
            }
            Self::FolderViewerUser(f, u) => {
                TupleKey::new(folder_obj(f), rel("viewer"), user_subj(u))
            }
            Self::FolderViewerGroup(f, g) => TupleKey::new(
                folder_obj(f),
                rel("viewer"),
                SubjectRef::Userset {
                    object: group_obj(g),
                    relation: rel("member"),
                },
            ),
            Self::FolderParentFolder(f1, f2) => TupleKey::new(
                folder_obj(f1),
                rel("parent"),
                SubjectRef::Direct(folder_obj(f2)),
            ),
            Self::GroupMemberUser(g, u) => TupleKey::new(group_obj(g), rel("member"), user_subj(u)),
            Self::GroupMemberGroup(g1, g2) => TupleKey::new(
                group_obj(g1),
                rel("member"),
                SubjectRef::Userset {
                    object: group_obj(g2),
                    relation: rel("member"),
                },
            ),
        }
    }
}

fn arb_tuple_template() -> impl Strategy<Value = TupleTemplate> {
    prop_oneof![
        (0_u8..4, 0_u8..5).prop_map(|(d, u)| TupleTemplate::DocViewerUser(d, u)),
        (0_u8..4).prop_map(TupleTemplate::DocViewerWildcard),
        (0_u8..4, 0_u8..4).prop_map(|(d, g)| TupleTemplate::DocViewerGroup(d, g)),
        (0_u8..4, 0_u8..5).prop_map(|(d, u)| TupleTemplate::DocOwnerUser(d, u)),
        (0_u8..4, 0_u8..5).prop_map(|(d, u)| TupleTemplate::DocApproverUser(d, u)),
        (0_u8..4, 0_u8..5).prop_map(|(d, u)| TupleTemplate::DocBlockedUser(d, u)),
        (0_u8..4, 0_u8..4).prop_map(|(d, g)| TupleTemplate::DocBlockedGroup(d, g)),
        (0_u8..4, 0_u8..4).prop_map(|(d, f)| TupleTemplate::DocParentFolder(d, f)),
        (0_u8..4, 0_u8..5).prop_map(|(f, u)| TupleTemplate::FolderViewerUser(f, u)),
        (0_u8..4, 0_u8..4).prop_map(|(f, g)| TupleTemplate::FolderViewerGroup(f, g)),
        (0_u8..4, 0_u8..4).prop_map(|(f1, f2)| TupleTemplate::FolderParentFolder(f1, f2)),
        (0_u8..4, 0_u8..5).prop_map(|(g, u)| TupleTemplate::GroupMemberUser(g, u)),
        (0_u8..4, 0_u8..4).prop_map(|(g1, g2)| TupleTemplate::GroupMemberGroup(g1, g2)),
    ]
}

fn arb_tuples() -> impl Strategy<Value = Vec<TupleKey>> {
    prop::collection::vec(arb_tuple_template(), 0..30)
        .prop_map(|ts| ts.into_iter().map(TupleTemplate::into_tuple).collect())
}

proptest! {
    #[test]
    fn law_1_exclusion_dominance(
        tuples in arb_tuples(),
        u_idx in 0_u8..5,
        d_idx in 0_u8..4,
    ) {
        let schema = build_rich_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let mut store = TupleStore::new();
        let z = store.write(tuples, []).unwrap();

        let subject = user_subj(u_idx);
        let doc = doc_obj(d_idx);

        let is_viewer = eval.check(&store, &subject, &rel("viewer"), &doc, Some(z)).unwrap();
        let is_blocked = eval.check(&store, &subject, &rel("blocked"), &doc, Some(z)).unwrap();
        let can_view = eval.check(&store, &subject, &rel("can_view"), &doc, Some(z)).unwrap();

        if is_blocked.allowed {
            prop_assert!(!can_view.allowed);
            prop_assert!(can_view.witness.is_none());
        }
        prop_assert_eq!(can_view.allowed, is_viewer.allowed && !is_blocked.allowed);

        // Even adding a direct owner tuple cannot bypass an explicit block.
        if is_blocked.allowed {
            let mut store2 = store;
            let z2 = store2.add(TupleKey::new(doc.clone(), rel("owner"), subject.clone())).unwrap();
            let after = eval.check(&store2, &subject, &rel("can_view"), &doc, Some(z2)).unwrap();
            prop_assert!(!after.allowed);
        }
    }

    #[test]
    fn law_2_cycle_termination_within_bounds(
        group_edges in prop::collection::vec((0_u8..5, 0_u8..5), 1..16),
        folder_edges in prop::collection::vec((0_u8..5, 0_u8..5), 1..16),
        doc_parent in 0_u8..5,
        user_target in 0_u8..5,
        max_depth in 1_usize..=12,
        max_nodes in 1_usize..=64,
    ) {
        let schema = build_rich_schema();
        let cfg = EvalConfig::new(max_depth, max_nodes).unwrap();
        let eval = Evaluator::new(&schema, cfg).unwrap();

        let mut store = TupleStore::new();
        let mut tuples = Vec::new();
        for (a, b) in group_edges {
            tuples.push(TupleKey::new(
                group_obj(a),
                rel("member"),
                SubjectRef::Userset { object: group_obj(b), relation: rel("member") },
            ));
        }
        for (a, b) in folder_edges {
            tuples.push(TupleKey::new(
                folder_obj(a),
                rel("parent"),
                SubjectRef::Direct(folder_obj(b)),
            ));
        }
        tuples.push(TupleKey::new(
            doc_obj(0),
            rel("parent"),
            SubjectRef::Direct(folder_obj(doc_parent)),
        ));
        tuples.push(TupleKey::new(
            folder_obj(doc_parent),
            rel("viewer"),
            SubjectRef::Userset { object: group_obj(0), relation: rel("member") },
        ));
        // Add a guaranteed self-loop too.
        tuples.push(TupleKey::new(
            group_obj(0),
            rel("member"),
            SubjectRef::Userset { object: group_obj(0), relation: rel("member") },
        ));
        let z = store.write(tuples, []).unwrap();

        match eval.check(&store, &user_subj(user_target), &rel("can_view"), &doc_obj(0), Some(z)) {
            Ok(outcome) => {
                prop_assert!(outcome.depth_used <= max_depth);
                prop_assert!(outcome.nodes_visited <= max_nodes);
            }
            Err(CheckError::MaxDepthExceeded { max_depth: d, .. }) => {
                prop_assert_eq!(d, max_depth);
            }
            Err(CheckError::MaxNodesExceeded { max_nodes: n }) => {
                prop_assert_eq!(n, max_nodes);
            }
            Err(other) => prop_assert!(false, "unexpected error: {other:?}"),
        }

        match eval.expand(&store, &doc_obj(0), &rel("can_view"), Some(z)) {
            Ok(tree) => {
                prop_assert!(tree.depth_used <= max_depth);
                prop_assert!(tree.nodes_visited <= max_nodes);
            }
            Err(CheckError::MaxDepthExceeded { .. } | CheckError::MaxNodesExceeded { .. }) => {}
            Err(other) => prop_assert!(false, "unexpected expand error: {other:?}"),
        }
    }

    #[test]
    fn law_3_new_enemy_zookie_monotonicity(
        batches in prop::collection::vec(prop::collection::vec(arb_tuple_template(), 1..5), 1..8),
    ) {
        let schema = build_rich_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let mut store = TupleStore::new();
        let mut snapshots = vec![(store.revision(), store.clone())];

        for batch in batches {
            let tuples: Vec<TupleKey> = batch.into_iter().map(TupleTemplate::into_tuple).collect();
            let prev = store.revision();
            let next = store.write(tuples, []).unwrap();
            prop_assert!(next >= prev);
            if next > prev {
                snapshots.push((next, store.clone()));
            }
        }

        let latest_z = store.revision();
        for (idx_old, (old_z, old_snap)) in snapshots.iter().enumerate() {
            // Exact or earlier Zookie succeeds.
            prop_assert!(eval.check(old_snap, &user_subj(0), &rel("can_view"), &doc_obj(0), Some(*old_z)).is_ok());

            // Any newer Zookie fails with StaleSnapshot across check, expand, and list_objects.
            for (new_z, _) in snapshots.iter().skip(idx_old + 1) {
                prop_assert_eq!(
                    eval.check(old_snap, &user_subj(0), &rel("can_view"), &doc_obj(0), Some(*new_z)),
                    Err(CheckError::StaleSnapshot { required: *new_z, actual: *old_z })
                );
                prop_assert_eq!(
                    eval.expand(old_snap, &doc_obj(0), &rel("can_view"), Some(*new_z)),
                    Err(CheckError::StaleSnapshot { required: *new_z, actual: *old_z })
                );
                prop_assert_eq!(
                    eval.list_objects(old_snap, &user_subj(0), &rel("can_view"), &ty("document"), Some(*new_z)),
                    Err(CheckError::StaleSnapshot { required: *new_z, actual: *old_z })
                );
            }
        }

        // Explicitly verify New-Enemy revocation defense: grant -> replica lags -> revoke -> check with latest_z.
        let mut primary = TupleStore::new();
        let grant_t = TupleKey::new(doc_obj(1), rel("viewer"), user_subj(2));
        let _z_grant = primary.add(grant_t.clone()).unwrap();
        let lagging_replica = primary.clone();
        let z_revoke = primary.delete(&grant_t).unwrap();
        prop_assert!(z_revoke > lagging_replica.revision() || latest_z == Zookie::ZERO);

        let stale_matches = matches!(
            eval.check(&lagging_replica, &user_subj(2), &rel("can_view"), &doc_obj(1), Some(z_revoke)),
            Err(CheckError::StaleSnapshot { .. })
        );
        prop_assert!(stale_matches);
        prop_assert!(
            !eval.check(&primary, &user_subj(2), &rel("can_view"), &doc_obj(1), Some(z_revoke))
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn law_4_witness_soundness(tuples in arb_tuples()) {
        let schema = build_rich_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let mut store = TupleStore::new();
        let z = store.write(tuples, []).unwrap();

        let relations = [rel("viewer"), rel("can_view"), rel("can_approve")];
        for d in 0_u8..4 {
            let doc = doc_obj(d);
            for u in 0_u8..5 {
                let subj = user_subj(u);
                for r in &relations {
                    let out = eval.check(&store, &subj, r, &doc, Some(z)).unwrap();
                    prop_assert_eq!(out.allowed, out.witness.is_some());
                    if let Some(w) = out.witness {
                        let refs = w.referenced_tuples();
                        prop_assert!(!refs.is_empty());
                        for t in refs {
                            prop_assert!(store.contains(t), "witness referenced absent tuple: {t}");
                        }
                        let leaves = w.leaf_tuples();
                        prop_assert!(!leaves.is_empty());
                        for t in leaves {
                            prop_assert!(store.contains(t), "witness leaf missing from store: {t}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn law_5_list_objects_check_equivalence(tuples in arb_tuples()) {
        let schema = build_rich_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let mut store = TupleStore::new();
        let z = store.write(tuples, []).unwrap();

        let relations = [rel("viewer"), rel("can_view"), rel("can_approve")];
        for u in 0_u8..5 {
            let subj = user_subj(u);
            for r in &relations {
                let listed = eval
                    .list_objects(&store, &subj, r, &ty("document"), Some(z))
                    .unwrap();

                // Listed objects must be strictly sorted and unique.
                let mut sorted = listed.clone();
                sorted.sort();
                sorted.dedup();
                prop_assert_eq!(&listed, &sorted);

                let listed_set: BTreeSet<ObjectRef> = listed.into_iter().collect();
                for d in 0_u8..5 {
                    let doc = doc_obj(d);
                    let checked = eval.check(&store, &subj, r, &doc, Some(z)).unwrap();
                    prop_assert_eq!(
                        listed_set.contains(&doc),
                        checked.allowed,
                        "mismatch for doc {}, subject {}, relation {}",
                        doc,
                        subj,
                        r
                    );
                }
            }
        }
    }

    #[test]
    fn law_6_share_link_use_linearity_and_revocation(
        max_uses in 1_u32..=6,
        issued_at in 1_000_u64..=2_000,
        ttl in 10_u64..=500,
        actions in prop::collection::vec((0_u8..5, 0_u64..=700, 0_u8..5), 1..20),
    ) {
        let schema = build_rich_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
        let mut ledger = ShareLedger::new();
        let mut store = TupleStore::new();

        let secret = b"share-secret-bytes";
        let wrong_secret = b"wrong-secret-bytes";
        let grant_id = ShareTokenId::new("share-prop-1").unwrap();
        let doc = doc_obj(0);

        let grant = ShareGrant::new(ShareGrantSpec {
            id: grant_id.clone(),
            token_digest: hash_share_token(secret),
            object: doc.clone(),
            granted_relation: rel("viewer"),
            issuer: user_obj(0),
            issued_at,
            expires_at: issued_at + ttl,
            max_uses,
        })
        .unwrap();
        ledger.insert(grant).unwrap();

        let mut successful_uses = 0_u32;
        let mut revoked = false;

        for (kind, delta_t, redeemer_idx) in actions {
            let now = issued_at.saturating_sub(5).saturating_add(delta_t);
            let redeemer = user_obj(redeemer_idx);

            match kind {
                // Wrong token never changes store or ledger.
                0 => {
                    let pre_rev = store.revision();
                    let res = redeem_share(
                        &mut ledger,
                        &mut store,
                        &hash_share_token(wrong_secret),
                        redeemer,
                        now,
                    );
                    prop_assert_eq!(res, Err(ShareError::InvalidToken));
                    prop_assert_eq!(store.revision(), pre_rev);
                }
                // Explicit share revocation.
                1 => {
                    let changed = revoke_share(&mut ledger, &grant_id).unwrap();
                    prop_assert_eq!(changed, !revoked);
                    revoked = true;
                }
                // Object-wide revocation.
                2 => {
                    let count = revoke_object_shares(&mut ledger, &doc);
                    prop_assert_eq!(count, usize::from(!revoked));
                    revoked = true;
                }
                // Valid-token redemption attempt.
                _ => {
                    let res = redeem_share(
                        &mut ledger,
                        &mut store,
                        &hash_share_token(secret),
                        redeemer.clone(),
                        now,
                    );
                    if revoked {
                        prop_assert_eq!(res, Err(ShareError::Revoked { id: grant_id.clone() }));
                    } else if now < issued_at {
                        let is_reg = matches!(res, Err(ShareError::ClockRegression { .. }));
                        prop_assert!(is_reg);
                    } else if now >= issued_at + ttl {
                        let is_exp = matches!(res, Err(ShareError::Expired { .. }));
                        prop_assert!(is_exp);
                    } else if successful_uses >= max_uses {
                        prop_assert_eq!(
                            res,
                            Err(ShareError::UsesExhausted {
                                id: grant_id.clone(),
                                max_uses,
                            })
                        );
                    } else {
                        let ok = res.unwrap();
                        successful_uses += 1;
                        prop_assert_eq!(ok.remaining_uses, max_uses - successful_uses);
                        let check = eval
                            .check(
                                &store,
                                &SubjectRef::Direct(redeemer),
                                &rel("can_view"),
                                &doc,
                                Some(ok.zookie),
                            )
                            .unwrap();
                        prop_assert!(check.allowed);
                    }
                }
            }

            let stored_grant = ledger.get(&grant_id).unwrap();
            prop_assert_eq!(stored_grant.uses_consumed, successful_uses);
            prop_assert!(stored_grant.uses_consumed <= stored_grant.max_uses);
            prop_assert_eq!(stored_grant.revoked, revoked);
        }
    }

    #[test]
    fn law_7_evaluation_determinism(
        tuples in arb_tuples(),
        u_idx in 0_u8..5,
        d_idx in 0_u8..4,
    ) {
        let schema = build_rich_schema();
        let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();

        let mut store_fwd = TupleStore::new();
        let z_fwd = store_fwd.write(tuples.clone(), []).unwrap();

        let mut store_rev = TupleStore::new();
        let rev_tuples: Vec<TupleKey> = tuples.into_iter().rev().collect();
        let z_rev = store_rev.write(rev_tuples, []).unwrap();

        // Serialization round-trip preserves exact tuples and Zookie.
        let json = serde_json::to_string(&store_fwd).unwrap();
        let store_rt: TupleStore = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(&store_fwd, &store_rt);

        let subj = user_subj(u_idx);
        let doc = doc_obj(d_idx);

        let out_fwd = eval
            .check(&store_fwd, &subj, &rel("can_approve"), &doc, Some(z_fwd))
            .unwrap();
        let out_rev = eval
            .check(&store_rev, &subj, &rel("can_approve"), &doc, Some(z_rev))
            .unwrap();
        let out_rt = eval
            .check(&store_rt, &subj, &rel("can_approve"), &doc, Some(z_fwd))
            .unwrap();

        prop_assert_eq!(out_fwd.allowed, out_rev.allowed);
        prop_assert_eq!(&out_fwd.witness, &out_rev.witness);
        prop_assert_eq!(
            out_fwd.witness.as_ref().map(opensecond_rebac::ProofWitness::digest),
            out_rev.witness.as_ref().map(opensecond_rebac::ProofWitness::digest)
        );
        prop_assert_eq!(out_fwd.depth_used, out_rev.depth_used);
        prop_assert_eq!(out_fwd.nodes_visited, out_rev.nodes_visited);
        prop_assert_eq!(out_fwd, out_rt);

        let tree_fwd = eval.expand(&store_fwd, &doc, &rel("can_view"), None).unwrap();
        let tree_rev = eval.expand(&store_rev, &doc, &rel("can_view"), None).unwrap();
        prop_assert_eq!(tree_fwd.root, tree_rev.root);

        let list_fwd = eval
            .list_objects(&store_fwd, &subj, &rel("can_view"), &ty("document"), None)
            .unwrap();
        let list_rev = eval
            .list_objects(&store_rev, &subj, &rel("can_view"), &ty("document"), None)
            .unwrap();
        prop_assert_eq!(list_fwd, list_rev);
    }
}
