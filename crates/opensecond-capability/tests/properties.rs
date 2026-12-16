//! Property-based (`proptest`) security laws for `opensecond-capability`:
//! - monotonic non-widening grant attenuation
//! - fixed-core non-bypassability
//! - 1-byte exact-payload sensitivity and canonical injectivity
//! - single-use and bounded-use linearity (including lineage chains)
//! - revocation dominance over active grants
//! - evaluation determinism across repeated runs, JSON round-trips, and insertion orders
//! - `Deny` ("never") dominance over grants and scoped rules at every level
//! - scoped rules never loosening the fixed core, and the strictness join semilattice
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::BTreeSet;

use opensecond_capability::{
    ActionGroup, AttachmentDigest, AttenuationSpec, Authority, Authorization, BudgetCap,
    CapabilityError, CapabilityGrant, CurrencyCode, Decision, DenyReason, EffectClass,
    EffectRequest, GrantId, MoneyAmount, PeriodKey, PolicyAction, PolicyScope, PolicyTable,
    PrincipalId, ReferenceMonitor, ResourceId, ScopeConstraint, ScopeId, UseLimit, target_matches,
    target_pattern_is_narrower,
};
use proptest::prelude::*;

fn arb_principal() -> impl Strategy<Value = PrincipalId> {
    "[a-z][a-z0-9_-]{1,10}".prop_map(|s| PrincipalId::new(s).unwrap())
}

fn arb_scope_id() -> impl Strategy<Value = ScopeId> {
    "[a-zA-Z0-9][a-zA-Z0-9._:/-]{1,12}".prop_map(|s| {
        let clean = s.replace("..", "ab");
        ScopeId::new(clean).unwrap()
    })
}

fn arb_non_fixed_class() -> impl Strategy<Value = EffectClass> {
    prop_oneof![
        Just(EffectClass::Read),
        Just(EffectClass::LocalCompute),
        Just(EffectClass::WorkspaceWrite),
        Just(EffectClass::ExternalCreate),
        Just(EffectClass::ExternalSend),
        Just(EffectClass::PublicPublish),
        Just(EffectClass::CodePush),
        Just(EffectClass::CodeMerge),
        Just(EffectClass::Deploy),
    ]
}

fn arb_fixed_core_class() -> impl Strategy<Value = EffectClass> {
    prop_oneof![
        Just(EffectClass::SecretAccess),
        Just(EffectClass::Payment),
        Just(EffectClass::Credential),
        Just(EffectClass::AccountSecurity),
    ]
}

fn arb_authority() -> impl Strategy<Value = Authority> {
    prop_oneof![
        Just(Authority::Owner),
        arb_principal().prop_map(Authority::Issuer),
        Just(Authority::Autonomous),
    ]
}

fn arb_safe_word() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("status".to_owned()),
        Just("build".to_owned()),
        Just("green".to_owned()),
        Just("report".to_owned()),
        Just("update".to_owned()),
        Just("deploy".to_owned()),
        Just("artifact".to_owned()),
        Just("note".to_owned()),
    ]
}

fn arb_non_fixed_request(
    actor: PrincipalId,
    scope_id: Option<ScopeId>,
) -> impl Strategy<Value = EffectRequest> {
    (
        arb_non_fixed_class(),
        "[a-z]{2,8}/[a-z]{2,8}:[a-z]{2,6}",
        arb_safe_word(),
        prop::option::of(arb_safe_word()),
    )
        .prop_map(move |(class, target, summary, text)| EffectRequest {
            actor: actor.clone(),
            declared_class: class,
            target,
            summary,
            text,
            scope_id: scope_id.clone(),
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        })
}

fn arb_pattern_char() -> impl Strategy<Value = char> {
    prop_oneof![Just('a'), Just('b'), Just('c'), Just('*')]
}

fn arb_non_bare_pattern() -> impl Strategy<Value = String> {
    prop::collection::vec(arb_pattern_char(), 2..8).prop_filter_map(
        "must contain literal",
        |chars| {
            if chars.iter().any(|c| *c != '*') {
                Some(chars.into_iter().collect())
            } else {
                None
            }
        },
    )
}

proptest! {
    #[test]
    fn glob_containment_implies_language_inclusion(
        parent in arb_non_bare_pattern(),
        child in arb_non_bare_pattern(),
        samples in prop::collection::vec("[abc]{0,8}", 1..12),
    ) {
        if target_pattern_is_narrower(&parent, &child) {
            for s in samples {
                if target_matches(&child, &s) {
                    prop_assert!(
                        target_matches(&parent, &s),
                        "parent `{parent}` missed `{s}` matched by narrower child `{child}`"
                    );
                }
            }
        }
    }

    #[test]
    fn monotonic_attenuation_never_widens_coverage(
        actor in arb_principal(),
        other_actor in arb_principal(),
        scope_id in arb_scope_id(),
        parent_start in 100_u64..1_000,
        parent_len in 50_u64..1_000,
        child_offset in 0_u64..49,
        child_len in 1_u64..400,
        parent_cap in 1_u32..10,
        child_cap in 1_u32..10,
        parent_classes in prop::collection::btree_set(arb_non_fixed_class(), 1..=5),
        child_classes in prop::collection::btree_set(arb_non_fixed_class(), 1..=5),
        req_class in arb_non_fixed_class(),
        req_time in 50_u64..2_200,
        req_uses_scope in any::<bool>(),
    ) {
        let parent_end = parent_start + parent_len;
        let child_start = parent_start + child_offset;
        let child_end = child_start + child_len;

        let parent = CapabilityGrant::new(
            GrantId::new("g-parent").unwrap(),
            actor.clone(),
            Authority::Owner,
            parent_start,
            parent_end,
            ScopeConstraint::JobScope {
                scope_id: scope_id.clone(),
                allowed_classes: parent_classes,
            },
            UseLimit::Bounded(parent_cap),
            None,
        ).unwrap();

        let child_res = parent.attenuate(AttenuationSpec {
            grant_id: GrantId::new("g-child").unwrap(),
            subject: None,
            issuer: None,
            issued_at: child_start,
            expires_at: child_end,
            scope: ScopeConstraint::JobScope {
                scope_id: scope_id.clone(),
                allowed_classes: child_classes,
            },
            uses: UseLimit::Bounded(child_cap),
        });

        let should_succeed = child_start >= parent_start
            && child_end <= parent_end
            && child_cap <= parent_cap
            && matches!(&parent.scope, ScopeConstraint::JobScope { .. });
        let child_subset = match (&child_res, &parent.scope) {
            (Ok(c), ScopeConstraint::JobScope { allowed_classes: pc, .. }) => {
                if let ScopeConstraint::JobScope { allowed_classes: cc, .. } = &c.scope {
                    cc.is_subset(pc)
                } else {
                    false
                }
            }
            _ => false,
        };

        if let Ok(child) = &child_res {
            prop_assert!(should_succeed && child_subset);
            let req = EffectRequest {
                actor: if req_uses_scope { actor } else { other_actor },
                declared_class: req_class,
                target: "example/target".to_owned(),
                summary: "safe summary".to_owned(),
                text: Some("safe body".to_owned()),
                scope_id: req_uses_scope.then_some(scope_id),
                money: None,
                attachments: Vec::new(),
                resource: None,
                action_group: None,
            };
            if child.covers_request(&req, req_time) {
                prop_assert!(parent.covers_request(&req, req_time));
            }
        }
    }

    #[test]
    fn fixed_core_is_non_bypassable_across_policies_and_grants(
        actor in arb_principal(),
        issuer_id in arb_principal(),
        fixed_class in arb_fixed_core_class(),
        attempted_auth in arb_authority(),
        scope_id in arb_scope_id(),
        now in 1_000_u64..10_000,
    ) {
        let mut policy = PolicyTable::new();
        if attempted_auth != Authority::Owner {
            prop_assert!(policy.set_rule(fixed_class.clone(), attempted_auth.clone()).is_err());
        }
        prop_assert_eq!(policy.effective_authority(&actor, &fixed_class), Authority::Owner);

        let mut monitor = ReferenceMonitor::new(policy).unwrap();
        let req = EffectRequest {
            actor: actor.clone(),
            declared_class: fixed_class,
            target: "vault/root".to_owned(),
            summary: "sensitive operation".to_owned(),
            text: None,
            scope_id: Some(scope_id.clone()),
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };

        // Broad JobScope cannot cover fixed-core even when containing all non-fixed classes.
        let job_grant = CapabilityGrant::new(
            GrantId::new("g-job").unwrap(),
            actor.clone(),
            Authority::Owner,
            500,
            20_000,
            ScopeConstraint::JobScope {
                scope_id,
                allowed_classes: BTreeSet::from([
                    EffectClass::Read,
                    EffectClass::ExternalSend,
                    EffectClass::PublicPublish,
                ]),
            },
            UseLimit::Unlimited,
            None,
        ).unwrap();
        monitor.add_grant(job_grant).unwrap();

        // Non-owner or multi-use ExactPayload grant cannot cover fixed-core.
        let non_owner_exact = CapabilityGrant::new(
            GrantId::new("g-issuer").unwrap(),
            actor.clone(),
            Authority::Issuer(issuer_id),
            500,
            20_000,
            ScopeConstraint::ExactPayload(req.payload_digest()),
            UseLimit::SingleUse,
            None,
        ).unwrap();
        monitor.add_grant(non_owner_exact).unwrap();

        let multi_use_exact = CapabilityGrant::new(
            GrantId::new("g-multi").unwrap(),
            actor.clone(),
            Authority::Owner,
            500,
            20_000,
            ScopeConstraint::ExactPayload(req.payload_digest()),
            UseLimit::Bounded(2),
            None,
        ).unwrap();
        monitor.add_grant(multi_use_exact).unwrap();

        // Attenuated ExactPayload grant cannot cover fixed-core.
        let base_exact = CapabilityGrant::new(
            GrantId::new("g-base-exact").unwrap(),
            actor,
            Authority::Owner,
            500,
            20_000,
            ScopeConstraint::ExactPayload(req.payload_digest()),
            UseLimit::Bounded(2),
            None,
        ).unwrap();
        let child_exact = base_exact.attenuate(AttenuationSpec {
            grant_id: GrantId::new("g-child-exact").unwrap(),
            subject: None,
            issuer: None,
            issued_at: 500,
            expires_at: 20_000,
            scope: ScopeConstraint::ExactPayload(req.payload_digest()),
            uses: UseLimit::SingleUse,
        }).unwrap();
        monitor.add_grant(child_exact).unwrap();

        prop_assert!(matches!(monitor.evaluate(&req, now), Decision::Elevate(_)));
    }

    #[test]
    fn local_compute_never_falsely_raises_on_hard_prose(
        actor in arb_principal(),
        prefix in "[a-z ]{0,12}",
        hard in prop_oneof![
            Just("password"),
            Just("pay $50"),
            Just("api key"),
            Just("2FA"),
            Just("close my account"),
            Just("secret"),
        ],
        suffix in "[a-z ]{0,12}",
    ) {
        let req = EffectRequest {
            actor,
            declared_class: EffectClass::LocalCompute,
            target: "local/sandbox".to_owned(),
            summary: format!("{prefix} {hard} {suffix}"),
            text: Some(format!("code note: {hard}")),
            scope_id: None,
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };
        prop_assert_eq!(req.effective_class(), EffectClass::LocalCompute);
    }

    #[test]
    fn one_byte_mutation_changes_payload_digest_and_attachment_order_does_not(
        actor in arb_principal(),
        scope_id in arb_scope_id(),
        text_bytes in prop::collection::vec(any::<u8>(), 1..32),
        flip_idx in any::<prop::sample::Index>(),
        flip_mask in 1_u8..=255,
        att1 in prop::collection::vec(any::<u8>(), 0..32),
        att2 in prop::collection::vec(any::<u8>(), 0..32),
    ) {
        let text1 = String::from_utf8_lossy(&text_bytes).into_owned();
        let mut mutated_vec = text_bytes;
        let idx = flip_idx.index(mutated_vec.len());
        mutated_vec[idx] ^= flip_mask;
        let text2 = String::from_utf8_lossy(&mutated_vec).into_owned();
        prop_assume!(text1 != text2);

        let a1 = AttachmentDigest::of("one.bin", &att1);
        let a2 = AttachmentDigest::of("two.bin", &att2);

        let r1 = EffectRequest {
            actor: actor.clone(),
            declared_class: EffectClass::ExternalSend,
            target: "team/chat".to_owned(),
            summary: "status update".to_owned(),
            text: Some(text1),
            scope_id: Some(scope_id.clone()),
            money: None,
            attachments: vec![a1.clone(), a2.clone()],
            resource: None,
            action_group: None,
        };
        let r1_swapped = EffectRequest {
            attachments: vec![a2, a1],
            ..r1.clone()
        };
        let r2 = EffectRequest {
            actor,
            declared_class: EffectClass::ExternalSend,
            target: "team/chat".to_owned(),
            summary: "status update".to_owned(),
            text: Some(text2),
            scope_id: Some(scope_id),
            money: None,
            attachments: r1.attachments.clone(),
            resource: None,
            action_group: None,
        };

        prop_assert_eq!(r1.canonical_bytes(), r1_swapped.canonical_bytes());
        prop_assert_eq!(r1.payload_digest(), r1_swapped.payload_digest());
        prop_assert_ne!(r1.canonical_bytes(), r2.canonical_bytes());
        prop_assert_ne!(r1.payload_digest(), r2.payload_digest());
    }

    #[test]
    fn single_use_and_bounded_lineage_linearity(
        actor in arb_principal(),
        scope_id in arb_scope_id(),
        parent_cap in 1_u32..5,
        children_count in 2_usize..7,
    ) {
        let mut policy = PolicyTable::new();
        policy.set_rule(EffectClass::ExternalSend, Authority::Owner).unwrap();
        let mut monitor = ReferenceMonitor::new(policy).unwrap();

        let req = EffectRequest {
            actor: actor.clone(),
            declared_class: EffectClass::ExternalSend,
            target: "channel/general".to_owned(),
            summary: "build update".to_owned(),
            text: Some("All checks passed.".to_owned()),
            scope_id: Some(scope_id.clone()),
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };

        let parent = CapabilityGrant::new(
            GrantId::new("g-parent").unwrap(),
            actor,
            Authority::Owner,
            100,
            1_000,
            ScopeConstraint::JobScope {
                scope_id,
                allowed_classes: BTreeSet::from([EffectClass::ExternalSend]),
            },
            UseLimit::Bounded(parent_cap),
            None,
        ).unwrap();

        let mut child_ids = Vec::new();
        for i in 0..children_count {
            let cid = GrantId::new(format!("g-child-{i}")).unwrap();
            let child = parent
                .attenuate_to_request(cid.clone(), &req, 150, 900, UseLimit::SingleUse)
                .unwrap();
            child_ids.push(cid);
            monitor.add_grant(child).unwrap();
        }
        monitor.add_grant(parent).unwrap();

        let mut committed = 0_u32;
        for cid in &child_ids {
            if monitor.commit_use(cid, 200).is_ok() {
                committed += 1;
                // Second use on the same SingleUse child always fails.
                prop_assert!(monitor.commit_use(cid, 201).is_err());
            }
        }
        prop_assert_eq!(committed, parent_cap.min(u32::try_from(children_count).unwrap()));
    }

    #[test]
    fn revocation_always_dominates_active_grants_and_policies(
        actor in arb_principal(),
        scope_id in arb_scope_id(),
        mode in 0_u8..4,
    ) {
        let mut policy = PolicyTable::new();
        policy.set_rule(EffectClass::WorkspaceWrite, Authority::Autonomous).unwrap();
        let mut monitor = ReferenceMonitor::new(policy).unwrap();

        let request = EffectRequest {
            actor: actor.clone(),
            declared_class: EffectClass::WorkspaceWrite,
            target: "repo/src/lib.rs".to_owned(),
            summary: "format module".to_owned(),
            text: None,
            scope_id: Some(scope_id.clone()),
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };

        let parent = CapabilityGrant::new(
            GrantId::new("g-parent").unwrap(),
            actor.clone(),
            Authority::Owner,
            100,
            1_000,
            ScopeConstraint::JobScope {
                scope_id: scope_id.clone(),
                allowed_classes: BTreeSet::from([EffectClass::WorkspaceWrite]),
            },
            UseLimit::Unlimited,
            None,
        ).unwrap();
        let child = parent
            .attenuate_to_request(
                GrantId::new("g-child").unwrap(),
                &request,
                120,
                900,
                UseLimit::SingleUse,
            )
            .unwrap();
        let child_id = child.id.clone();
        monitor.add_grant(parent).unwrap();
        monitor.add_grant(child).unwrap();

        match mode {
            0 => {
                // Revoking parent disables descendant child too.
                monitor.revocations_mut().revoke_grant(GrantId::new("g-parent").unwrap());
                prop_assert!(monitor.commit_use(&child_id, 200).is_err());
                if let Decision::Allow(auth) = monitor.evaluate(&request, 200) {
                    let is_grant = matches!(auth, Authorization::Grant { .. });
                    prop_assert!(!is_grant);
                }
            }
            1 => {
                monitor.revocations_mut().revoke_issued_before(200);
                prop_assert!(monitor.commit_use(&child_id, 250).is_err());
            }
            2 => {
                monitor.revocations_mut().revoke_scope(scope_id);
                prop_assert!(matches!(
                    monitor.evaluate(&request, 200),
                    Decision::Deny(DenyReason::Revoked(_))
                ));
                prop_assert!(monitor.commit_use(&child_id, 200).is_err());
            }
            _ => {
                monitor.revocations_mut().revoke_principal(actor);
                prop_assert!(matches!(
                    monitor.evaluate(&request, 200),
                    Decision::Deny(DenyReason::Revoked(_))
                ));
                prop_assert!(monitor.commit_use(&child_id, 200).is_err());
            }
        }
    }

    #[test]
    fn evaluation_is_deterministic_across_roundtrip_and_grant_insertion_order(
        actor in arb_principal(),
        scope_id in arb_scope_id(),
        req in Just(())
            .prop_flat_map(|()| arb_non_fixed_request(
                PrincipalId::new("worker-det").unwrap(),
                Some(ScopeId::new("job:det").unwrap()),
            )),
        cap_cents in 1_000_u64..10_000,
        now in 1_800_000_000_u64..1_800_050_000,
    ) {
        let mut policy = PolicyTable::new();
        policy.set_rule(EffectClass::Read, Authority::Autonomous).unwrap();
        policy.set_rule(EffectClass::ExternalSend, Authority::Owner).unwrap();

        let g1 = CapabilityGrant::new(
            GrantId::new("g-standing").unwrap(),
            req.actor.clone(),
            Authority::Owner,
            1_800_000_000,
            1_800_100_000,
            ScopeConstraint::Standing {
                target: "*/*:*".to_owned(),
                allowed_classes: BTreeSet::from([EffectClass::ExternalSend, EffectClass::Deploy]),
            },
            UseLimit::Bounded(5),
            None,
        ).unwrap();
        let g2 = CapabilityGrant::new(
            GrantId::new("g-job").unwrap(),
            req.actor.clone(),
            Authority::Owner,
            1_800_000_000,
            1_800_100_000,
            ScopeConstraint::JobScope {
                scope_id: scope_id.clone(),
                allowed_classes: BTreeSet::from([EffectClass::ExternalSend]),
            },
            UseLimit::Bounded(2),
            None,
        ).unwrap();
        let _ = (actor, PeriodKey::month_utc(now).unwrap());

        let mut m_fwd = ReferenceMonitor::new(policy.clone()).unwrap();
        m_fwd.budget_mut().set_cap(
            req.actor.clone(),
            BudgetCap::new(cap_cents, CurrencyCode::new("USD").unwrap()),
        );
        m_fwd.add_grant(g1.clone()).unwrap();
        m_fwd.add_grant(g2.clone()).unwrap();

        let mut m_rev = ReferenceMonitor::new(policy).unwrap();
        m_rev.budget_mut().set_cap(
            req.actor.clone(),
            BudgetCap::new(cap_cents, CurrencyCode::new("USD").unwrap()),
        );
        m_rev.add_grant(g2).unwrap();
        m_rev.add_grant(g1).unwrap();

        let d1 = m_fwd.evaluate(&req, now);
        let d2 = m_fwd.evaluate(&req, now);
        let d3 = m_rev.evaluate(&req, now);
        prop_assert_eq!(&d1, &d2);
        prop_assert_eq!(&d1, &d3);

        let serialized = serde_json::to_string(&m_fwd).unwrap();
        let roundtripped: ReferenceMonitor = serde_json::from_str(&serialized).unwrap();
        prop_assert_eq!(roundtripped.evaluate(&req, now), d1);
    }

    #[test]
    fn budget_cap_dominates_even_owner_exact_payload_grant(
        actor in arb_principal(),
        cap_minor in 0_u64..10_000,
        over_delta in 1_u64..10_000,
        now in 1_800_000_000_u64..1_800_050_000,
    ) {
        let usd = CurrencyCode::new("USD").unwrap();
        let mut monitor = ReferenceMonitor::new(PolicyTable::new()).unwrap();
        monitor.budget_mut().set_cap(actor.clone(), BudgetCap::new(cap_minor, usd.clone()));

        let req = EffectRequest {
            actor: actor.clone(),
            declared_class: EffectClass::Payment,
            target: "billing.example/charge".to_owned(),
            summary: "invoice charge".to_owned(),
            text: None,
            scope_id: None,
            money: Some(MoneyAmount::new(cap_minor + over_delta, usd)),
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };
        let exact = CapabilityGrant::new(
            GrantId::new("g-pay").unwrap(),
            actor,
            Authority::Owner,
            now - 10,
            now + 1_000,
            ScopeConstraint::ExactPayload(req.payload_digest()),
            UseLimit::SingleUse,
            None,
        ).unwrap();
        monitor.add_grant(exact).unwrap();

        let denied = matches!(
            monitor.evaluate(&req, now),
            Decision::Deny(DenyReason::BudgetExceeded(_))
        );
        prop_assert!(denied);
    }
}

fn arb_resource() -> impl Strategy<Value = ResourceId> {
    prop_oneof![
        Just("connection:home-assistant"),
        Just("connection:garage-hub"),
        Just("repo:acme/site"),
    ]
    .prop_map(|s| ResourceId::new(s).unwrap())
}

fn arb_action_group() -> impl Strategy<Value = ActionGroup> {
    prop_oneof![
        Just("lights"),
        Just("lock_door"),
        Just("change_automations"),
    ]
    .prop_map(|s| ActionGroup::new(s).unwrap())
}

fn arb_action() -> impl Strategy<Value = PolicyAction> {
    prop_oneof![
        arb_authority().prop_map(PolicyAction::Require),
        Just(PolicyAction::Deny),
    ]
}

fn arb_any_class() -> impl Strategy<Value = EffectClass> {
    prop_oneof![arb_non_fixed_class(), arb_fixed_core_class()]
}

fn arb_scope() -> impl Strategy<Value = PolicyScope> {
    (
        prop::option::of(arb_resource()),
        prop::option::of(arb_action_group()),
        prop::option::of(arb_any_class()),
    )
        .prop_filter_map("scope must name a resource or group", |(r, g, e)| {
            (r.is_some() || g.is_some()).then_some(PolicyScope {
                resource: r,
                action_group: g,
                effect: e,
            })
        })
}

/// A policy table built from arbitrary global and scoped rules, keeping only the valid ones.
fn arb_policy() -> impl Strategy<Value = PolicyTable> {
    (
        prop::collection::vec((arb_any_class(), arb_action()), 0..6),
        prop::collection::vec((arb_scope(), arb_action()), 0..8),
    )
        .prop_map(|(globals, scoped)| {
            let mut table = PolicyTable::new();
            for (class, action) in globals {
                let _ = table.set_action(class, action);
            }
            for (scope, action) in scoped {
                let _ = table.set_scoped_rule(scope, action);
            }
            table
        })
}

fn owner_grants_for(req: &EffectRequest, monitor: &mut ReferenceMonitor) {
    let digest = req.payload_digest();
    let exact = CapabilityGrant::new(
        GrantId::new("g-exact").unwrap(),
        req.actor.clone(),
        Authority::Owner,
        1,
        u64::MAX - 1,
        ScopeConstraint::ExactPayload(digest),
        UseLimit::SingleUse,
        None,
    )
    .unwrap();
    monitor.add_grant(exact).unwrap();
    if let Some(scope_id) = &req.scope_id {
        let job = CapabilityGrant::new(
            GrantId::new("g-job").unwrap(),
            req.actor.clone(),
            Authority::Owner,
            1,
            u64::MAX - 1,
            ScopeConstraint::JobScope {
                scope_id: scope_id.clone(),
                allowed_classes: BTreeSet::from([req.declared_class.clone()]),
            },
            UseLimit::Unlimited,
            None,
        );
        if let Ok(job) = job {
            monitor.add_grant(job).unwrap();
        }
    }
}

proptest! {
    #[test]
    fn never_rules_dominate_every_grant_and_scope(
        actor in arb_principal(),
        class in arb_any_class(),
        resource in arb_resource(),
        group in arb_action_group(),
        scope_id in arb_scope_id(),
        policy in arb_policy(),
        deny_level in 0_u8..4,
        now in 1_000_u64..10_000,
    ) {
        let mut policy = policy;
        let deny_scope = match deny_level {
            0 => None,
            1 => Some(PolicyScope::resource(resource.clone())),
            2 => Some(PolicyScope::action_group(group.clone())),
            _ => Some(PolicyScope::resource(resource.clone()).with_action_group(group.clone())),
        };
        match &deny_scope {
            None => policy.set_deny(class.clone()).unwrap(),
            Some(scope) => policy.set_scoped_rule(scope.clone(), PolicyAction::Deny).unwrap(),
        }

        let req = EffectRequest {
            actor,
            declared_class: class,
            target: "house/main-floor".to_owned(),
            summary: "status".to_owned(),
            text: None,
            scope_id: Some(scope_id),
            money: None,
            attachments: Vec::new(),
            resource: Some(resource),
            action_group: Some(group),
        };
        let mut monitor = ReferenceMonitor::new(policy).unwrap();
        owner_grants_for(&req, &mut monitor);

        let decision = monitor.evaluate(&req, now);
        prop_assert!(
            matches!(decision, Decision::Deny(DenyReason::Never(_))),
            "{decision:?}"
        );
        let forged = Authorization::Grant {
            grant_id: GrantId::new("g-exact").unwrap(),
            effective_class: req.effective_class(),
            payload_digest: req.payload_digest(),
        };
        prop_assert!(matches!(
            monitor.commit_authorized_effect(&req, &forged, now),
            Err(CapabilityError::PolicyDenied(_))
        ));
    }

    #[test]
    fn scoped_rules_never_loosen_the_fixed_core(
        actor in arb_principal(),
        class in arb_fixed_core_class(),
        resource in prop::option::of(arb_resource()),
        group in prop::option::of(arb_action_group()),
        policy in arb_policy(),
        now in 1_000_u64..10_000,
    ) {
        let req = EffectRequest {
            actor: actor.clone(),
            declared_class: class.clone(),
            target: "vault/root".to_owned(),
            summary: "sensitive operation".to_owned(),
            text: None,
            scope_id: None,
            money: None,
            attachments: Vec::new(),
            resource: resource.clone(),
            action_group: group.clone(),
        };
        match policy.resolve(&actor, &class, resource.as_ref(), group.as_ref()) {
            Ok(authority) => prop_assert_eq!(authority, Authority::Owner),
            Err(denial) => prop_assert_eq!(denial.effective_class, class),
        }
        let monitor = ReferenceMonitor::new(policy).unwrap();
        prop_assert!(!matches!(monitor.evaluate(&req, now), Decision::Allow(_)));
    }

    #[test]
    fn policy_action_strictness_is_a_join_semilattice(
        a in arb_action(),
        b in arb_action(),
        c in arb_action(),
    ) {
        prop_assert!(a.is_at_least_as_strict_as(&a));
        let ab = a.clone().stricter(b.clone());
        prop_assert!(ab.is_at_least_as_strict_as(&a));
        prop_assert!(ab.is_at_least_as_strict_as(&b));
        prop_assert_eq!(&ab, &b.clone().stricter(a.clone()));
        prop_assert_eq!(
            ab.stricter(c.clone()),
            a.stricter(b.stricter(c))
        );
    }

    #[test]
    fn policy_tables_round_trip_through_json_with_identical_resolution(
        policy in arb_policy(),
        actor in arb_principal(),
        class in arb_any_class(),
        resource in prop::option::of(arb_resource()),
        group in prop::option::of(arb_action_group()),
    ) {
        let json = serde_json::to_string(&policy).unwrap();
        let back: PolicyTable = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(&back, &policy);
        prop_assert_eq!(
            back.resolve(&actor, &class, resource.as_ref(), group.as_ref()),
            policy.resolve(&actor, &class, resource.as_ref(), group.as_ref())
        );
    }
}
