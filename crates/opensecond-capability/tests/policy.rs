//! Scenario tests for `Deny` ("never") policy rules and resource/action-group scoped rules:
//! - tightening fixed-core classes (`Payment`) to never, and refusing every loosening
//! - no grant, elevation, or forged authorization bypasses a `Deny`
//! - connection + action-group precedence, specificity, and tie-breaking
//! - serde round trips and backwards-compatible JSON
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::collections::BTreeSet;

use opensecond_capability::{
    ActionGroup, Authority, Authorization, BudgetCap, CapabilityError, CapabilityGrant,
    CurrencyCode, DEFAULT_GRANTED_TTL_SECS, DEFAULT_PENDING_TTL_SECS, Decision, DenyReason,
    EffectClass, EffectRequest, ElevationLifecycle, GrantId, MoneyAmount, PolicyAction,
    PolicyDenial, PolicyError, PolicyScope, PolicyTable, PrincipalId, ReferenceMonitor, ResourceId,
    ScopeConstraint, ScopeId, UseLimit,
};

const NOW: u64 = 1_800_000_000;

fn agent() -> PrincipalId {
    PrincipalId::new("home-agent").unwrap()
}

fn usd() -> CurrencyCode {
    CurrencyCode::new("USD").unwrap()
}

fn home_assistant() -> ResourceId {
    ResourceId::new("connection:home-assistant").unwrap()
}

fn group(name: &str) -> ActionGroup {
    ActionGroup::new(name).unwrap()
}

fn device_control() -> EffectClass {
    EffectClass::custom("device_control").unwrap()
}

fn request(class: EffectClass, summary: &str) -> EffectRequest {
    EffectRequest {
        actor: agent(),
        declared_class: class,
        target: "house/main-floor".to_owned(),
        summary: summary.to_owned(),
        text: None,
        scope_id: None,
        money: None,
        attachments: Vec::new(),
        resource: None,
        action_group: None,
    }
}

fn on_connection(mut req: EffectRequest, resource: ResourceId, action: &str) -> EffectRequest {
    req.resource = Some(resource);
    req.action_group = Some(group(action));
    req
}

fn payment_request() -> EffectRequest {
    let mut req = request(EffectClass::Payment, "pay utility bill");
    "billing.example.com/checkout".clone_into(&mut req.target);
    req.money = Some(MoneyAmount::new(4_200, usd()));
    req
}

fn never(effective_class: EffectClass, scope: Option<PolicyScope>) -> Decision {
    Decision::Deny(DenyReason::Never(PolicyDenial {
        effective_class,
        scope,
    }))
}

fn home_policy() -> PolicyTable {
    let ha = PolicyScope::resource(home_assistant());
    let mut policy = PolicyTable::new();
    policy
        .set_scoped_rule(
            ha.clone().with_action_group(group("lights")),
            PolicyAction::ALLOW,
        )
        .unwrap();
    policy
        .set_scoped_rule(
            ha.clone().with_action_group(group("lock_door")),
            PolicyAction::ASK_OWNER,
        )
        .unwrap();
    policy
        .set_scoped_rule(
            ha.with_action_group(group("change_automations")),
            PolicyAction::Deny,
        )
        .unwrap();
    policy
}

#[test]
fn payment_can_be_tightened_to_never() {
    let mut policy = PolicyTable::new();
    policy.set_deny(EffectClass::Payment).unwrap();
    assert_eq!(
        policy.action(&EffectClass::Payment),
        Some(PolicyAction::Deny)
    );
    assert!(policy.denied().contains(&EffectClass::Payment));

    let mut monitor = ReferenceMonitor::new(policy).unwrap();
    monitor
        .budget_mut()
        .set_cap(agent(), BudgetCap::new(1_000_000, usd()));

    // Structured payment, and outward text the classifier raises to Payment, are both refused.
    assert_eq!(
        monitor.evaluate(&payment_request(), NOW),
        never(EffectClass::Payment, None)
    );
    let mut raised = request(EffectClass::ExternalSend, "note to landlord");
    "landlord@example.com".clone_into(&mut raised.target);
    raised.text = Some("I will pay $1200 for rent today.".to_owned());
    assert_eq!(
        monitor.evaluate(&raised, NOW),
        never(EffectClass::Payment, None)
    );

    // Un-denying is an explicit owner edit back to the fixed-core floor.
    let mut policy = monitor.policy().clone();
    policy
        .set_rule(EffectClass::Payment, Authority::Owner)
        .unwrap();
    monitor.set_policy(policy).unwrap();
    assert!(matches!(
        monitor.evaluate(&payment_request(), NOW),
        Decision::Elevate(_)
    ));
}

#[test]
fn fixed_core_classes_refuse_every_loosening_but_accept_deny() {
    let issuer = Authority::Issuer(PrincipalId::new("household-admin").unwrap());
    for class in [
        EffectClass::Payment,
        EffectClass::Credential,
        EffectClass::SecretAccess,
        EffectClass::AccountSecurity,
    ] {
        let mut policy = PolicyTable::new();
        for weak in [Authority::Autonomous, issuer.clone()] {
            assert!(matches!(
                policy.set_action(class.clone(), PolicyAction::Require(weak.clone())),
                Err(PolicyError::FixedCoreLoosening { .. })
            ));
            let scoped = PolicyScope::resource(home_assistant()).with_effect(class.clone());
            assert!(matches!(
                policy.set_scoped_rule(scoped, PolicyAction::Require(weak)),
                Err(PolicyError::FixedCoreLoosening { .. })
            ));
        }
        policy
            .set_action(class.clone(), PolicyAction::ASK_OWNER)
            .unwrap();
        policy
            .set_action(class.clone(), PolicyAction::Deny)
            .unwrap();
        assert!(policy.rules().is_empty());
        policy
            .set_scoped_rule(
                PolicyScope::resource(home_assistant()).with_effect(class.clone()),
                PolicyAction::Deny,
            )
            .unwrap();
        policy.validate().unwrap();
    }
}

#[test]
fn scoped_allow_cannot_lower_a_fixed_core_effect() {
    let mut monitor = ReferenceMonitor::new(home_policy()).unwrap();
    // The `lights` group is autonomous, but a payment inside it still needs the owner.
    let mut req = on_connection(
        request(device_control(), "smart bulb store"),
        home_assistant(),
        "lights",
    );
    req.money = Some(MoneyAmount::new(1_999, usd()));
    monitor
        .budget_mut()
        .set_cap(agent(), BudgetCap::new(50_000, usd()));
    match monitor.evaluate(&req, NOW) {
        Decision::Elevate(elev) => {
            assert_eq!(elev.effective_class, EffectClass::Payment);
            assert_eq!(elev.required_authority, Authority::Owner);
            assert!(elev.requires_exact_payload && elev.requires_single_use);
        }
        other => panic!("expected Elevate, got {other:?}"),
    }
}

#[test]
fn no_grant_elevation_or_forged_authorization_bypasses_never() {
    let mut monitor = ReferenceMonitor::new(PolicyTable::new()).unwrap();
    monitor
        .budget_mut()
        .set_cap(agent(), BudgetCap::new(1_000_000, usd()));
    let req = payment_request();

    // The owner approved this exact payment before the policy changed to never.
    let Decision::Elevate(elev) = monitor.evaluate(&req, NOW) else {
        panic!("expected Elevate");
    };
    let mut lifecycle =
        ElevationLifecycle::new("elev-pay", elev, NOW, DEFAULT_PENDING_TTL_SECS).unwrap();
    monitor
        .set_policy_action(EffectClass::Payment, PolicyAction::Deny)
        .unwrap();
    let grant = lifecycle
        .grant(
            Authority::Owner,
            GrantId::new("g-pay").unwrap(),
            NOW + 1,
            DEFAULT_GRANTED_TTL_SECS,
        )
        .unwrap();
    monitor.add_grant(grant).unwrap();

    assert_eq!(
        monitor.evaluate(&req, NOW + 2),
        never(EffectClass::Payment, None)
    );

    let forged = Authorization::Grant {
        grant_id: GrantId::new("g-pay").unwrap(),
        effective_class: EffectClass::Payment,
        payload_digest: req.payload_digest(),
    };
    assert_eq!(
        monitor.commit_authorized_effect(&req, &forged, NOW + 2),
        Err(CapabilityError::PolicyDenied(PolicyDenial {
            effective_class: EffectClass::Payment,
            scope: None,
        }))
    );
    // Nothing was consumed or spent.
    assert_eq!(
        monitor
            .get_grant(&GrantId::new("g-pay").unwrap())
            .unwrap()
            .uses_consumed,
        0
    );
}

#[test]
fn connection_and_action_group_rules_set_per_device_defaults() {
    let mut monitor = ReferenceMonitor::new(home_policy()).unwrap();
    let ha = home_assistant();

    let lights = on_connection(
        request(device_control(), "dim lights"),
        ha.clone(),
        "lights",
    );
    let lock = on_connection(
        request(device_control(), "lock front door"),
        ha.clone(),
        "lock_door",
    );
    let automations = on_connection(
        request(device_control(), "edit night routine"),
        ha.clone(),
        "change_automations",
    );

    let Decision::Allow(auth) = monitor.evaluate(&lights, NOW) else {
        panic!("lights should be autonomous");
    };
    assert!(matches!(auth, Authorization::Autonomous { .. }));
    monitor
        .commit_authorized_effect(&lights, &auth, NOW)
        .unwrap();

    match monitor.evaluate(&lock, NOW) {
        Decision::Elevate(elev) => assert_eq!(elev.required_authority, Authority::Owner),
        other => panic!("expected Elevate, got {other:?}"),
    }
    assert_eq!(
        monitor.evaluate(&automations, NOW),
        never(
            device_control(),
            Some(PolicyScope::resource(ha.clone()).with_action_group(group("change_automations")))
        )
    );

    // The same action group on another connection falls back to the fail-closed global rule.
    let other = on_connection(
        request(device_control(), "dim lights"),
        ResourceId::new("connection:garage-hub").unwrap(),
        "lights",
    );
    assert!(matches!(
        monitor.evaluate(&other, NOW),
        Decision::Elevate(_)
    ));

    // A broad owner job grant authorizes the ask-first door lock, but never the denied group.
    let job = ScopeId::new("job:evening").unwrap();
    let grant = CapabilityGrant::new(
        GrantId::new("g-job").unwrap(),
        agent(),
        Authority::Owner,
        NOW - 10,
        NOW + 3_600,
        ScopeConstraint::JobScope {
            scope_id: job.clone(),
            allowed_classes: BTreeSet::from([device_control()]),
        },
        UseLimit::Unlimited,
        None,
    )
    .unwrap();
    monitor.add_grant(grant).unwrap();
    let mut scoped_lock = lock;
    scoped_lock.scope_id = Some(job.clone());
    assert!(matches!(
        monitor.evaluate(&scoped_lock, NOW),
        Decision::Allow(Authorization::Grant { .. })
    ));
    let mut scoped_automations = automations;
    scoped_automations.scope_id = Some(job);
    assert!(matches!(
        monitor.evaluate(&scoped_automations, NOW),
        Decision::Deny(DenyReason::Never(_))
    ));
}

#[test]
fn a_deny_anywhere_wins_over_more_specific_allows() {
    let ha = home_assistant();
    let lights = on_connection(
        request(device_control(), "dim lights"),
        ha.clone(),
        "lights",
    );

    // Global deny on the class beats a scoped allow.
    let mut policy = home_policy();
    policy.set_deny(device_control()).unwrap();
    assert_eq!(
        policy.resolve_request(&lights),
        Err(PolicyDenial {
            effective_class: device_control(),
            scope: None,
        })
    );

    // A connection-wide deny beats the more specific `lights` allow.
    let mut policy = home_policy();
    policy
        .set_scoped_rule(PolicyScope::resource(ha.clone()), PolicyAction::Deny)
        .unwrap();
    assert_eq!(
        policy.resolve_request(&lights),
        Err(PolicyDenial {
            effective_class: device_control(),
            scope: Some(PolicyScope::resource(ha)),
        })
    );

    // An action-group deny on every connection beats a connection's allow.
    let mut policy = home_policy();
    policy
        .set_scoped_rule(
            PolicyScope::action_group(group("lights")),
            PolicyAction::Deny,
        )
        .unwrap();
    assert!(policy.resolve_request(&lights).is_err());
}

#[test]
fn most_specific_scope_wins_and_ties_resolve_stricter() {
    let ha = home_assistant();
    let reviewer = Authority::Issuer(PrincipalId::new("reviewer").unwrap());
    let auditor = Authority::Issuer(PrincipalId::new("auditor").unwrap());
    let lights = on_connection(
        request(device_control(), "dim lights"),
        ha.clone(),
        "lights",
    );

    let mut policy = PolicyTable::new();
    policy.set_rule(device_control(), Authority::Owner).unwrap();
    policy
        .set_scoped_rule(PolicyScope::resource(ha.clone()), PolicyAction::ASK_OWNER)
        .unwrap();
    policy
        .set_scoped_rule(
            PolicyScope::resource(ha.clone()).with_action_group(group("lights")),
            PolicyAction::ALLOW,
        )
        .unwrap();
    assert_eq!(policy.resolve_request(&lights), Ok(Authority::Autonomous));

    // Adding the effect class makes a three-field scope, which is more specific still.
    policy
        .set_scoped_rule(
            PolicyScope::resource(ha.clone())
                .with_action_group(group("lights"))
                .with_effect(device_control()),
            PolicyAction::Require(reviewer.clone()),
        )
        .unwrap();
    assert_eq!(policy.resolve_request(&lights), Ok(reviewer.clone()));

    // Equally specific scopes combine to the stricter requirement.
    let mut tie = PolicyTable::new();
    tie.set_scoped_rule(PolicyScope::resource(ha.clone()), PolicyAction::ALLOW)
        .unwrap();
    tie.set_scoped_rule(
        PolicyScope::action_group(group("lights")),
        PolicyAction::Require(reviewer.clone()),
    )
    .unwrap();
    assert_eq!(tie.resolve_request(&lights), Ok(reviewer));

    // Two different issuers are incomparable, so the tie needs the owner.
    tie.set_scoped_rule(PolicyScope::resource(ha), PolicyAction::Require(auditor))
        .unwrap();
    assert_eq!(tie.resolve_request(&lights), Ok(Authority::Owner));
}

#[test]
fn owner_lock_and_unscoped_requests_ignore_scoped_allows() {
    let mut policy = home_policy();
    let ha = home_assistant();
    let lights = on_connection(request(device_control(), "dim lights"), ha, "lights");
    assert_eq!(policy.resolve_request(&lights), Ok(Authority::Autonomous));

    // A request without resource or action group sees only global rules.
    let bare = request(device_control(), "dim lights");
    assert_eq!(policy.resolve_request(&bare), Ok(Authority::Owner));

    policy.lock_principal_to_owner(agent());
    assert_eq!(policy.resolve_request(&lights), Ok(Authority::Owner));
}

#[test]
fn scoped_rules_must_name_a_resource_or_action_group() {
    let mut policy = PolicyTable::new();
    assert_eq!(
        policy.set_scoped_rule(PolicyScope::default(), PolicyAction::Deny),
        Err(PolicyError::UnscopedRule)
    );
    assert_eq!(
        policy.set_scoped_rule(
            PolicyScope::default().with_effect(EffectClass::Deploy),
            PolicyAction::ALLOW
        ),
        Err(PolicyError::UnscopedRule)
    );
}

#[test]
fn policy_table_serde_round_trips_and_stays_backwards_compatible() {
    let mut policy = home_policy();
    policy
        .set_rule(EffectClass::LocalCompute, Authority::Autonomous)
        .unwrap();
    policy.set_deny(EffectClass::Payment).unwrap();
    policy.lock_principal_to_owner(PrincipalId::new("main-agent").unwrap());

    let json = serde_json::to_string(&policy).unwrap();
    let back: PolicyTable = serde_json::from_str(&json).unwrap();
    assert_eq!(back, policy);
    assert_eq!(serde_json::to_string(&back).unwrap(), json);

    // Tables without the new rules serialize exactly as before.
    let mut legacy = PolicyTable::new();
    legacy
        .set_rule(EffectClass::LocalCompute, Authority::Autonomous)
        .unwrap();
    let legacy_json = r#"{"rules":{"local_compute":"Autonomous"},"owner_locked_principals":[]}"#;
    assert_eq!(serde_json::to_string(&legacy).unwrap(), legacy_json);
    assert_eq!(
        serde_json::from_str::<PolicyTable>(legacy_json).unwrap(),
        legacy
    );

    // The persisted per-connection shape a server stores.
    let stored = r#"{
        "rules": {},
        "denied": ["payment"],
        "scoped": [
            {"scope": {"resource": "connection:home-assistant", "action_group": "lights"},
             "action": {"Require": "Autonomous"}},
            {"scope": {"resource": "connection:home-assistant", "action_group": "change_automations"},
             "action": "Deny"}
        ]
    }"#;
    let parsed: PolicyTable = serde_json::from_str(stored).unwrap();
    assert_eq!(parsed.scoped_rules().len(), 2);
    assert_eq!(
        parsed.action(&EffectClass::Payment),
        Some(PolicyAction::Deny)
    );

    for tampered in [
        // Scoped loosening of a fixed-core class.
        r#"{"scoped":[{"scope":{"resource":"connection:bank","effect":"payment"},"action":{"Require":"Autonomous"}}]}"#,
        // Unscoped "scoped" rule.
        r#"{"scoped":[{"scope":{},"action":"Deny"}]}"#,
        // Duplicate scope.
        r#"{"scoped":[{"scope":{"action_group":"lights"},"action":"Deny"},{"scope":{"action_group":"lights"},"action":{"Require":"Autonomous"}}]}"#,
        // A class both allowed and denied.
        r#"{"rules":{"deploy":"Autonomous"},"denied":["deploy"]}"#,
        // Look-alike resource with a zero-width space.
        "{\"scoped\":[{\"scope\":{\"resource\":\"connection:home\u{200B}-assistant\"},\"action\":\"Deny\"}]}",
    ] {
        assert!(
            serde_json::from_str::<PolicyTable>(tampered).is_err(),
            "{tampered}"
        );
    }
}

#[test]
fn effect_request_serde_defaults_and_digest_binding() {
    let bare = request(device_control(), "dim lights");
    let json = serde_json::to_string(&bare).unwrap();
    assert!(!json.contains("resource") && !json.contains("action_group"));
    assert_eq!(serde_json::from_str::<EffectRequest>(&json).unwrap(), bare);

    let lights = on_connection(bare.clone(), home_assistant(), "lights");
    let json = serde_json::to_string(&lights).unwrap();
    assert!(json.contains(r#""resource":"connection:home-assistant""#));
    assert_eq!(
        serde_json::from_str::<EffectRequest>(&json).unwrap(),
        lights
    );

    // An approval bound to one connection or group never matches another.
    let garage = on_connection(
        bare.clone(),
        ResourceId::new("connection:garage-hub").unwrap(),
        "lights",
    );
    let lock = on_connection(bare.clone(), home_assistant(), "lock_door");
    let mut only_resource = bare.clone();
    only_resource.resource = Some(ResourceId::new("lights").unwrap());
    let mut only_group = bare.clone();
    only_group.action_group = Some(group("lights"));
    let digests: BTreeSet<_> = [&bare, &lights, &garage, &lock, &only_resource, &only_group]
        .iter()
        .map(|r| r.payload_digest())
        .collect();
    assert_eq!(digests.len(), 6);

    let display = lights.canonical_display().render();
    assert!(display.contains("resource: connection:home-assistant"));
    assert!(display.contains("action_group: lights"));
}

#[test]
fn monitor_serde_round_trip_preserves_never_and_scoped_decisions() {
    let mut monitor = ReferenceMonitor::new(home_policy()).unwrap();
    monitor
        .set_policy_action(EffectClass::Payment, PolicyAction::Deny)
        .unwrap();
    let back: ReferenceMonitor =
        serde_json::from_str(&serde_json::to_string(&monitor).unwrap()).unwrap();
    let ha = home_assistant();
    for req in [
        payment_request(),
        on_connection(
            request(device_control(), "dim lights"),
            ha.clone(),
            "lights",
        ),
        on_connection(request(device_control(), "lock"), ha.clone(), "lock_door"),
        on_connection(request(device_control(), "edit"), ha, "change_automations"),
    ] {
        assert_eq!(back.evaluate(&req, NOW), monitor.evaluate(&req, NOW));
    }
}
