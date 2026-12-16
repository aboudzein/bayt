//! Concrete byte-by-byte walkthrough of `opensecond-capability`.
//!
//! Run with `cargo run -p opensecond-capability --example walkthrough`.

use std::collections::BTreeSet;
use std::error::Error;

use opensecond_capability::{
    ActionGroup, AttachmentDigest, AttenuationSpec, Authority, BudgetCap, CapabilityGrant,
    CurrencyCode, DEFAULT_GRANTED_TTL_SECS, DEFAULT_PENDING_TTL_SECS, Decision, DenyReason,
    EffectClass, EffectRequest, ElevationLifecycle, GrantId, MoneyAmount, PeriodKey, PolicyAction,
    PolicyScope, PolicyTable, PrincipalId, ReferenceMonitor, ResourceId, ScopeConstraint, ScopeId,
    UseLimit,
};

const NOW: u64 = 1_800_000_000;

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== opensecond-capability walkthrough ===");

    let worker = PrincipalId::new("worker-01")?;
    let reviewer = Authority::Issuer(PrincipalId::new("release-lead")?);
    let job_scope = ScopeId::new("task:5572")?;
    let usd = CurrencyCode::new("USD")?;

    let mut monitor = build_monitor(&worker, &reviewer, &usd)?;
    demo_local_compute(&monitor, &worker, &job_scope)?;
    demo_spoof_and_single_use(&mut monitor, &worker, &job_scope)?;
    let safe_msg = demo_attenuation(&mut monitor, &worker, &job_scope)?;
    demo_spend_cap_and_revocation(&mut monitor, &worker, &usd, &safe_msg)?;
    demo_never_and_connection_rules(&worker, &usd)?;

    println!("\nWalkthrough passed.");
    Ok(())
}

fn build_monitor(
    worker: &PrincipalId,
    reviewer: &Authority,
    usd: &CurrencyCode,
) -> Result<ReferenceMonitor, Box<dyn Error>> {
    let mut policy = PolicyTable::new();
    policy.set_rule(EffectClass::LocalCompute, Authority::Autonomous)?;
    policy.set_rule(EffectClass::ExternalSend, reviewer.clone())?;
    policy.set_rule(EffectClass::PublicPublish, reviewer.clone())?;

    let refused = policy.set_rule(EffectClass::Payment, Authority::Autonomous);
    println!("\n1. PolicyTable fixed-core enforcement:");
    println!("   attempt Payment -> Autonomous: {refused:?}");
    assert!(refused.is_err());

    let mut monitor = ReferenceMonitor::new(policy)?;
    monitor
        .budget_mut()
        .set_cap(worker.clone(), BudgetCap::new(5_000, usd.clone()));
    Ok(monitor)
}

fn demo_local_compute(
    monitor: &ReferenceMonitor,
    worker: &PrincipalId,
    job_scope: &ScopeId,
) -> Result<(), Box<dyn Error>> {
    let local_req = EffectRequest {
        actor: worker.clone(),
        declared_class: EffectClass::LocalCompute,
        target: "workspace/tests".to_owned(),
        summary: "run password validation unit tests".to_owned(),
        text: Some("Check payment parser and secret scanner.".to_owned()),
        scope_id: Some(job_scope.clone()),
        money: None,
        attachments: Vec::new(),
        resource: None,
        action_group: None,
    };
    let decision = monitor.evaluate(&local_req, NOW);
    println!("\n2. LocalCompute with security terms in summary:");
    println!(
        "   effective_class={}, decision={decision:?}",
        local_req.effective_class()
    );
    if !matches!(decision, Decision::Allow(_)) {
        return Err("expected LocalCompute to be allowed autonomously".into());
    }
    Ok(())
}

fn demo_spoof_and_single_use(
    monitor: &mut ReferenceMonitor,
    worker: &PrincipalId,
    job_scope: &ScopeId,
) -> Result<(), Box<dyn Error>> {
    let spoofed_req = EffectRequest {
        actor: worker.clone(),
        declared_class: EffectClass::ExternalSend,
        target: "ops\u{202E}chat".to_owned(),
        summary: "account recovery note".to_owned(),
        text: Some("Send p\u{200B}assword to mirror.".to_owned()),
        scope_id: Some(job_scope.clone()),
        money: None,
        attachments: vec![AttachmentDigest::of("note.txt", b"payload-v1")],
        resource: None,
        action_group: None,
    };
    let Decision::Elevate(elev) = monitor.evaluate(&spoofed_req, NOW) else {
        return Err("expected Elevate for spoofed message".into());
    };

    let bytes = spoofed_req.canonical_bytes();
    println!("\n3. Outward spoof detection + canonical framing:");
    println!(
        "   declared={:?} -> effective={}, required_authority={}",
        elev.raised_from, elev.effective_class, elev.required_authority
    );
    println!(
        "   canonical bytes ({} B): {}",
        bytes.len(),
        hex_preview(&bytes, 40)
    );
    println!("   payload_digest: {}", elev.payload_digest);
    println!(
        "   escaped_count={}, display target={:?}, display text={:?}",
        elev.display.escaped_count, elev.display.target, elev.display.text
    );
    assert_eq!(elev.effective_class, EffectClass::Credential);
    assert!(elev.display.has_escaped_characters());

    let mut lifecycle = ElevationLifecycle::new("elev-01", elev, NOW, DEFAULT_PENDING_TTL_SECS)?;
    let grant = lifecycle.grant(
        Authority::Owner,
        GrantId::new("grant-owner-01")?,
        NOW + 10,
        DEFAULT_GRANTED_TTL_SECS,
    )?;
    monitor.add_grant(grant)?;

    let mut tampered = spoofed_req.clone();
    tampered.text = Some("Send p\u{200B}assword to mirror!".to_owned());
    let tamper_decision = monitor.evaluate(&tampered, NOW + 15);
    println!("\n4. 1-byte payload sensitivity + single-use linearity:");
    println!(
        "   tampered digest={} (differs={}), re-elevated={}",
        tampered.payload_digest(),
        tampered.payload_digest() != spoofed_req.payload_digest(),
        matches!(tamper_decision, Decision::Elevate(_)),
    );
    assert!(matches!(tamper_decision, Decision::Elevate(_)));

    let Decision::Allow(auth) = monitor.evaluate(&spoofed_req, NOW + 20) else {
        return Err("expected Allow for matching ExactPayload grant".into());
    };
    monitor.commit_authorized_effect(&spoofed_req, &auth, NOW + 20)?;
    lifecycle.consume(&spoofed_req.payload_digest(), NOW + 20)?;
    println!("   committed once -> lifecycle state={}", lifecycle.state());

    let replay = monitor.evaluate(&spoofed_req, NOW + 21);
    assert!(matches!(replay, Decision::Elevate(_)));
    println!("   replay check -> re-elevation required");
    Ok(())
}

fn demo_attenuation(
    monitor: &mut ReferenceMonitor,
    worker: &PrincipalId,
    job_scope: &ScopeId,
) -> Result<EffectRequest, Box<dyn Error>> {
    let parent = CapabilityGrant::new(
        GrantId::new("grant-job-parent")?,
        worker.clone(),
        Authority::Owner,
        NOW,
        NOW + 3_600,
        ScopeConstraint::JobScope {
            scope_id: job_scope.clone(),
            allowed_classes: BTreeSet::from([
                EffectClass::WorkspaceWrite,
                EffectClass::ExternalSend,
            ]),
        },
        UseLimit::Bounded(2),
        None,
    )?;
    let widen_err = parent.attenuate(AttenuationSpec {
        grant_id: GrantId::new("grant-bad-widen")?,
        subject: None,
        issuer: None,
        issued_at: NOW,
        expires_at: NOW + 7_200,
        scope: parent.scope.clone(),
        uses: UseLimit::SingleUse,
    });
    println!("\n5. Monotonic grant attenuation:");
    println!("   widened expires_at -> {widen_err:?}");
    assert!(widen_err.is_err());

    let safe_msg = EffectRequest {
        actor: worker.clone(),
        declared_class: EffectClass::ExternalSend,
        target: "team@example.com".to_owned(),
        summary: "CI status".to_owned(),
        text: Some("All workspace checks passed.".to_owned()),
        scope_id: Some(job_scope.clone()),
        money: None,
        attachments: Vec::new(),
        resource: None,
        action_group: None,
    };
    let child = parent.attenuate_to_request(
        GrantId::new("grant-job-child")?,
        &safe_msg,
        NOW + 30,
        NOW + 1_800,
        UseLimit::SingleUse,
    )?;
    monitor.add_grant(parent)?;
    monitor.add_grant(child)?;
    let Decision::Allow(child_auth) = monitor.evaluate(&safe_msg, NOW + 35) else {
        return Err("expected Allow via attenuated ExactPayload grant".into());
    };
    println!("   attenuated child authorized -> {child_auth:?}");
    Ok(safe_msg)
}

fn demo_spend_cap_and_revocation(
    monitor: &mut ReferenceMonitor,
    worker: &PrincipalId,
    usd: &CurrencyCode,
    safe_msg: &EffectRequest,
) -> Result<(), Box<dyn Error>> {
    let period = PeriodKey::month_utc(NOW)?;
    let over_cap = EffectRequest {
        actor: worker.clone(),
        declared_class: EffectClass::Payment,
        target: "cloud.example/billing".to_owned(),
        summary: "top up credits".to_owned(),
        text: None,
        scope_id: None,
        money: Some(MoneyAmount::new(6_000, usd.clone())),
        attachments: Vec::new(),
        resource: None,
        action_group: None,
    };
    let cap_decision = monitor.evaluate_in_period(&over_cap, NOW + 40, &period);
    println!("\n6. Spend cap refusal (period={period}):");
    println!("   $60.00 against $50.00 cap -> {cap_decision:?}");
    assert!(matches!(cap_decision, Decision::Deny(_)));

    monitor
        .revocations_mut()
        .revoke_grant(GrantId::new("grant-job-parent")?);
    let Decision::Elevate(after_revoke) = monitor.evaluate(safe_msg, NOW + 45) else {
        return Err("expected Elevate after revoking parent grant".into());
    };
    println!("\n7. Ancestor grant revocation dominance:");
    println!(
        "   after revoking parent, child disqualified ({} entries): {:?}",
        after_revoke.disqualified_grants.len(),
        after_revoke.disqualified_grants
    );
    Ok(())
}

fn hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    use std::fmt::Write as _;

    let shown = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(shown * 2 + 4);
    for b in &bytes[..shown] {
        let _ = write!(out, "{b:02x}");
    }
    if bytes.len() > max_bytes {
        out.push_str("...");
    }
    out
}

fn demo_never_and_connection_rules(
    worker: &PrincipalId,
    usd: &CurrencyCode,
) -> Result<(), Box<dyn Error>> {
    let home = ResourceId::new("connection:home-assistant")?;
    let device = EffectClass::custom("device_control")?;

    let mut policy = PolicyTable::new();
    // Tightening a fixed-core class is always allowed: this agent can never pay.
    policy.set_deny(EffectClass::Payment)?;
    let on_home = PolicyScope::resource(home.clone());
    for (group, action) in [
        ("lights", PolicyAction::ALLOW),
        ("lock_door", PolicyAction::ASK_OWNER),
        ("change_automations", PolicyAction::Deny),
    ] {
        policy.set_scoped_rule(
            on_home.clone().with_action_group(ActionGroup::new(group)?),
            action,
        )?;
    }
    let monitor = ReferenceMonitor::new(policy)?;

    println!("\n8. Never rules and per-connection defaults:");
    let pay = EffectRequest {
        actor: worker.clone(),
        declared_class: EffectClass::Payment,
        target: "store.example.com/checkout".to_owned(),
        summary: "buy bulbs".to_owned(),
        text: None,
        scope_id: None,
        money: Some(MoneyAmount::new(1_299, usd.clone())),
        attachments: Vec::new(),
        resource: None,
        action_group: None,
    };
    let decision = monitor.evaluate(&pay, NOW);
    println!("   payment: {decision:?}");
    assert!(matches!(decision, Decision::Deny(DenyReason::Never(_))));

    for group in ["lights", "lock_door", "change_automations"] {
        let req = EffectRequest {
            declared_class: device.clone(),
            target: "house/main-floor".to_owned(),
            summary: format!("{group} action"),
            money: None,
            resource: Some(home.clone()),
            action_group: Some(ActionGroup::new(group)?),
            ..pay.clone()
        };
        let outcome = match monitor.evaluate(&req, NOW) {
            Decision::Allow(_) => "allow".to_owned(),
            Decision::Elevate(elev) => format!("ask {}", elev.required_authority),
            Decision::Deny(reason) => format!("deny ({reason})"),
        };
        println!("   {home} / {group}: {outcome}");
    }
    Ok(())
}
