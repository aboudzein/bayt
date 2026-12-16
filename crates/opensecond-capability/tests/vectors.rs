//! Golden test vector verification for canonical payload bytes, SHA-256 digests, grant
//! canonical encodings, and `CanonicalDisplay` escaping.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use data_encoding::HEXLOWER;
use opensecond_capability::{
    AttachmentDigest, Authority, CapabilityGrant, CurrencyCode, EffectClass, EffectRequest,
    GrantId, MoneyAmount, PayloadDigest, PrincipalId, ScopeConstraint, ScopeId, UseLimit,
    escape_invisible_counted,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GoldenFile {
    requests: RequestsSection,
    grants: GrantsSection,
    display_escapes: Vec<DisplayEscapeCase>,
}

#[derive(Deserialize)]
struct RequestsSection {
    release_post: ReleasePostVector,
    release_post_1byte_edit: DigestOnlyVector,
    bidi_zero_width_spoof: BidiSpoofVector,
    structured_payment: PaymentVector,
}

#[derive(Deserialize)]
struct ReleasePostVector {
    actor: String,
    declared_class: String,
    expected_effective_class: String,
    target: String,
    summary: String,
    text: String,
    scope_id: String,
    attachments: Vec<AttachmentVector>,
    canonical_bytes_hex: String,
    payload_digest: String,
}

#[derive(Deserialize)]
struct AttachmentVector {
    name: String,
    content_ascii: Option<String>,
    content_hex: Option<String>,
}

#[derive(Deserialize)]
struct DigestOnlyVector {
    text: String,
    payload_digest: String,
}

#[derive(Deserialize)]
struct BidiSpoofVector {
    actor: String,
    declared_class: String,
    expected_effective_class: String,
    target: String,
    summary: String,
    text: String,
    canonical_bytes_hex: String,
    payload_digest: String,
    expected_display_target: String,
    expected_display_text: String,
    expected_escaped_count: usize,
}

#[derive(Deserialize)]
struct PaymentVector {
    actor: String,
    declared_class: String,
    expected_effective_class: String,
    target: String,
    summary: String,
    money: MoneyVector,
    canonical_bytes_hex: String,
    payload_digest: String,
}

#[derive(Deserialize)]
struct MoneyVector {
    minor_units: u64,
    currency: String,
}

#[derive(Deserialize)]
struct GrantsSection {
    release_post_exact: GrantVector,
}

#[derive(Deserialize)]
struct GrantVector {
    id: String,
    subject: String,
    issuer: String,
    issued_at: u64,
    expires_at: u64,
    scope_digest: String,
    canonical_bytes_hex: String,
    grant_digest: String,
}

#[derive(Deserialize)]
struct DisplayEscapeCase {
    input: String,
    expected: String,
    escaped_count: usize,
}

fn golden() -> GoldenFile {
    serde_json::from_str(include_str!("vectors/golden.json")).unwrap()
}

fn build_release_post(v: &ReleasePostVector) -> EffectRequest {
    let attachments = v
        .attachments
        .iter()
        .map(|att| {
            let bytes = if let Some(ascii) = &att.content_ascii {
                ascii.as_bytes().to_vec()
            } else {
                HEXLOWER
                    .decode(att.content_hex.as_deref().unwrap().as_bytes())
                    .unwrap()
            };
            AttachmentDigest::of(att.name.clone(), &bytes)
        })
        .collect();

    EffectRequest {
        actor: PrincipalId::new(&v.actor).unwrap(),
        declared_class: v.declared_class.parse::<EffectClass>().unwrap(),
        target: v.target.clone(),
        summary: v.summary.clone(),
        text: Some(v.text.clone()),
        scope_id: Some(ScopeId::new(&v.scope_id).unwrap()),
        money: None,
        attachments,
        resource: None,
        action_group: None,
    }
}

#[test]
fn payload_canonical_bytes_and_digests_match_golden_vectors() {
    let data = golden();

    let post = build_release_post(&data.requests.release_post);
    assert_eq!(
        post.effective_class(),
        data.requests
            .release_post
            .expected_effective_class
            .parse::<EffectClass>()
            .unwrap()
    );
    assert_eq!(
        HEXLOWER.encode(&post.canonical_bytes()),
        data.requests.release_post.canonical_bytes_hex
    );
    assert_eq!(
        post.payload_digest().to_hex(),
        data.requests.release_post.payload_digest
    );

    // Reordering attachments yields the exact same canonical bytes and digest.
    let mut reordered = post.clone();
    reordered.attachments.reverse();
    assert_eq!(reordered.canonical_bytes(), post.canonical_bytes());
    assert_eq!(reordered.payload_digest(), post.payload_digest());

    // 1-byte mutation produces the exact expected distinct digest.
    let mut edited = post;
    edited.text = Some(data.requests.release_post_1byte_edit.text.clone());
    assert_eq!(
        edited.payload_digest().to_hex(),
        data.requests.release_post_1byte_edit.payload_digest
    );
    assert_ne!(
        edited.payload_digest().to_hex(),
        data.requests.release_post.payload_digest
    );

    // Bidi + zero-width obfuscation raises to Credential and escapes in display.
    let spoof_v = &data.requests.bidi_zero_width_spoof;
    let spoof = EffectRequest {
        actor: PrincipalId::new(&spoof_v.actor).unwrap(),
        declared_class: spoof_v.declared_class.parse::<EffectClass>().unwrap(),
        target: spoof_v.target.clone(),
        summary: spoof_v.summary.clone(),
        text: Some(spoof_v.text.clone()),
        scope_id: None,
        money: None,
        attachments: Vec::new(),
        resource: None,
        action_group: None,
    };
    assert_eq!(
        spoof.effective_class(),
        spoof_v
            .expected_effective_class
            .parse::<EffectClass>()
            .unwrap()
    );
    assert_eq!(
        HEXLOWER.encode(&spoof.canonical_bytes()),
        spoof_v.canonical_bytes_hex
    );
    assert_eq!(spoof.payload_digest().to_hex(), spoof_v.payload_digest);
    let disp = spoof.canonical_display();
    assert_eq!(disp.target, spoof_v.expected_display_target);
    assert_eq!(
        disp.text.as_deref(),
        Some(spoof_v.expected_display_text.as_str())
    );
    assert_eq!(disp.escaped_count, spoof_v.expected_escaped_count);

    // Structured payment raises ExternalCreate -> Payment.
    let pay_v = &data.requests.structured_payment;
    let pay = EffectRequest {
        actor: PrincipalId::new(&pay_v.actor).unwrap(),
        declared_class: pay_v.declared_class.parse::<EffectClass>().unwrap(),
        target: pay_v.target.clone(),
        summary: pay_v.summary.clone(),
        text: None,
        scope_id: None,
        money: Some(MoneyAmount::new(
            pay_v.money.minor_units,
            CurrencyCode::new(&pay_v.money.currency).unwrap(),
        )),
        attachments: Vec::new(),
        resource: None,
        action_group: None,
    };
    assert_eq!(
        pay.effective_class(),
        pay_v
            .expected_effective_class
            .parse::<EffectClass>()
            .unwrap()
    );
    assert_eq!(
        HEXLOWER.encode(&pay.canonical_bytes()),
        pay_v.canonical_bytes_hex
    );
    assert_eq!(pay.payload_digest().to_hex(), pay_v.payload_digest);
}

#[test]
fn grant_canonical_bytes_and_display_escapes_match_golden_vectors() {
    let data = golden();
    let gv = &data.grants.release_post_exact;
    let issuer = match gv.issuer.as_str() {
        "Owner" => Authority::Owner,
        other => panic!("unexpected golden issuer: {other}"),
    };
    let scope_digest = gv.scope_digest.parse::<PayloadDigest>().unwrap();
    let grant = CapabilityGrant::new(
        GrantId::new(&gv.id).unwrap(),
        PrincipalId::new(&gv.subject).unwrap(),
        issuer,
        gv.issued_at,
        gv.expires_at,
        ScopeConstraint::ExactPayload(scope_digest),
        UseLimit::SingleUse,
        None,
    )
    .unwrap();
    assert_eq!(
        HEXLOWER.encode(&grant.canonical_bytes()),
        gv.canonical_bytes_hex
    );
    assert_eq!(grant.digest().to_hex(), gv.grant_digest);

    for case in &data.display_escapes {
        let (escaped, count) = escape_invisible_counted(&case.input);
        assert_eq!(escaped, case.expected);
        assert_eq!(count, case.escaped_count);
    }
}
