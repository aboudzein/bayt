//! End-to-end walkthrough demonstrating how BOTH a multi-tenant **Team Chat** workspace and
//! **`OpenSecond`** embed `opensecond-rebac` without hardcoded domain assumptions inside the library.
//!
//! Run with `cargo run -p opensecond-rebac --example walkthrough`.

use std::error::Error;

use opensecond_rebac::{
    CheckError, EvalConfig, Evaluator, NamespaceSchema, ObjectRef, RelationName, RewriteExpr,
    SchemaRegistry, ShareError, ShareGrant, ShareGrantSpec, ShareLedger, ShareTokenId,
    SnapshotView as _, SubjectRef, TupleKey, TupleStore, TypeName, hash_share_token, redeem_share,
};

const T0: u64 = 1_800_000_000;

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== opensecond-rebac walkthrough: Team Chat & OpenSecond ===");
    run_team_chat_scenario()?;
    run_opensecond_scenario()?;
    println!("\nAll Team Chat and OpenSecond assertions passed.");
    Ok(())
}

fn build_team_chat_schema() -> Result<SchemaRegistry, Box<dyn Error>> {
    let ty_org = TypeName::new("org")?;
    let ty_team = TypeName::new("team")?;
    let ty_space = TypeName::new("space")?;
    let ty_conv = TypeName::new("conversation")?;
    let ty_user = TypeName::new("user")?;

    let r_parent = RelationName::new("parent")?;
    let r_member = RelationName::new("member")?;
    let r_admin = RelationName::new("admin")?;
    let r_viewer = RelationName::new("viewer")?;
    let r_blocked = RelationName::new("blocked")?;
    let r_can_view = RelationName::new("can_view")?;

    let schema = SchemaRegistry::new()
        .with_namespace(NamespaceSchema::new(ty_user))?
        .with_namespace(
            NamespaceSchema::new(ty_team).with_relation(r_member, RewriteExpr::this())?,
        )?
        .with_namespace(
            NamespaceSchema::new(ty_org)
                .with_relation(r_admin.clone(), RewriteExpr::this())?
                .with_relation(
                    r_viewer.clone(),
                    RewriteExpr::union([RewriteExpr::this(), RewriteExpr::computed(r_admin)]),
                )?,
        )?
        .with_namespace(
            NamespaceSchema::new(ty_space)
                .with_relation(r_parent.clone(), RewriteExpr::this())?
                .with_relation(
                    r_viewer.clone(),
                    RewriteExpr::union([
                        RewriteExpr::this(),
                        RewriteExpr::tuple_to_userset(r_parent.clone(), r_viewer.clone()),
                    ]),
                )?,
        )?
        .with_namespace(
            NamespaceSchema::new(ty_conv)
                .with_relation(r_parent.clone(), RewriteExpr::this())?
                .with_relation(r_blocked.clone(), RewriteExpr::this())?
                .with_relation(
                    r_viewer.clone(),
                    RewriteExpr::union([
                        RewriteExpr::this(),
                        RewriteExpr::tuple_to_userset(r_parent, r_viewer.clone()),
                    ]),
                )?
                .with_relation(
                    r_can_view,
                    RewriteExpr::exclusion(
                        RewriteExpr::computed(r_viewer),
                        RewriteExpr::computed(r_blocked),
                    ),
                )?,
        )?;
    Ok(schema)
}

fn run_team_chat_scenario() -> Result<(), Box<dyn Error>> {
    println!("\n--- Part 1: Team Chat (org -> space -> conversation + share link + New-Enemy) ---");

    let ty_conv = TypeName::new("conversation")?;
    let r_can_view = RelationName::new("can_view")?;
    let schema = build_team_chat_schema()?;
    let evaluator = Evaluator::new(&schema, EvalConfig::default())?;
    let mut store = TupleStore::new();

    let conv_launch = ObjectRef::parse("conversation:launch-notes")?;
    let conv_private = ObjectRef::parse("conversation:exec-private")?;
    let samira = SubjectRef::direct("user", "samira")?;
    let tariq = SubjectRef::direct("user", "tariq")?;

    let z1 = store.write(
        [
            TupleKey::parse("org:acme#admin@user:founder")?,
            TupleKey::parse("space:design-lab#parent@org:acme")?,
            TupleKey::parse("team:design#member@user:samira")?,
            TupleKey::parse("team:design#member@user:tariq")?,
            TupleKey::parse("space:design-lab#viewer@team:design#member")?,
            TupleKey::parse("conversation:launch-notes#parent@space:design-lab")?,
            TupleKey::parse("conversation:exec-private#parent@space:design-lab")?,
            // Private blocklist exclusion prevents Tariq from seeing exec-private even via team.
            TupleKey::parse("conversation:exec-private#blocked@user:tariq")?,
        ],
        [],
    )?;

    let samira_launch = evaluator.check(&store, &samira, &r_can_view, &conv_launch, Some(z1))?;
    assert!(samira_launch.allowed);
    let witness = samira_launch
        .witness
        .ok_or("expected witness for samira on launch-notes")?;
    println!("1. Samira access via org -> space -> team userset (Zookie={z1}):");
    println!("{witness}");

    // Exclusion check on conversation:exec-private for Tariq.
    let tariq_private = evaluator.check(&store, &tariq, &r_can_view, &conv_private, Some(z1))?;
    assert!(!tariq_private.allowed);
    println!(
        "2. Tariq excluded from conversation:exec-private despite team membership: allowed=false"
    );

    // External friend single-use expiring share link + New-Enemy defense.
    verify_team_chat_share_and_new_enemy(
        &evaluator,
        &mut store,
        &conv_launch,
        &conv_private,
        &samira,
        &tariq,
        &ty_conv,
        &r_can_view,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "walkthrough step helper splits scenario cleanly"
)]
fn verify_team_chat_share_and_new_enemy(
    evaluator: &Evaluator<'_>,
    store: &mut TupleStore,
    conv_launch: &ObjectRef,
    conv_private: &ObjectRef,
    samira: &SubjectRef,
    tariq: &SubjectRef,
    ty_conv: &TypeName,
    r_can_view: &RelationName,
) -> Result<(), Box<dyn Error>> {
    let friend_obj = ObjectRef::parse("user:external-friend")?;
    let friend_subj = SubjectRef::Direct(friend_obj.clone());

    let mut ledger = ShareLedger::new();
    let raw_token = b"chat-guest-pass-987654";
    let grant = ShareGrant::new(ShareGrantSpec {
        id: ShareTokenId::new("share-launch-01")?,
        token_digest: hash_share_token(raw_token),
        object: conv_launch.clone(),
        granted_relation: RelationName::new("viewer")?,
        issuer: ObjectRef::parse("user:samira")?,
        issued_at: T0,
        expires_at: T0 + 3_600,
        max_uses: 1,
    })?;
    ledger.insert(grant)?;

    let redemption = redeem_share(
        &mut ledger,
        store,
        &hash_share_token(raw_token),
        friend_obj,
        T0 + 120,
    )?;
    assert_eq!(redemption.remaining_uses, 0);

    let friend_check = evaluator.check(
        store,
        &friend_subj,
        r_can_view,
        conv_launch,
        Some(redemption.zookie),
    )?;
    assert!(friend_check.allowed);
    println!(
        "3. External friend redeemed single-use share link at Zookie={}: tuple={}",
        redemption.zookie, redemption.tuple
    );

    // Replay of single-use share link fails cleanly.
    let replay = redeem_share(
        &mut ledger,
        store,
        &hash_share_token(raw_token),
        ObjectRef::parse("user:intruder")?,
        T0 + 130,
    );
    assert!(matches!(replay, Err(ShareError::UsesExhausted { .. })));
    println!("4. Replaying exhausted single-use link rejected: UsesExhausted");

    // New-Enemy defense: kick Tariq out of team:design; lagging replica fails StaleSnapshot.
    let lagging_replica = store.clone();
    let kicked_tuple = TupleKey::parse("team:design#member@user:tariq")?;
    let z_kick = store.delete(&kicked_tuple)?;
    let stale_attempt = evaluator.check(
        &lagging_replica,
        tariq,
        r_can_view,
        conv_launch,
        Some(z_kick),
    );
    assert_eq!(
        stale_attempt,
        Err(CheckError::StaleSnapshot {
            required: z_kick,
            actual: lagging_replica.revision(),
        })
    );
    let fresh_attempt = evaluator.check(store, tariq, r_can_view, conv_launch, Some(z_kick))?;
    assert!(!fresh_attempt.allowed);
    println!(
        "5. New-Enemy guard: lagging replica at Zookie={} rejected against min_zookie={z_kick}; fresh store denies Tariq",
        lagging_replica.revision()
    );

    let samira_convs = evaluator.list_objects(store, samira, r_can_view, ty_conv, Some(z_kick))?;
    assert_eq!(
        samira_convs,
        vec![conv_private.clone(), conv_launch.clone()]
    );
    let expanded = evaluator.expand(store, conv_launch, r_can_view, Some(z_kick))?;
    assert!(expanded.contains_subject(samira));
    assert!(!expanded.contains_subject(tariq));
    assert!(expanded.contains_subject(&friend_subj));
    println!("6. list_objects for Samira -> {samira_convs:?}; expand confirms live member set.");

    Ok(())
}

fn run_opensecond_scenario() -> Result<(), Box<dyn Error>> {
    println!(
        "\n--- Part 2: OpenSecond (space -> room with owner/member/approver witness tree) ---"
    );

    let ty_user = TypeName::new("user")?;
    let ty_space = TypeName::new("space")?;
    let ty_room = TypeName::new("room")?;

    let r_parent = RelationName::new("parent")?;
    let r_owner = RelationName::new("owner")?;
    let r_member = RelationName::new("member")?;
    let r_approver = RelationName::new("approver")?;
    let r_can_approve = RelationName::new("can_approve")?;

    let schema = SchemaRegistry::new()
        .with_namespace(NamespaceSchema::new(ty_user))?
        .with_namespace(
            NamespaceSchema::new(ty_space)
                .with_relation(r_owner.clone(), RewriteExpr::this())?
                .with_relation(
                    r_member.clone(),
                    RewriteExpr::union([
                        RewriteExpr::this(),
                        RewriteExpr::computed(r_owner.clone()),
                    ]),
                )?,
        )?
        .with_namespace(
            NamespaceSchema::new(ty_room.clone())
                .with_relation(r_parent.clone(), RewriteExpr::this())?
                .with_relation(r_owner.clone(), RewriteExpr::this())?
                .with_relation(r_approver.clone(), RewriteExpr::this())?
                .with_relation(
                    r_member.clone(),
                    RewriteExpr::union([
                        RewriteExpr::this(),
                        RewriteExpr::computed(r_owner),
                        RewriteExpr::tuple_to_userset(r_parent, r_member.clone()),
                    ]),
                )?
                .with_relation(
                    r_can_approve.clone(),
                    RewriteExpr::intersection([
                        RewriteExpr::computed(r_member.clone()),
                        RewriteExpr::computed(r_approver),
                    ]),
                )?,
        )?;

    let evaluator = Evaluator::new(&schema, EvalConfig::default())?;
    let mut store = TupleStore::new();
    let z = store.write(
        [
            TupleKey::parse("space:eng-ops#owner@user:nadia")?,
            TupleKey::parse("room:prod-deploy#parent@space:eng-ops")?,
            TupleKey::parse("room:prod-deploy#approver@user:nadia")?,
            TupleKey::parse("room:prod-deploy#member@user:observer")?,
        ],
        [],
    )?;

    let nadia = SubjectRef::direct("user", "nadia")?;
    let observer = SubjectRef::direct("user", "observer")?;
    let room = ObjectRef::parse("room:prod-deploy")?;

    let nadia_approve = evaluator.check(&store, &nadia, &r_can_approve, &room, Some(z))?;
    assert!(nadia_approve.allowed);
    let witness = nadia_approve
        .witness
        .ok_or("expected intersection proof witness for nadia")?;
    println!(
        "1. Nadia can_approve witness tree on room:prod-deploy (digest={}):",
        witness.digest()
    );
    println!("{witness}");

    // Observer is a room member, NOT an approver, so intersection denies can_approve.
    let observer_approve = evaluator.check(&store, &observer, &r_can_approve, &room, Some(z))?;
    assert!(!observer_approve.allowed);
    assert!(
        evaluator
            .check(&store, &observer, &r_member, &room, Some(z))?
            .allowed
    );

    assert_eq!(
        evaluator.list_objects(&store, &nadia, &r_can_approve, &ty_room, Some(z))?,
        vec![room.clone()]
    );
    let expanded = evaluator.expand(&store, &room, &r_can_approve, Some(z))?;
    assert!(expanded.contains_subject(&nadia));
    assert!(!expanded.contains_subject(&observer));
    println!("2. OpenSecond expand & list_objects verified: Nadia approves, Observer view-only.");

    Ok(())
}
