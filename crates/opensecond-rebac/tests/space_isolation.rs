//! Space isolation modelled entirely with caller-defined namespaces.
//!
//! The crate has no notion of spaces, rooms, connections, or devices: this test shows a caller
//! expressing them with plain `This` / `TupleToUserset` / `Intersection` rewrites.
//!
//! - `space#member`: direct members of one isolated space.
//! - `account#space`: every space an account owns; `account#member` is a member of any of them.
//! - `room#space`, `room#can_view`: a room belongs to one space and is visible to its members.
//! - `connection#space`: a connection shared with specific spaces; `connection#all_spaces`
//!   points at an account to share it with every space that account owns, including spaces
//!   added later.
//! - `device#can_view`: members of the device's room's space only. `device#can_control` also
//!   needs use of the device's connection, so a shared connection never leaks devices across
//!   spaces.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use opensecond_rebac::{
    EvalConfig, Evaluator, NamespaceSchema, ObjectRef, RelationName, RewriteExpr, SchemaRegistry,
    SubjectRef, TupleKey, TupleStore, TypeName,
};

fn rel(name: &str) -> RelationName {
    RelationName::new(name).unwrap()
}

fn ty(name: &str) -> TypeName {
    TypeName::new(name).unwrap()
}

fn obj(text: &str) -> ObjectRef {
    ObjectRef::parse(text).unwrap()
}

fn user(id: &str) -> SubjectRef {
    SubjectRef::direct("user", id).unwrap()
}

fn tuples(lines: &[&str]) -> Vec<TupleKey> {
    lines.iter().map(|t| TupleKey::parse(t).unwrap()).collect()
}

fn space_schema() -> SchemaRegistry {
    let this = RewriteExpr::this;
    let ttu = |tupleset: &str, computed: &str| {
        RewriteExpr::tuple_to_userset(rel(tupleset), rel(computed))
    };
    SchemaRegistry::new()
        .with_namespace(NamespaceSchema::new(ty("user")))
        .unwrap()
        .with_namespace(
            NamespaceSchema::new(ty("space"))
                .with_relation(rel("member"), this())
                .unwrap(),
        )
        .unwrap()
        .with_namespace(
            NamespaceSchema::new(ty("account"))
                .with_relation(rel("space"), this())
                .unwrap()
                .with_relation(rel("member"), ttu("space", "member"))
                .unwrap(),
        )
        .unwrap()
        .with_namespace(
            NamespaceSchema::new(ty("room"))
                .with_relation(rel("space"), this())
                .unwrap()
                .with_relation(rel("can_view"), ttu("space", "member"))
                .unwrap(),
        )
        .unwrap()
        .with_namespace(
            NamespaceSchema::new(ty("connection"))
                .with_relation(rel("space"), this())
                .unwrap()
                .with_relation(rel("all_spaces"), this())
                .unwrap()
                .with_relation(
                    rel("can_use"),
                    RewriteExpr::union([ttu("space", "member"), ttu("all_spaces", "member")]),
                )
                .unwrap(),
        )
        .unwrap()
        .with_namespace(
            NamespaceSchema::new(ty("device"))
                .with_relation(rel("room"), this())
                .unwrap()
                .with_relation(rel("connection"), this())
                .unwrap()
                .with_relation(rel("can_view"), ttu("room", "can_view"))
                .unwrap()
                .with_relation(
                    rel("can_control"),
                    RewriteExpr::intersection([
                        RewriteExpr::computed(rel("can_view")),
                        ttu("connection", "can_use"),
                    ]),
                )
                .unwrap(),
        )
        .unwrap()
}

fn household() -> TupleStore {
    let mut store = TupleStore::new();
    store
        .write(
            tuples(&[
                // One account with two isolated spaces, plus an unrelated account.
                "account:maple#space@space:home",
                "account:maple#space@space:office",
                "account:birch#space@space:cabin",
                "space:home#member@user:alice",
                "space:office#member@user:bob",
                "space:cabin#member@user:carol",
                "room:kitchen#space@space:home",
                "room:studio#space@space:office",
                "room:porch#space@space:cabin",
                // A hub linked to one space, and a calendar shared with every maple space.
                "connection:hub#space@space:home",
                "connection:calendar#all_spaces@account:maple",
                "connection:cabin-hub#space@space:cabin",
                "device:kitchen-light#room@room:kitchen",
                "device:kitchen-light#connection@connection:hub",
                "device:studio-speaker#room@room:studio",
                "device:studio-speaker#connection@connection:calendar",
                "device:porch-lock#room@room:porch",
                "device:porch-lock#connection@connection:cabin-hub",
            ]),
            [],
        )
        .unwrap();
    store
}

fn allowed(
    eval: &Evaluator<'_>,
    store: &TupleStore,
    who: &str,
    relation: &str,
    object: &str,
) -> bool {
    eval.check(store, &user(who), &rel(relation), &obj(object), None)
        .unwrap()
        .allowed
}

#[test]
fn members_only_see_devices_in_their_own_space() {
    let schema = space_schema();
    let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
    let store = household();

    assert!(allowed(
        &eval,
        &store,
        "alice",
        "can_view",
        "device:kitchen-light"
    ));
    assert!(allowed(
        &eval,
        &store,
        "alice",
        "can_control",
        "device:kitchen-light"
    ));
    assert!(!allowed(
        &eval,
        &store,
        "bob",
        "can_view",
        "device:kitchen-light"
    ));
    assert!(!allowed(
        &eval,
        &store,
        "carol",
        "can_view",
        "device:kitchen-light"
    ));

    assert!(allowed(
        &eval,
        &store,
        "bob",
        "can_control",
        "device:studio-speaker"
    ));
    assert!(!allowed(
        &eval,
        &store,
        "alice",
        "can_view",
        "device:studio-speaker"
    ));
    assert!(allowed(
        &eval,
        &store,
        "carol",
        "can_control",
        "device:porch-lock"
    ));

    for (who, expected) in [
        ("alice", vec![obj("device:kitchen-light")]),
        ("bob", vec![obj("device:studio-speaker")]),
        ("carol", vec![obj("device:porch-lock")]),
        ("mallory", vec![]),
    ] {
        assert_eq!(
            eval.list_objects(&store, &user(who), &rel("can_view"), &ty("device"), None)
                .unwrap(),
            expected,
            "{who}"
        );
    }
}

#[test]
fn all_spaces_connection_reaches_every_space_of_its_account_only() {
    let schema = space_schema();
    let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
    let mut store = household();

    // The shared calendar is usable from both maple spaces, never from another account.
    assert!(allowed(
        &eval,
        &store,
        "alice",
        "can_use",
        "connection:calendar"
    ));
    assert!(allowed(
        &eval,
        &store,
        "bob",
        "can_use",
        "connection:calendar"
    ));
    assert!(!allowed(
        &eval,
        &store,
        "carol",
        "can_use",
        "connection:calendar"
    ));
    // The single-space hub stays private to its space.
    assert!(!allowed(&eval, &store, "bob", "can_use", "connection:hub"));

    // Sharing the connection does not leak the devices behind it across spaces: alice may use
    // the calendar but cannot view or control the speaker in bob's office.
    assert!(!allowed(
        &eval,
        &store,
        "alice",
        "can_control",
        "device:studio-speaker"
    ));

    // A space added to the account later is covered by `all_spaces` without new tuples on the
    // connection, and is isolated from the existing spaces' devices.
    let z = store
        .write(
            tuples(&[
                "account:maple#space@space:garage",
                "space:garage#member@user:dave",
            ]),
            [],
        )
        .unwrap();
    let check = |who: &str, relation: &str, object: &str| {
        eval.check(&store, &user(who), &rel(relation), &obj(object), Some(z))
            .unwrap()
            .allowed
    };
    assert!(check("dave", "can_use", "connection:calendar"));
    assert!(!check("dave", "can_view", "device:kitchen-light"));
    assert!(!check("dave", "can_view", "device:studio-speaker"));
}

#[test]
fn removing_a_member_closes_access_at_the_new_snapshot() {
    let schema = space_schema();
    let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();
    let mut store = household();
    let z = store
        .write([], tuples(&["space:home#member@user:alice"]))
        .unwrap();
    for (relation, object) in [
        ("can_view", "device:kitchen-light"),
        ("can_use", "connection:hub"),
        ("can_use", "connection:calendar"),
    ] {
        let outcome = eval
            .check(
                &store,
                &user("alice"),
                &rel(relation),
                &obj(object),
                Some(z),
            )
            .unwrap();
        assert!(!outcome.allowed, "{relation} {object}");
        assert_eq!(outcome.evaluated_at, z);
    }
}
