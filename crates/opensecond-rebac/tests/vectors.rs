//! Golden test vector verification locking canonical `ContentDigest` framing,
//! `TupleKey` binary encodings, and `ProofWitness` trees.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use data_encoding::HEXLOWER;
use opensecond_rebac::{
    CONTENT_DIGEST_TAG, ContentDigest, EvalConfig, Evaluator, NamespaceSchema, ObjectRef,
    ProofWitness, RelationName, RewriteExpr, SHARE_TOKEN_DIGEST_TAG, SchemaRegistry, SubjectRef,
    TUPLE_DIGEST_TAG, TupleKey, TupleStore, TypeName, WITNESS_DIGEST_TAG, hash_share_token,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GoldenFile {
    content_digests: ContentDigestsSection,
    canonical_tuples: Vec<TupleVector>,
    witness_trees: Vec<WitnessVector>,
}

#[derive(Deserialize)]
struct ContentDigestsSection {
    raw_abc: RawAndTaggedVector,
    avalanche_v1: TaggedVector,
    avalanche_v2: TaggedVector,
    share_token: TaggedVector,
}

#[derive(Deserialize)]
struct RawAndTaggedVector {
    input_ascii: String,
    sha256_raw: String,
    tagged_default: String,
}

#[derive(Deserialize)]
struct TaggedVector {
    tag: String,
    input_ascii: String,
    digest: String,
}

#[derive(Deserialize)]
struct TupleVector {
    canonical: String,
    canonical_bytes_hex: String,
    digest: String,
}

#[derive(Deserialize)]
struct WitnessVector {
    name: String,
    object: String,
    relation: String,
    subject: String,
    tuples: Vec<String>,
    referenced_tuples: Vec<String>,
    expected_witness: serde_json::Value,
    canonical_bytes_hex: String,
    digest: String,
}

fn golden() -> GoldenFile {
    serde_json::from_str(include_str!("vectors/golden.json")).unwrap()
}

fn golden_schema() -> SchemaRegistry {
    let ty = |s: &str| TypeName::new(s).unwrap();
    let rel = |s: &str| RelationName::new(s).unwrap();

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
        .unwrap()
}

#[test]
fn content_digests_match_golden_vectors() {
    let data = golden();
    assert_eq!(CONTENT_DIGEST_TAG, "bayt-rebac-content-v1");
    assert_eq!(TUPLE_DIGEST_TAG, "bayt-rebac-tuple-v1");
    assert_eq!(SHARE_TOKEN_DIGEST_TAG, "bayt-rebac-share-token-v1");
    assert_eq!(WITNESS_DIGEST_TAG, "bayt-rebac-witness-v1");

    let raw = ContentDigest::sha256_raw(data.content_digests.raw_abc.input_ascii.as_bytes());
    let tagged = ContentDigest::of_bytes(data.content_digests.raw_abc.input_ascii.as_bytes());
    assert_eq!(raw.to_hex(), data.content_digests.raw_abc.sha256_raw);
    assert_eq!(tagged.to_hex(), data.content_digests.raw_abc.tagged_default);

    let v1 = ContentDigest::of_tagged(
        &data.content_digests.avalanche_v1.tag,
        data.content_digests.avalanche_v1.input_ascii.as_bytes(),
    );
    let v2 = ContentDigest::of_tagged(
        &data.content_digests.avalanche_v2.tag,
        data.content_digests.avalanche_v2.input_ascii.as_bytes(),
    );
    assert_eq!(v1.to_hex(), data.content_digests.avalanche_v1.digest);
    assert_eq!(v2.to_hex(), data.content_digests.avalanche_v2.digest);
    assert_ne!(v1, v2);

    let share = hash_share_token(data.content_digests.share_token.input_ascii.as_bytes());
    assert_eq!(share.to_hex(), data.content_digests.share_token.digest);
}

#[test]
fn canonical_tuple_encodings_match_golden_vectors() {
    let data = golden();
    assert_eq!(data.canonical_tuples.len(), 4);
    for tv in &data.canonical_tuples {
        let parsed = TupleKey::parse(&tv.canonical).unwrap();
        assert_eq!(parsed.to_string(), tv.canonical);
        assert_eq!(
            HEXLOWER.encode(&parsed.canonical_bytes()),
            tv.canonical_bytes_hex
        );
        assert_eq!(parsed.digest().to_hex(), tv.digest);
    }
}

#[test]
fn witness_trees_and_canonical_digests_match_golden_vectors() {
    let data = golden();
    let schema = golden_schema();
    let eval = Evaluator::new(&schema, EvalConfig::default()).unwrap();

    for case in &data.witness_trees {
        let mut store = TupleStore::new();
        let tuples: Vec<TupleKey> = case
            .tuples
            .iter()
            .map(|s| TupleKey::parse(s).unwrap())
            .collect();
        let rev = store.write(tuples, []).unwrap();

        let subject = SubjectRef::parse(&case.subject).unwrap();
        let relation = RelationName::parse(&case.relation).unwrap();
        let object = ObjectRef::parse(&case.object).unwrap();

        let outcome = eval
            .check(&store, &subject, &relation, &object, Some(rev))
            .unwrap();
        assert!(outcome.allowed, "case {} should be allowed", case.name);
        let witness = outcome.witness.unwrap();

        let expected: ProofWitness = serde_json::from_value(case.expected_witness.clone()).unwrap();
        assert_eq!(witness, expected, "witness mismatch for {}", case.name);
        assert_eq!(
            HEXLOWER.encode(&witness.canonical_bytes()),
            case.canonical_bytes_hex,
            "canonical bytes mismatch for {}",
            case.name
        );
        assert_eq!(
            witness.digest().to_hex(),
            case.digest,
            "digest mismatch for {}",
            case.name
        );

        let got_refs: Vec<String> = witness
            .referenced_tuples()
            .into_iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            got_refs, case.referenced_tuples,
            "referenced tuples mismatch for {}",
            case.name
        );
    }
}
