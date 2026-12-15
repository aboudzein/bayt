//! Golden test vector verification locking canonical `ContentDigest` framing,
//! `CheckpointLog` hash-chain bytes, and deterministic `RetryPolicy` backoff values.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use data_encoding::HEXLOWER;
use opensecond_durable::{
    CHECKPOINT_DIGEST_TAG, Checkpoint, CheckpointLog, ContentDigest, FenceToken, RetryPolicy,
    WorkId,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GoldenFile {
    content_digests: ContentDigestsSection,
    checkpoint_chain: CheckpointChainVector,
    retry_backoff: RetryBackoffSection,
}

#[derive(Deserialize)]
struct ContentDigestsSection {
    raw_abc: RawAndTaggedVector,
    outcome_v1: TaggedVector,
    outcome_v2_1byte_diff: TaggedVector,
    custom_tag: TaggedVector,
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
struct CheckpointChainVector {
    work_id: String,
    entries: Vec<CheckpointEntryVector>,
}

#[derive(Deserialize)]
struct CheckpointEntryVector {
    seq: u64,
    fence: u64,
    recorded_at: u64,
    payload_ascii: String,
    payload_digest: String,
    prev_digest: Option<String>,
    summary: String,
    canonical_bytes_hex: String,
    digest: String,
}

#[derive(Deserialize)]
struct RetryBackoffSection {
    policy: RetryPolicyVector,
    cases: Vec<RetryCaseVector>,
}

#[derive(Deserialize)]
struct RetryPolicyVector {
    max_attempts: u32,
    base_delay_secs: u64,
    max_delay_secs: u64,
    backoff_multiplier: u32,
}

#[derive(Deserialize)]
struct RetryCaseVector {
    work_id: String,
    attempt: u32,
    raw_backoff_secs: u64,
    min_jitter_secs: u64,
    max_jitter_secs: u64,
    jitter_hash_u64: u64,
    delay_secs: u64,
}

fn golden() -> GoldenFile {
    serde_json::from_str(include_str!("vectors/golden.json")).unwrap()
}

#[test]
fn content_digests_match_golden_vectors() {
    let data = golden();
    let d_abc_raw = ContentDigest::sha256_raw(data.content_digests.raw_abc.input_ascii.as_bytes());
    let d_abc_tagged = ContentDigest::of_bytes(data.content_digests.raw_abc.input_ascii.as_bytes());
    assert_eq!(d_abc_raw.to_hex(), data.content_digests.raw_abc.sha256_raw);
    assert_eq!(
        d_abc_tagged.to_hex(),
        data.content_digests.raw_abc.tagged_default
    );

    let v1 = ContentDigest::of_tagged(
        &data.content_digests.outcome_v1.tag,
        data.content_digests.outcome_v1.input_ascii.as_bytes(),
    );
    let v2 = ContentDigest::of_tagged(
        &data.content_digests.outcome_v2_1byte_diff.tag,
        data.content_digests
            .outcome_v2_1byte_diff
            .input_ascii
            .as_bytes(),
    );
    let custom = ContentDigest::of_tagged(
        &data.content_digests.custom_tag.tag,
        data.content_digests.custom_tag.input_ascii.as_bytes(),
    );

    assert_eq!(v1.to_hex(), data.content_digests.outcome_v1.digest);
    assert_eq!(
        v2.to_hex(),
        data.content_digests.outcome_v2_1byte_diff.digest
    );
    assert_ne!(v1, v2);
    assert_eq!(custom.to_hex(), data.content_digests.custom_tag.digest);
    assert_eq!(CHECKPOINT_DIGEST_TAG, "bayt-durable-checkpoint-v1");
}

#[test]
fn checkpoint_hash_chain_matches_golden_vectors() {
    let data = golden();
    let work_id = WorkId::new(&data.checkpoint_chain.work_id).unwrap();
    let mut entries = Vec::new();

    for ev in &data.checkpoint_chain.entries {
        let payload_digest = ContentDigest::of_bytes(ev.payload_ascii.as_bytes());
        assert_eq!(payload_digest.to_hex(), ev.payload_digest);
        let prev_digest = ev
            .prev_digest
            .as_deref()
            .map(|s| s.parse::<ContentDigest>().unwrap());

        let cp = Checkpoint {
            work_id: work_id.clone(),
            seq: ev.seq,
            fence: FenceToken::new(ev.fence),
            recorded_at: ev.recorded_at,
            payload_digest,
            prev_digest,
            summary: ev.summary.clone(),
        };
        assert_eq!(
            HEXLOWER.encode(&cp.canonical_bytes()),
            ev.canonical_bytes_hex
        );
        assert_eq!(cp.digest().to_hex(), ev.digest);
        entries.push(cp);
    }

    let log = CheckpointLog::from_entries(work_id, entries).unwrap();
    assert_eq!(log.len(), 3);
    assert!(log.verify_chain().is_ok());
}

#[test]
fn retry_backoff_and_jitter_match_golden_vectors() {
    let data = golden();
    let p = &data.retry_backoff.policy;
    let policy = RetryPolicy::new(
        p.max_attempts,
        p.base_delay_secs,
        p.max_delay_secs,
        p.backoff_multiplier,
    )
    .unwrap();

    for case in &data.retry_backoff.cases {
        let wid = WorkId::new(&case.work_id).unwrap();
        assert_eq!(
            policy.raw_backoff_secs(case.attempt).unwrap(),
            case.raw_backoff_secs
        );
        assert_eq!(
            policy.jitter_bounds(case.attempt).unwrap(),
            (case.min_jitter_secs, case.max_jitter_secs)
        );
        assert_eq!(
            RetryPolicy::jitter_hash_u64(&wid, case.attempt),
            case.jitter_hash_u64
        );
        assert_eq!(
            policy.delay_secs(&wid, case.attempt).unwrap(),
            case.delay_secs
        );
    }
}
