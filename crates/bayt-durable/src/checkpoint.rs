//! Fenced, hash-chained execution checkpoints preventing stale writers from corrupting
//! durable progress logs across restarts and lease handovers.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{CheckpointError, FenceError, LeaseError, TransitionError};
use crate::id::{ContentDigest, FenceToken, HolderId, WorkId, put_bytes};
use crate::lease::verify_active_holder;
use crate::state::WorkItem;

/// Domain tag prefixed onto every canonical [`Checkpoint`] byte encoding before SHA-256.
pub const CHECKPOINT_DIGEST_TAG: &str = "bayt-durable-checkpoint-v1";

/// One hash-chained progress checkpoint recorded by a fenced lease holder.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Work item this checkpoint belongs to.
    pub work_id: WorkId,
    /// Strictly monotonic 1-based checkpoint sequence number (`1, 2, 3, ...`).
    pub seq: u64,
    /// Fencing token active when this checkpoint was recorded.
    pub fence: FenceToken,
    /// Unix timestamp (seconds) when the checkpoint was recorded.
    pub recorded_at: u64,
    /// Canonical SHA-256 digest of the checkpointed application state payload.
    pub payload_digest: ContentDigest,
    /// Digest of the immediately preceding [`Checkpoint`] in the chain (`None` iff `seq == 1`).
    pub prev_digest: Option<ContentDigest>,
    /// Concise non-blank human-readable step summary.
    pub summary: String,
}

impl Checkpoint {
    /// Returns the canonical, injective, big-endian length-prefixed byte encoding of this
    /// checkpoint.
    ///
    /// Layout:
    /// `put(tag) || put(work_id) || seq(u64be) || fence(u64be) || recorded_at(u64be) ||
    ///  payload_digest(32B) || prev_tag(1B) [|| prev_digest(32B)] || put(summary)`
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        put_bytes(&mut out, CHECKPOINT_DIGEST_TAG.as_bytes());
        put_bytes(&mut out, self.work_id.as_str().as_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.fence.get().to_be_bytes());
        out.extend_from_slice(&self.recorded_at.to_be_bytes());
        out.extend_from_slice(self.payload_digest.as_bytes());
        match &self.prev_digest {
            Some(prev) => {
                out.push(1);
                out.extend_from_slice(prev.as_bytes());
            }
            None => out.push(0),
        }
        put_bytes(&mut out, self.summary.as_bytes());
        out
    }

    /// Computes the canonical SHA-256 [`ContentDigest`] committing to all fields of this
    /// checkpoint.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256_raw(&self.canonical_bytes())
    }
}

/// Append-only, hash-chained, fenced log of [`Checkpoint`]s for one [`WorkId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointLog {
    work_id: WorkId,
    entries: Vec<Checkpoint>,
}

#[derive(Serialize, Deserialize)]
struct RawCheckpointLog {
    work_id: WorkId,
    entries: Vec<Checkpoint>,
}

impl CheckpointLog {
    /// Creates an empty [`CheckpointLog`] bound to `work_id`.
    #[must_use]
    pub const fn new(work_id: WorkId) -> Self {
        Self {
            work_id,
            entries: Vec::new(),
        }
    }

    /// Reconstructs a [`CheckpointLog`] from persisted entries after verifying chain integrity.
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointError`] if any entry has a mismatched `work_id`, non-monotonic `seq` or
    /// `fence`, broken `prev_digest` link, or blank summary.
    pub fn from_entries(
        work_id: WorkId,
        entries: Vec<Checkpoint>,
    ) -> Result<Self, CheckpointError> {
        let log = Self { work_id, entries };
        log.verify_chain()?;
        Ok(log)
    }

    /// Returns the [`WorkId`] bound to this log.
    #[must_use]
    pub const fn work_id(&self) -> &WorkId {
        &self.work_id
    }

    /// Returns all committed checkpoints in strict sequence order.
    #[must_use]
    pub fn entries(&self) -> &[Checkpoint] {
        &self.entries
    }

    /// Returns the number of committed checkpoints.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no checkpoints have been recorded yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the latest committed [`Checkpoint`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<&Checkpoint> {
        self.entries.last()
    }

    /// Returns the canonical digest of the latest [`Checkpoint`], if any.
    #[must_use]
    pub fn head_digest(&self) -> Option<ContentDigest> {
        self.latest().map(Checkpoint::digest)
    }

    /// Returns the last committed sequence number (`0` when empty).
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.latest().map_or(0, |c| c.seq)
    }

    /// Verifies sequence monotonicity, non-decreasing fencing tokens, non-blank summaries, and
    /// exact SHA-256 `prev_digest` chaining across the entire log.
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointError`] on the first integrity violation encountered.
    pub fn verify_chain(&self) -> Result<(), CheckpointError> {
        let mut expected_seq = 1_u64;
        let mut expected_prev: Option<ContentDigest> = None;
        let mut prev_fence = FenceToken::ZERO;

        for entry in &self.entries {
            if entry.work_id != self.work_id {
                return Err(CheckpointError::WorkMismatch {
                    expected: self.work_id.clone(),
                    found: entry.work_id.clone(),
                });
            }
            if entry.seq != expected_seq {
                return Err(CheckpointError::NonMonotonicSeq {
                    expected: expected_seq,
                    found: entry.seq,
                });
            }
            if entry.fence.is_zero() {
                return Err(CheckpointError::ZeroFence);
            }
            if entry.fence < prev_fence {
                return Err(CheckpointError::StaleFence {
                    presented: entry.fence,
                    current: prev_fence,
                });
            }
            if entry.prev_digest != expected_prev {
                return Err(CheckpointError::BrokenChain {
                    seq: entry.seq,
                    expected: expected_prev,
                    found: entry.prev_digest,
                });
            }
            if entry.summary.trim().is_empty() {
                return Err(CheckpointError::EmptySummary);
            }
            expected_prev = Some(entry.digest());
            prev_fence = entry.fence;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(CheckpointError::SeqOverflow)?;
        }
        Ok(())
    }

    /// Appends a hash-chained checkpoint on behalf of `(holder, presented_fence)` and advances
    /// `item.last_checkpoint_seq`.
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointError`] if `work_id` mismatches, the fence is stale or zero, the lease
    /// is missing/expired or held by another holder, timestamps regress, `item.last_checkpoint_seq`
    /// disagrees with `self.last_seq()`, or `summary` is blank.
    pub fn append(
        &mut self,
        item: &mut WorkItem,
        holder: &HolderId,
        presented_fence: FenceToken,
        payload_digest: ContentDigest,
        summary: impl Into<String>,
        now: u64,
    ) -> Result<Checkpoint, CheckpointError> {
        if item.id != self.work_id {
            return Err(CheckpointError::WorkMismatch {
                expected: self.work_id.clone(),
                found: item.id.clone(),
            });
        }
        verify_active_holder(item, holder, presented_fence, now).map_err(|err| match err {
            LeaseError::StaleFence { presented, current }
            | LeaseError::Fence(FenceError::Stale { presented, current }) => {
                CheckpointError::StaleFence { presented, current }
            }
            LeaseError::Fence(FenceError::ZeroToken) => CheckpointError::ZeroFence,
            LeaseError::Expired {
                work_id,
                expires_at,
                now,
                ..
            } => CheckpointError::LeaseExpired {
                work_id,
                expires_at,
                now,
            },
            LeaseError::ClockRegression { previous, now } => {
                CheckpointError::ClockRegression { previous, now }
            }
            LeaseError::HolderMismatch { presented, active } => {
                CheckpointError::HolderMismatch { presented, active }
            }
            LeaseError::NotLeased { work_id, .. }
            | LeaseError::Transition(TransitionError::TerminalState { work_id, .. }) => {
                CheckpointError::NotLeased { work_id }
            }
            _ => CheckpointError::NotLeased {
                work_id: item.id.clone(),
            },
        })?;

        let summary = summary.into();
        if summary.trim().is_empty() {
            return Err(CheckpointError::EmptySummary);
        }

        let current_seq = self.last_seq();
        if current_seq != item.last_checkpoint_seq {
            return Err(CheckpointError::NonMonotonicSeq {
                expected: item.last_checkpoint_seq,
                found: current_seq,
            });
        }
        let next_seq = current_seq
            .checked_add(1)
            .ok_or(CheckpointError::SeqOverflow)?;
        let checkpoint = Checkpoint {
            work_id: self.work_id.clone(),
            seq: next_seq,
            fence: presented_fence,
            recorded_at: now,
            payload_digest,
            prev_digest: self.head_digest(),
            summary,
        };
        self.entries.push(checkpoint.clone());
        item.last_checkpoint_seq = next_seq;
        item.updated_at = now;
        Ok(checkpoint)
    }
}

impl Serialize for CheckpointLog {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let raw = RawCheckpointLog {
            work_id: self.work_id.clone(),
            entries: self.entries.clone(),
        };
        raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CheckpointLog {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawCheckpointLog::deserialize(deserializer)?;
        Self::from_entries(raw.work_id, raw.entries).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::{LeaseConfig, acquire_lease, release_lease};
    use crate::state::WorkItem;

    #[test]
    fn hash_chained_checkpoints_and_tamper_detection() {
        let work_id = WorkId::new("task:99").unwrap();
        let holder_a = HolderId::new("worker-a").unwrap();
        let holder_b = HolderId::new("worker-b").unwrap();
        let cfg = LeaseConfig::default();

        let mut item = WorkItem::new(work_id.clone(), 3, 100, true).unwrap();
        let l1 = acquire_lease(
            &mut item,
            holder_a.clone(),
            crate::id::LeaseId::new("lease-1").unwrap(),
            &cfg,
            100,
        )
        .unwrap();

        let mut log = CheckpointLog::new(work_id);
        let cp1 = log
            .append(
                &mut item,
                &holder_a,
                l1.fence,
                ContentDigest::of_bytes(b"step-1"),
                "parsed input",
                105,
            )
            .unwrap();
        assert_eq!(cp1.seq, 1);
        assert_eq!(cp1.prev_digest, None);

        release_lease(&mut item, &holder_a, l1.fence, 110, 110).unwrap();
        let l2 = acquire_lease(
            &mut item,
            holder_b.clone(),
            crate::id::LeaseId::new("lease-2").unwrap(),
            &cfg,
            115,
        )
        .unwrap();

        // Stale holder A cannot write a checkpoint.
        assert!(matches!(
            log.append(
                &mut item,
                &holder_a,
                l1.fence,
                ContentDigest::of_bytes(b"zombie"),
                "zombie step",
                116,
            ),
            Err(CheckpointError::StaleFence { .. })
        ));

        let cp2 = log
            .append(
                &mut item,
                &holder_b,
                l2.fence,
                ContentDigest::of_bytes(b"step-2"),
                "compiled artifacts",
                120,
            )
            .unwrap();
        assert_eq!(cp2.seq, 2);
        assert_eq!(cp2.prev_digest, Some(cp1.digest()));
        assert!(log.verify_chain().is_ok());

        // Tampering any byte of cp1 breaks chain verification.
        let mut tampered_entries = log.entries().to_vec();
        tampered_entries[0].summary = "tampered".to_owned();
        assert!(matches!(
            CheckpointLog::from_entries(log.work_id().clone(), tampered_entries),
            Err(CheckpointError::BrokenChain { seq: 2, .. })
        ));
    }
}
