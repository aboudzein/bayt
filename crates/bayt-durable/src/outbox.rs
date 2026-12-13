//! Idempotent durable outbox ledger eliminating silently dropped wakes and duplicate side
//! effects across process crashes and restarts.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::OutboxError;
use crate::id::{ContentDigest, FenceToken, HolderId, IdempotencyKey, OutboxId, WorkId};
use crate::lease::verify_active_holder;
use crate::state::WorkItem;

/// Delivery status of one entry in [`OutboxLedger`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutboxStatus {
    /// Enqueued durably and awaiting first dispatch attempt.
    Pending,
    /// Dispatched to an external transport, awaiting explicit acknowledgment.
    Dispatched {
        /// Unix timestamp (seconds) of the latest dispatch attempt.
        at: u64,
        /// Total dispatch attempts so far (`>= 1`).
        attempts: u32,
    },
    /// Delivery acknowledged by downstream receiver (irreversible terminal state).
    Acked {
        /// Unix timestamp (seconds) when acknowledgment was recorded.
        at: u64,
    },
    /// Exhausted retry budget and moved to the dead-letter terminal state.
    DeadLettered {
        /// Unix timestamp (seconds) when dead-lettering occurred.
        at: u64,
        /// Human-readable reason for dead-lettering.
        reason: String,
    },
}

impl OutboxStatus {
    /// Returns `true` if no further delivery attempts may occur (`Acked` or `DeadLettered`).
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Acked { .. } | Self::DeadLettered { .. })
    }

    /// Returns the short canonical status name for diagnostics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Dispatched { .. } => "dispatched",
            Self::Acked { .. } => "acked",
            Self::DeadLettered { .. } => "dead_lettered",
        }
    }
}

/// Durable outbox record for an external wake, notification, or side effect.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutboxEntry {
    /// Unique identifier for this outbox entry.
    pub id: OutboxId,
    /// Owning work item identifier.
    pub work_id: WorkId,
    /// Idempotency key deduplicating retried enqueue attempts.
    pub idempotency_key: IdempotencyKey,
    /// Logical destination channel or handler target.
    pub destination: String,
    /// Canonical SHA-256 digest of the outbound payload.
    pub payload_digest: ContentDigest,
    /// Current delivery status.
    pub status: OutboxStatus,
    /// Unix timestamp (seconds) when the entry was created.
    pub created_at: u64,
    /// Unix timestamp (seconds) when the entry becomes eligible for the next dispatch.
    pub next_attempt_at: u64,
}

/// Parameters required to enqueue a durable outbound wake or side effect.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutboxRequest {
    /// Proposed outbox identifier (ignored on idempotent match with an existing key).
    pub id: OutboxId,
    /// Associated work item identifier.
    pub work_id: WorkId,
    /// Caller-supplied idempotency key.
    pub idempotency_key: IdempotencyKey,
    /// Destination identifier (must not be blank).
    pub destination: String,
    /// Canonical SHA-256 digest of the outbound payload.
    pub payload_digest: ContentDigest,
}

/// Result of [`OutboxLedger::enqueue`] or [`OutboxLedger::enqueue_fenced`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnqueueOutcome {
    /// A brand-new [`OutboxEntry`] was inserted.
    Created(OutboxEntry),
    /// An existing [`OutboxEntry`] matching `(idempotency_key, work_id, destination, payload_digest)`
    /// was returned without duplication.
    Existing(OutboxEntry),
}

impl EnqueueOutcome {
    /// Returns the underlying [`OutboxEntry`].
    #[must_use]
    pub const fn entry(&self) -> &OutboxEntry {
        match self {
            Self::Created(entry) | Self::Existing(entry) => entry,
        }
    }

    /// Returns `true` if a new entry was created.
    #[must_use]
    pub const fn is_created(&self) -> bool {
        matches!(self, Self::Created(_))
    }
}

/// Deterministic, ordered ledger of durable outbox entries indexed by both [`OutboxId`] and
/// [`IdempotencyKey`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboxLedger {
    entries: BTreeMap<OutboxId, OutboxEntry>,
    by_key: BTreeMap<IdempotencyKey, OutboxId>,
}

#[derive(Serialize, Deserialize)]
struct RawOutboxLedger {
    entries: BTreeMap<OutboxId, OutboxEntry>,
}

impl OutboxLedger {
    /// Creates an empty [`OutboxLedger`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            by_key: BTreeMap::new(),
        }
    }

    /// Returns the total number of entries in the ledger.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the ledger has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up an outbox entry by [`OutboxId`].
    #[must_use]
    pub fn get(&self, id: &OutboxId) -> Option<&OutboxEntry> {
        self.entries.get(id)
    }

    /// Looks up an outbox entry by [`IdempotencyKey`].
    #[must_use]
    pub fn get_by_key(&self, key: &IdempotencyKey) -> Option<&OutboxEntry> {
        self.by_key.get(key).and_then(|id| self.entries.get(id))
    }

    /// Iterates over all entries in deterministic [`OutboxId`] order.
    pub fn entries(&self) -> impl Iterator<Item = &OutboxEntry> {
        self.entries.values()
    }

    /// Idempotently enqueues an outbox request.
    ///
    /// If `req.idempotency_key` already exists with matching `(work_id, destination,
    /// payload_digest)`, returns [`EnqueueOutcome::Existing`] without inserting a duplicate.
    ///
    /// # Errors
    ///
    /// Returns [`OutboxError::EmptyDestination`] if `destination` is blank,
    /// [`OutboxError::IdempotencyConflict`] if the key exists with different payload/work/target,
    /// or [`OutboxError::DuplicateId`] if a new key collides with an existing [`OutboxId`].
    pub fn enqueue(&mut self, req: OutboxRequest, now: u64) -> Result<EnqueueOutcome, OutboxError> {
        if req.destination.trim().is_empty() {
            return Err(OutboxError::EmptyDestination);
        }

        if let Some(existing_id) = self.by_key.get(&req.idempotency_key)
            && let Some(existing) = self.entries.get(existing_id)
        {
            if existing.work_id != req.work_id {
                return Err(OutboxError::IdempotencyConflict {
                    key: req.idempotency_key,
                    reason: format!(
                        "existing entry targets work `{}`, got `{}`",
                        existing.work_id, req.work_id
                    ),
                });
            }
            if existing.destination != req.destination {
                return Err(OutboxError::IdempotencyConflict {
                    key: req.idempotency_key,
                    reason: format!(
                        "existing entry targets destination {:?}, got {:?}",
                        existing.destination, req.destination
                    ),
                });
            }
            if existing.payload_digest != req.payload_digest {
                return Err(OutboxError::IdempotencyConflict {
                    key: req.idempotency_key,
                    reason: "payload_digest mismatch for existing idempotency_key".to_owned(),
                });
            }
            return Ok(EnqueueOutcome::Existing(existing.clone()));
        }

        if self.entries.contains_key(&req.id) {
            return Err(OutboxError::DuplicateId { id: req.id });
        }

        let entry = OutboxEntry {
            id: req.id.clone(),
            work_id: req.work_id,
            idempotency_key: req.idempotency_key.clone(),
            destination: req.destination,
            payload_digest: req.payload_digest,
            status: OutboxStatus::Pending,
            created_at: now,
            next_attempt_at: now,
        };
        self.by_key.insert(req.idempotency_key, req.id.clone());
        self.entries.insert(req.id, entry.clone());
        Ok(EnqueueOutcome::Created(entry))
    }

    /// Enqueues an outbox request only if `(holder, presented_fence)` owns a valid active lease on
    /// `item` and `req.work_id == item.id`.
    ///
    /// Rejects zombie workers with [`OutboxError::Lease`] before mutating the outbox ledger.
    ///
    /// # Errors
    ///
    /// Returns [`OutboxError::WorkMismatch`], [`OutboxError::Lease`], or any validation error from
    /// [`Self::enqueue`].
    pub fn enqueue_fenced(
        &mut self,
        item: &WorkItem,
        holder: &HolderId,
        presented_fence: FenceToken,
        req: OutboxRequest,
        now: u64,
    ) -> Result<EnqueueOutcome, OutboxError> {
        if req.work_id != item.id {
            return Err(OutboxError::WorkMismatch {
                expected: item.id.clone(),
                found: req.work_id,
            });
        }
        let _ = verify_active_holder(item, holder, presented_fence, now)?;
        self.enqueue(req, now)
    }

    /// Records a dispatch attempt at `now` and schedules the next retry deadline at
    /// `now + retry_delay_secs` if unacknowledged.
    ///
    /// # Errors
    ///
    /// Returns [`OutboxError::NotFound`] if `id` is absent, or [`OutboxError::InvalidTransition`]
    /// if the entry is already terminal (`Acked` or `DeadLettered`).
    pub fn mark_dispatched(
        &mut self,
        id: &OutboxId,
        now: u64,
        retry_delay_secs: u64,
    ) -> Result<OutboxEntry, OutboxError> {
        let entry = self
            .entries
            .get_mut(id)
            .ok_or_else(|| OutboxError::NotFound { id: id.clone() })?;
        let next_attempts = match &entry.status {
            OutboxStatus::Pending => 1,
            OutboxStatus::Dispatched { attempts, .. } => attempts.saturating_add(1),
            other => {
                return Err(OutboxError::InvalidTransition {
                    id: id.clone(),
                    from: other.name(),
                    to: "dispatched",
                });
            }
        };
        entry.status = OutboxStatus::Dispatched {
            at: now,
            attempts: next_attempts,
        };
        entry.next_attempt_at = now.saturating_add(retry_delay_secs);
        Ok(entry.clone())
    }

    /// Marks an unacknowledged entry as durably [`OutboxStatus::Acked`] at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`OutboxError::NotFound`] or [`OutboxError::InvalidTransition`] if already terminal.
    pub fn mark_acked(&mut self, id: &OutboxId, now: u64) -> Result<OutboxEntry, OutboxError> {
        let entry = self
            .entries
            .get_mut(id)
            .ok_or_else(|| OutboxError::NotFound { id: id.clone() })?;
        match &entry.status {
            OutboxStatus::Pending | OutboxStatus::Dispatched { .. } => {
                entry.status = OutboxStatus::Acked { at: now };
                Ok(entry.clone())
            }
            other => Err(OutboxError::InvalidTransition {
                id: id.clone(),
                from: other.name(),
                to: "acked",
            }),
        }
    }

    /// Moves an unacknowledged entry to [`OutboxStatus::DeadLettered`] with a non-blank `reason`.
    ///
    /// # Errors
    ///
    /// Returns [`OutboxError::EmptyReason`], [`OutboxError::NotFound`], or
    /// [`OutboxError::InvalidTransition`] if already terminal.
    pub fn mark_dead_lettered(
        &mut self,
        id: &OutboxId,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<OutboxEntry, OutboxError> {
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(OutboxError::EmptyReason);
        }
        let entry = self
            .entries
            .get_mut(id)
            .ok_or_else(|| OutboxError::NotFound { id: id.clone() })?;
        match &entry.status {
            OutboxStatus::Pending | OutboxStatus::Dispatched { .. } => {
                entry.status = OutboxStatus::DeadLettered { at: now, reason };
                Ok(entry.clone())
            }
            other => Err(OutboxError::InvalidTransition {
                id: id.clone(),
                from: other.name(),
                to: "dead_lettered",
            }),
        }
    }

    /// Updates `next_attempt_at` on a non-terminal outbox entry.
    ///
    /// # Errors
    ///
    /// Returns [`OutboxError::NotFound`] or [`OutboxError::InvalidTransition`] if terminal.
    pub fn schedule_retry(
        &mut self,
        id: &OutboxId,
        next_attempt_at: u64,
    ) -> Result<OutboxEntry, OutboxError> {
        let entry = self
            .entries
            .get_mut(id)
            .ok_or_else(|| OutboxError::NotFound { id: id.clone() })?;
        if entry.status.is_terminal() {
            return Err(OutboxError::InvalidTransition {
                id: id.clone(),
                from: entry.status.name(),
                to: "pending_retry",
            });
        }
        entry.next_attempt_at = next_attempt_at;
        Ok(entry.clone())
    }
}

impl Serialize for OutboxLedger {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let raw = RawOutboxLedger {
            entries: self.entries.clone(),
        };
        raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OutboxLedger {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawOutboxLedger::deserialize(deserializer)?;
        let mut by_key = BTreeMap::new();
        for (map_id, entry) in &raw.entries {
            if map_id != &entry.id {
                return Err(serde::de::Error::custom(format!(
                    "outbox map key `{map_id}` mismatches entry id `{}`",
                    entry.id
                )));
            }
            if entry.destination.trim().is_empty() {
                return Err(serde::de::Error::custom(
                    "outbox destination must not be blank",
                ));
            }
            if let OutboxStatus::DeadLettered { reason, .. } = &entry.status
                && reason.trim().is_empty()
            {
                return Err(serde::de::Error::custom(
                    "dead-letter reason must not be blank",
                ));
            }
            if let Some(prev_id) = by_key.insert(entry.idempotency_key.clone(), entry.id.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate idempotency_key `{}` across `{prev_id}` and `{}`",
                    entry.idempotency_key, entry.id
                )));
            }
        }
        Ok(Self {
            entries: raw.entries,
            by_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::LeaseError;
    use crate::id::LeaseId;
    use crate::lease::{LeaseConfig, acquire_lease, release_lease};

    #[test]
    fn idempotent_enqueue_and_fenced_rejection() {
        let work_id = WorkId::new("task:7").unwrap();
        let holder = HolderId::new("worker-1").unwrap();
        let cfg = LeaseConfig::default();
        let mut item = WorkItem::new(work_id.clone(), 3, 10, true).unwrap();
        let lease = acquire_lease(
            &mut item,
            holder.clone(),
            LeaseId::new("l1").unwrap(),
            &cfg,
            10,
        )
        .unwrap();

        let mut ledger = OutboxLedger::new();
        let req = OutboxRequest {
            id: OutboxId::new("out-1").unwrap(),
            work_id: work_id.clone(),
            idempotency_key: IdempotencyKey::new("wake:task:7:1").unwrap(),
            destination: "room:main".to_owned(),
            payload_digest: ContentDigest::of_bytes(b"wake-payload"),
        };

        let first = ledger
            .enqueue_fenced(&item, &holder, lease.fence, req.clone(), 12)
            .unwrap();
        assert!(first.is_created());

        // Retry with same idempotency_key and new OutboxId returns existing entry without duplicate.
        let mut retry_req = req.clone();
        retry_req.id = OutboxId::new("out-1-retry").unwrap();
        let second = ledger
            .enqueue_fenced(&item, &holder, lease.fence, retry_req, 13)
            .unwrap();
        assert!(!second.is_created());
        assert_eq!(second.entry().id, OutboxId::new("out-1").unwrap());
        assert_eq!(ledger.len(), 1);

        // Conflicting payload under same key fails.
        let mut conflict = req;
        conflict.payload_digest = ContentDigest::of_bytes(b"different");
        assert!(matches!(
            ledger.enqueue(conflict, 14),
            Err(OutboxError::IdempotencyConflict { .. })
        ));

        // After releasing and reclaiming with fence=2, stale fence=1 is rejected.
        release_lease(&mut item, &holder, lease.fence, 15, 15).unwrap();
        let lease2 = acquire_lease(
            &mut item,
            holder.clone(),
            LeaseId::new("l2").unwrap(),
            &cfg,
            15,
        )
        .unwrap();
        assert_eq!(lease2.fence, FenceToken::new(2));
        let stale_req = OutboxRequest {
            id: OutboxId::new("out-2").unwrap(),
            work_id,
            idempotency_key: IdempotencyKey::new("wake:task:7:stale").unwrap(),
            destination: "room:main".to_owned(),
            payload_digest: ContentDigest::of_bytes(b"stale"),
        };
        assert!(matches!(
            ledger.enqueue_fenced(&item, &holder, lease.fence, stale_req, 16),
            Err(OutboxError::Lease(LeaseError::StaleFence { .. }))
        ));
    }

    #[test]
    fn ack_dead_letter_and_serde_validation() {
        let mut ledger = OutboxLedger::new();
        let o1 = OutboxId::new("out-ack").unwrap();
        let o2 = OutboxId::new("out-dlq").unwrap();
        let w = WorkId::new("task:8").unwrap();
        let digest = ContentDigest::of_bytes(b"msg");

        ledger
            .enqueue(
                OutboxRequest {
                    id: o1.clone(),
                    work_id: w.clone(),
                    idempotency_key: IdempotencyKey::new("k-ack").unwrap(),
                    destination: "room:main".to_owned(),
                    payload_digest: digest,
                },
                100,
            )
            .unwrap();
        ledger.mark_dispatched(&o1, 100, 30).unwrap();
        let acked = ledger.mark_acked(&o1, 105).unwrap();
        assert!(acked.status.is_terminal());
        assert!(matches!(
            ledger.mark_dispatched(&o1, 110, 30),
            Err(OutboxError::InvalidTransition { .. })
        ));

        ledger
            .enqueue(
                OutboxRequest {
                    id: o2.clone(),
                    work_id: w,
                    idempotency_key: IdempotencyKey::new("k-dlq").unwrap(),
                    destination: "room:main".to_owned(),
                    payload_digest: digest,
                },
                100,
            )
            .unwrap();
        assert_eq!(
            ledger.mark_dead_lettered(&o2, " ", 110),
            Err(OutboxError::EmptyReason)
        );
        let dlq = ledger
            .mark_dead_lettered(&o2, "permanent failure", 110)
            .unwrap();
        assert!(dlq.status.is_terminal());

        let json = serde_json::to_string(&ledger).unwrap();
        let roundtrip: OutboxLedger = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, ledger);
    }
}
