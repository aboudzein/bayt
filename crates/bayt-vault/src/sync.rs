//! Zero-knowledge cloud sync & rollback protection ([`VaultManifest`], [`CloudSlot`],
//! [`LocalWatermarks`], [`verify_and_plan_sync`], [`reconcile_sync`]).
//!
//! Cloud storage sees only opaque [`SealedSecret`] blobs and unencrypted slot metadata in
//! [`VaultManifest`]. Clients persist monotonic [`LocalWatermarks`] so a compromised cloud mirror
//! cannot replay stale slot versions, resurrect older key epochs, silently drop existing slots,
//! or alter ciphertext bytes without detection.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::envelope::SealedSecret;
use crate::error::{RollbackField, SyncError};
use crate::id::{ContentDigest, KeyEpoch, SecretName, VaultId, Version, put_bytes, put_u64};

/// Domain tag prefixed onto [`VaultManifest::canonical_bytes`].
pub const MANIFEST_DIGEST_TAG: &str = "bayt-vault-manifest-v1";

/// Public per-secret metadata slot stored in an untrusted cloud [`VaultManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CloudSlot {
    /// Strictly monotonic secret version (`>= 1`).
    pub version: Version,
    /// Vault key epoch under which the referenced [`SealedSecret`] is wrapped (`>= 1`).
    pub epoch: KeyEpoch,
    /// Canonical SHA-256 digest of the corresponding [`SealedSecret`] (`canonical_digest()`).
    pub ciphertext_digest: ContentDigest,
    /// `true` when this slot has been logically deleted (tombstoned).
    pub tombstoned: bool,
    /// Caller-supplied Unix timestamp (seconds) of the last update.
    pub updated_at: u64,
}

/// Cloud-stored manifest listing all encrypted secret slots for one [`VaultId`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VaultManifest {
    /// Owning vault identifier.
    pub vault_id: VaultId,
    /// Current vault-wide key rotation epoch (`>= 1`).
    pub epoch: KeyEpoch,
    /// Sorted map from [`SecretName`] to opaque slot metadata.
    pub slots: BTreeMap<SecretName, CloudSlot>,
}

impl VaultManifest {
    /// Returns the canonical length-prefixed byte serialization of the entire manifest.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.slots.len() * 80);
        put_bytes(&mut out, MANIFEST_DIGEST_TAG.as_bytes());
        put_bytes(&mut out, self.vault_id.as_str().as_bytes());
        put_u64(&mut out, self.epoch.get());
        put_u64(&mut out, crate::id::len_u64(self.slots.len()));
        for (name, slot) in &self.slots {
            put_bytes(&mut out, name.as_str().as_bytes());
            put_u64(&mut out, slot.version.get());
            put_u64(&mut out, slot.epoch.get());
            out.extend_from_slice(slot.ciphertext_digest.as_bytes());
            out.push(u8::from(slot.tombstoned));
            put_u64(&mut out, slot.updated_at);
        }
        out
    }

    /// Computes the canonical SHA-256 [`ContentDigest`] of this manifest.
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        ContentDigest::sha256_raw(&self.canonical_bytes())
    }
}

/// Highest version, epoch, and digest a client has locally accepted for a single [`SecretName`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SlotWatermark {
    /// Highest accepted secret version.
    pub seen_version: Version,
    /// Highest accepted key epoch for this slot.
    pub seen_epoch: KeyEpoch,
    /// Canonical ciphertext digest accepted at `(seen_version, seen_epoch)`.
    pub seen_digest: ContentDigest,
    /// Tombstone status accepted at `(seen_version, seen_epoch)`.
    pub tombstoned: bool,
}

/// Client-persisted monotonic anti-rollback watermarks for one [`VaultId`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocalWatermarks {
    /// Vault bound to this watermark state.
    pub vault_id: VaultId,
    /// Highest vault manifest epoch locally accepted (`0` before the first sync).
    pub seen_manifest_epoch: KeyEpoch,
    /// Per-slot monotonic watermarks.
    pub slots: BTreeMap<SecretName, SlotWatermark>,
}

impl LocalWatermarks {
    /// Creates an empty watermark record prior to the first cloud sync.
    #[must_use]
    pub const fn new(vault_id: VaultId) -> Self {
        Self {
            vault_id,
            seen_manifest_epoch: KeyEpoch::ZERO,
            slots: BTreeMap::new(),
        }
    }
}

/// Concrete local state update emitted by [`verify_and_plan_sync`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SyncAction {
    /// Verify and apply a new or rotated encrypted blob into local storage.
    FetchAndApply {
        /// Target secret slot name.
        name: SecretName,
        /// Verified secret version.
        version: Version,
        /// Verified key epoch.
        epoch: KeyEpoch,
        /// Verified canonical digest of the [`SealedSecret`].
        digest: ContentDigest,
    },
    /// Record a tombstone deletion locally at the verified `(version, epoch)`.
    ApplyTombstone {
        /// Tombstoned secret slot name.
        name: SecretName,
        /// Verified secret version.
        version: Version,
        /// Verified key epoch.
        epoch: KeyEpoch,
    },
}

/// Deterministic sync plan verified against [`LocalWatermarks`], manifest invariants, and blob
/// SHA-256 digests.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyncPlan {
    /// Target vault identifier.
    pub vault_id: VaultId,
    /// Remote manifest epoch to advance [`LocalWatermarks::seen_manifest_epoch`] to.
    pub target_manifest_epoch: KeyEpoch,
    /// Ordered list of verified updates to apply locally.
    pub actions: Vec<SyncAction>,
    /// Count of remote slots that matched existing local watermarks identically.
    pub unchanged_slots: usize,
}

impl SyncPlan {
    /// Returns `true` if any slot needs fetching, re-wrapping, or tombstoning locally.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.actions.is_empty()
    }
}

/// Verifies `remote_manifest` and `remote_blobs` against `local_watermarks` and produces a
/// [`SyncPlan`] without mutating any state.
///
/// Enforces:
/// 1. `remote_manifest.vault_id == local_watermarks.vault_id`
/// 2. `remote_manifest.epoch >= 1` and `remote_manifest.epoch >= local_watermarks.seen_manifest_epoch`
/// 3. No previously seen slot disappeared silently from `remote_manifest.slots`
/// 4. Every slot has `version >= 1`, `1 <= slot.epoch <= remote_manifest.epoch`, monotonic
///    `(version, epoch)` relative to `local_watermarks`, and no equivocation at equal `(version, epoch)`
/// 5. Every non-tombstoned slot has a matching [`SealedSecret`] in `remote_blobs` whose metadata
///    matches `(vault_id, name, version, epoch)` and whose `canonical_digest()` equals
///    `slot.ciphertext_digest`
///
/// # Errors
///
/// Returns [`SyncError`] on vault mismatch, rollback detection, equivocation, missing blob,
/// blob metadata mismatch, or SHA-256 digest mismatch.
pub fn verify_and_plan_sync(
    local_watermarks: &LocalWatermarks,
    remote_manifest: &VaultManifest,
    remote_blobs: &BTreeMap<SecretName, SealedSecret>,
) -> Result<SyncPlan, SyncError> {
    if remote_manifest.vault_id != local_watermarks.vault_id {
        return Err(SyncError::VaultMismatch {
            expected: local_watermarks.vault_id.clone(),
            found: remote_manifest.vault_id.clone(),
        });
    }
    if remote_manifest.epoch.is_zero() {
        return Err(SyncError::ZeroEpoch);
    }
    if remote_manifest.epoch < local_watermarks.seen_manifest_epoch {
        return Err(SyncError::RollbackDetected {
            secret: None,
            field: RollbackField::ManifestEpoch,
            local: local_watermarks.seen_manifest_epoch.get(),
            remote: remote_manifest.epoch.get(),
        });
    }

    for (name, wm) in &local_watermarks.slots {
        if !remote_manifest.slots.contains_key(name) {
            return Err(SyncError::RollbackDetected {
                secret: Some(name.clone()),
                field: RollbackField::MissingSlot,
                local: wm.seen_version.get(),
                remote: 0,
            });
        }
    }

    let mut actions = Vec::new();
    let mut unchanged_slots = 0_usize;

    for (name, slot) in &remote_manifest.slots {
        let is_unchanged =
            verify_slot_entry(local_watermarks, remote_manifest, remote_blobs, name, slot)?;
        if is_unchanged {
            unchanged_slots += 1;
        } else if slot.tombstoned {
            actions.push(SyncAction::ApplyTombstone {
                name: name.clone(),
                version: slot.version,
                epoch: slot.epoch,
            });
        } else {
            actions.push(SyncAction::FetchAndApply {
                name: name.clone(),
                version: slot.version,
                epoch: slot.epoch,
                digest: slot.ciphertext_digest,
            });
        }
    }

    Ok(SyncPlan {
        vault_id: local_watermarks.vault_id.clone(),
        target_manifest_epoch: remote_manifest.epoch,
        actions,
        unchanged_slots,
    })
}

fn verify_slot_entry(
    local_watermarks: &LocalWatermarks,
    remote_manifest: &VaultManifest,
    remote_blobs: &BTreeMap<SecretName, SealedSecret>,
    name: &SecretName,
    slot: &CloudSlot,
) -> Result<bool, SyncError> {
    if slot.version.is_zero() {
        return Err(SyncError::ZeroVersion {
            secret: name.clone(),
        });
    }
    if slot.epoch.is_zero() {
        return Err(SyncError::ZeroEpoch);
    }
    if slot.epoch > remote_manifest.epoch {
        return Err(SyncError::EpochInconsistency {
            secret: name.clone(),
            slot_epoch: slot.epoch,
            manifest_epoch: remote_manifest.epoch,
        });
    }

    let mut is_unchanged = false;
    if let Some(wm) = local_watermarks.slots.get(name) {
        if slot.version < wm.seen_version {
            return Err(SyncError::RollbackDetected {
                secret: Some(name.clone()),
                field: RollbackField::SlotVersion,
                local: wm.seen_version.get(),
                remote: slot.version.get(),
            });
        }
        if slot.epoch < wm.seen_epoch {
            return Err(SyncError::RollbackDetected {
                secret: Some(name.clone()),
                field: RollbackField::SlotEpoch,
                local: wm.seen_epoch.get(),
                remote: slot.epoch.get(),
            });
        }
        if slot.version == wm.seen_version && slot.epoch == wm.seen_epoch {
            if slot.tombstoned != wm.tombstoned || slot.ciphertext_digest != wm.seen_digest {
                return Err(SyncError::EquivocationDetected {
                    secret: name.clone(),
                    version: slot.version,
                    epoch: slot.epoch,
                });
            }
            is_unchanged = true;
        }
    }

    if !slot.tombstoned {
        let blob = remote_blobs
            .get(name)
            .ok_or_else(|| SyncError::MissingBlob {
                secret: name.clone(),
            })?;
        verify_blob_matches_slot(&remote_manifest.vault_id, name, slot, blob)?;
    }

    Ok(is_unchanged)
}

fn verify_blob_matches_slot(
    vault_id: &VaultId,
    name: &SecretName,
    slot: &CloudSlot,
    blob: &SealedSecret,
) -> Result<(), SyncError> {
    if blob.meta.vault_id != *vault_id {
        return Err(SyncError::BlobMetadataMismatch {
            secret: name.clone(),
            reason: format!(
                "blob vault_id `{}` != manifest `{}`",
                blob.meta.vault_id, vault_id
            ),
        });
    }
    if blob.meta.name != *name {
        return Err(SyncError::BlobMetadataMismatch {
            secret: name.clone(),
            reason: format!("blob name `{}` != slot `{name}`", blob.meta.name),
        });
    }
    if blob.meta.version != slot.version {
        return Err(SyncError::BlobMetadataMismatch {
            secret: name.clone(),
            reason: format!(
                "blob version {} != slot version {}",
                blob.meta.version, slot.version
            ),
        });
    }
    if blob.meta.epoch != slot.epoch {
        return Err(SyncError::BlobMetadataMismatch {
            secret: name.clone(),
            reason: format!(
                "blob epoch {} != slot epoch {}",
                blob.meta.epoch, slot.epoch
            ),
        });
    }
    if blob.payload_epoch.is_zero() || blob.payload_epoch > blob.meta.epoch {
        return Err(SyncError::BlobMetadataMismatch {
            secret: name.clone(),
            reason: format!(
                "invalid blob payload_epoch {} for epoch {}",
                blob.payload_epoch, blob.meta.epoch
            ),
        });
    }
    let actual = blob.canonical_digest();
    if actual != slot.ciphertext_digest {
        return Err(SyncError::DigestMismatch {
            secret: name.clone(),
            expected: slot.ciphertext_digest,
            actual,
        });
    }
    Ok(())
}

/// Verifies `remote_manifest` and `remote_blobs` against `local_watermarks`, returning both the
/// [`SyncPlan`] and the updated monotonic [`LocalWatermarks`].
///
/// Pure and atomic: never mutates the caller's `local_watermarks` on error.
///
/// # Errors
///
/// Returns the same [`SyncError`] cases as [`verify_and_plan_sync`].
pub fn reconcile_sync(
    local_watermarks: &LocalWatermarks,
    remote_manifest: &VaultManifest,
    remote_blobs: &BTreeMap<SecretName, SealedSecret>,
) -> Result<(SyncPlan, LocalWatermarks), SyncError> {
    let plan = verify_and_plan_sync(local_watermarks, remote_manifest, remote_blobs)?;
    let mut next = local_watermarks.clone();
    next.seen_manifest_epoch = remote_manifest.epoch;
    for (name, slot) in &remote_manifest.slots {
        next.slots.insert(
            name.clone(),
            SlotWatermark {
                seen_version: slot.version,
                seen_epoch: slot.epoch,
                seen_digest: slot.ciphertext_digest,
                tombstoned: slot.tombstoned,
            },
        );
    }
    Ok((plan, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{NONCE_LEN, SecretMeta, seal_secret};
    use crate::secret::{DataEncryptionKey, KEY_LEN, KeyEncryptionKey, SecretBytes};

    fn make_blob(name: &str, version: u64, epoch: u64, byte: u8) -> (SecretName, SealedSecret) {
        let vault_id = VaultId::new("vault-sync").unwrap();
        let secret_name = SecretName::new(name).unwrap();
        let meta = SecretMeta {
            vault_id,
            name: secret_name.clone(),
            version: Version::new(version),
            epoch: KeyEpoch::new(epoch),
        };
        let sealed = seal_secret(
            &KeyEncryptionKey::from_bytes([0x11; KEY_LEN]),
            meta,
            &SecretBytes::from_utf8("sk-sync-test-secret-0001"),
            DataEncryptionKey::from_bytes([byte; KEY_LEN]),
            [0x22; NONCE_LEN],
            [0x33; NONCE_LEN],
        )
        .unwrap();
        (secret_name, sealed)
    }

    #[test]
    fn verify_sync_plans_updates_and_blocks_rollbacks_and_tampering() {
        let vault_id = VaultId::new("vault-sync").unwrap();
        let wm0 = LocalWatermarks::new(vault_id.clone());

        let (k1, sealed_v2) = make_blob("openai-api-key", 2, 2, 0x41);
        let mut slots = BTreeMap::new();
        slots.insert(
            k1.clone(),
            CloudSlot {
                version: Version::new(2),
                epoch: KeyEpoch::new(2),
                ciphertext_digest: sealed_v2.canonical_digest(),
                tombstoned: false,
                updated_at: 1_800_000_000,
            },
        );
        let manifest_v2 = VaultManifest {
            vault_id: vault_id.clone(),
            epoch: KeyEpoch::new(2),
            slots,
        };
        let mut blobs_v2 = BTreeMap::new();
        blobs_v2.insert(k1.clone(), sealed_v2);

        let (plan1, wm1) = reconcile_sync(&wm0, &manifest_v2, &blobs_v2).unwrap();
        assert!(plan1.has_changes());
        assert_eq!(plan1.actions.len(), 1);
        assert_eq!(wm1.seen_manifest_epoch, KeyEpoch::new(2));

        // Second sync with identical state sees 0 changes.
        let (plan_idem, _) = reconcile_sync(&wm1, &manifest_v2, &blobs_v2).unwrap();
        assert!(!plan_idem.has_changes());
        assert_eq!(plan_idem.unchanged_slots, 1);

        // Rollback 1: manifest epoch regresses from 2 -> 1.
        let mut rollback_manifest = manifest_v2.clone();
        rollback_manifest.epoch = KeyEpoch::new(1);
        assert!(matches!(
            verify_and_plan_sync(&wm1, &rollback_manifest, &blobs_v2),
            Err(SyncError::RollbackDetected {
                field: RollbackField::ManifestEpoch,
                ..
            })
        ));

        // Rollback 2: slot version regresses from 2 -> 1.
        let (_, sealed_v1) = make_blob("openai-api-key", 1, 2, 0x41);
        let mut stale_manifest = manifest_v2.clone();
        stale_manifest.slots.get_mut(&k1).unwrap().version = Version::new(1);
        stale_manifest.slots.get_mut(&k1).unwrap().ciphertext_digest = sealed_v1.canonical_digest();
        let mut blobs_v1 = BTreeMap::new();
        blobs_v1.insert(k1.clone(), sealed_v1);
        assert!(matches!(
            verify_and_plan_sync(&wm1, &stale_manifest, &blobs_v1),
            Err(SyncError::RollbackDetected {
                field: RollbackField::SlotVersion,
                ..
            })
        ));

        // Rollback 3: existing slot deleted silently from manifest.
        let empty_manifest = VaultManifest {
            vault_id,
            epoch: KeyEpoch::new(2),
            slots: BTreeMap::new(),
        };
        assert!(matches!(
            verify_and_plan_sync(&wm1, &empty_manifest, &BTreeMap::new()),
            Err(SyncError::RollbackDetected {
                field: RollbackField::MissingSlot,
                ..
            })
        ));

        // Tamper 4: 1-bit flip in blob fails DigestMismatch.
        let mut bad_blobs = blobs_v2;
        bad_blobs.get_mut(&k1).unwrap().ciphertext[0] ^= 1;
        assert!(matches!(
            verify_and_plan_sync(&wm1, &manifest_v2, &bad_blobs),
            Err(SyncError::DigestMismatch { .. })
        ));
    }
}
