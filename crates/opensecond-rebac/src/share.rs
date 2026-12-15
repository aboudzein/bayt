//! Attenuated, time-bounded, use-limited, revocable share links ([`ShareGrant`] and
//! [`ShareLedger`]) granting direct relationship tuples upon constant-time digest verification.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::error::{IdError, ShareError};
use crate::id::{
    ContentDigest, ObjectRef, RelationName, SHARE_TOKEN_DIGEST_TAG, ShareTokenId, SubjectRef,
    TupleKey, Zookie,
};
use crate::store::TupleStore;

/// Computes the canonical domain-tagged SHA-256 digest of a raw bearer share token.
///
/// Hosts generate high-entropy bearer tokens outside this crate and store only the resulting
/// [`ContentDigest`] in [`ShareGrant`].
#[must_use]
pub fn hash_share_token(raw_token: &[u8]) -> ContentDigest {
    ContentDigest::of_tagged(SHARE_TOKEN_DIGEST_TAG, raw_token)
}

/// Parameters required to create a validated [`ShareGrant`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShareGrantSpec {
    /// Unique identifier for this share grant record.
    pub id: ShareTokenId,
    /// Constant-time SHA-256 digest of the secret bearer token (`hash_share_token`).
    pub token_digest: ContentDigest,
    /// Target resource object this share link grants access to.
    pub object: ObjectRef,
    /// Attenuated relation granted on `object` when redeemed (for example, `viewer`).
    pub granted_relation: RelationName,
    /// Principal who issued the share link.
    pub issuer: ObjectRef,
    /// Issuance Unix timestamp (seconds).
    pub issued_at: u64,
    /// Expiration Unix timestamp (seconds, strictly greater than `issued_at`).
    pub expires_at: u64,
    /// Maximum number of redemptions allowed (`>= 1`).
    pub max_uses: u32,
}

/// Attenuated, expiring, use-bounded, revocable capability for sharing an [`ObjectRef`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShareGrant {
    /// Unique identifier for this share grant.
    pub id: ShareTokenId,
    /// Constant-time SHA-256 digest of the secret bearer token.
    pub token_digest: ContentDigest,
    /// Target resource object granted on redemption.
    pub object: ObjectRef,
    /// Specific relation granted on `object`.
    pub granted_relation: RelationName,
    /// Principal who issued this share grant.
    pub issuer: ObjectRef,
    /// Issuance Unix timestamp (seconds).
    pub issued_at: u64,
    /// Expiration Unix timestamp (seconds; expired when `now >= expires_at`).
    pub expires_at: u64,
    /// Maximum allowed redemptions (`>= 1`).
    pub max_uses: u32,
    /// Number of redemptions consumed so far (`0..=max_uses`).
    pub uses_consumed: u32,
    /// Whether this grant has been explicitly revoked.
    pub revoked: bool,
}

impl ShareGrant {
    /// Validates `spec` and constructs a fresh unused, unrevoked [`ShareGrant`].
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::InvalidExpiry`] if `expires_at <= issued_at`, or
    /// [`ShareError::ZeroMaxUses`] if `max_uses == 0`.
    pub fn new(spec: ShareGrantSpec) -> Result<Self, ShareError> {
        let grant = Self {
            id: spec.id,
            token_digest: spec.token_digest,
            object: spec.object,
            granted_relation: spec.granted_relation,
            issuer: spec.issuer,
            issued_at: spec.issued_at,
            expires_at: spec.expires_at,
            max_uses: spec.max_uses,
            uses_consumed: 0,
            revoked: false,
        };
        grant.validate()?;
        Ok(grant)
    }

    /// Validates structural invariants of this share grant.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError`] if `expires_at <= issued_at`, `max_uses == 0`, or
    /// `uses_consumed > max_uses`.
    pub fn validate(&self) -> Result<(), ShareError> {
        if self.expires_at <= self.issued_at {
            return Err(ShareError::InvalidExpiry {
                issued_at: self.issued_at,
                expires_at: self.expires_at,
            });
        }
        if self.max_uses == 0 {
            return Err(ShareError::ZeroMaxUses);
        }
        if self.uses_consumed > self.max_uses {
            return Err(ShareError::InvalidGrant {
                reason: format!(
                    "uses_consumed ({}) exceeds max_uses ({})",
                    self.uses_consumed, self.max_uses
                ),
            });
        }
        Ok(())
    }

    /// Returns the number of remaining redemptions (`max_uses - uses_consumed`).
    #[must_use]
    pub const fn remaining_uses(&self) -> u32 {
        self.max_uses.saturating_sub(self.uses_consumed)
    }

    /// Returns `true` when `now >= expires_at`.
    #[must_use]
    pub const fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Returns `true` if the grant is unrevoked, within `[issued_at, expires_at)`, and has
    /// remaining uses.
    #[must_use]
    pub const fn is_active(&self, now: u64) -> bool {
        !self.revoked
            && now >= self.issued_at
            && now < self.expires_at
            && self.uses_consumed < self.max_uses
    }
}

/// Deterministic serializable ledger storing [`ShareGrant`] records indexed by [`ShareTokenId`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareLedger {
    grants: BTreeMap<ShareTokenId, ShareGrant>,
}

impl ShareLedger {
    /// Creates an empty [`ShareLedger`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grants: BTreeMap::new(),
        }
    }

    /// Returns the number of registered grants.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants.len()
    }

    /// Returns `true` if the ledger holds zero grants.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Inserts a validated [`ShareGrant`], rejecting duplicate IDs and duplicate token digests.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError::DuplicateShareId`], [`ShareError::DuplicateTokenDigest`], or grant
    /// validation [`ShareError`].
    pub fn insert(&mut self, grant: ShareGrant) -> Result<(), ShareError> {
        grant.validate()?;
        if self.grants.contains_key(&grant.id) {
            return Err(ShareError::DuplicateShareId { id: grant.id });
        }
        let mut digest_clash = false;
        for existing in self.grants.values() {
            if bool::from(
                existing
                    .token_digest
                    .as_bytes()
                    .ct_eq(grant.token_digest.as_bytes()),
            ) {
                digest_clash = true;
            }
        }
        if digest_clash {
            return Err(ShareError::DuplicateTokenDigest);
        }
        self.grants.insert(grant.id.clone(), grant);
        Ok(())
    }

    /// Looks up a share grant by [`ShareTokenId`].
    #[must_use]
    pub fn get(&self, id: &ShareTokenId) -> Option<&ShareGrant> {
        self.grants.get(id)
    }

    /// Returns a read-only reference to all grants ordered by [`ShareTokenId`].
    #[must_use]
    pub const fn grants(&self) -> &BTreeMap<ShareTokenId, ShareGrant> {
        &self.grants
    }

    /// Returns all share grants targeting `object` ordered by [`ShareTokenId`].
    #[must_use]
    pub fn grants_for_object(&self, object: &ObjectRef) -> Vec<&ShareGrant> {
        self.grants
            .values()
            .filter(|g| &g.object == object)
            .collect()
    }
}

/// Receipt produced by a successful [`redeem_share`] call.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShareRedemption {
    /// Identifier of the redeemed [`ShareGrant`].
    pub share_id: ShareTokenId,
    /// Direct relationship tuple written into [`TupleStore`].
    pub tuple: TupleKey,
    /// Snapshot causal revision [`Zookie`] after committing `tuple`.
    pub zookie: Zookie,
    /// Remaining uses left on the share grant after this redemption.
    pub remaining_uses: u32,
}

/// Constant-time validates `raw_token_digest` against `ledger`, checks revocation, expiry, and
/// remaining use budget at `now`, writes `object#granted_relation@redeemer` into `store`, and
/// increments `uses_consumed`.
///
/// Scanning every entry via `subtle::ConstantTimeEq` avoids leaking valid token prefixes by timing,
/// and `store.add` completes before `uses_consumed` increments so overflow leaves state untouched.
///
/// # Errors
///
/// Returns [`ShareError::InvalidToken`], [`ShareError::Revoked`],
/// [`ShareError::ClockRegression`], [`ShareError::Expired`], [`ShareError::UsesExhausted`], or
/// [`ShareError::ZookieOverflow`].
pub fn redeem_share(
    ledger: &mut ShareLedger,
    store: &mut TupleStore,
    raw_token_digest: &ContentDigest,
    redeemer: ObjectRef,
    now: u64,
) -> Result<ShareRedemption, ShareError> {
    let mut matched_id: Option<ShareTokenId> = None;
    for (id, grant) in &ledger.grants {
        if bool::from(
            grant
                .token_digest
                .as_bytes()
                .ct_eq(raw_token_digest.as_bytes()),
        ) {
            matched_id = Some(id.clone());
        }
    }

    let id = matched_id.ok_or(ShareError::InvalidToken)?;
    let grant = ledger.grants.get_mut(&id).ok_or(ShareError::InvalidToken)?;
    grant.validate()?;

    if grant.revoked {
        return Err(ShareError::Revoked { id });
    }
    if now < grant.issued_at {
        return Err(ShareError::ClockRegression {
            issued_at: grant.issued_at,
            now,
        });
    }
    if grant.is_expired(now) {
        return Err(ShareError::Expired {
            id,
            expires_at: grant.expires_at,
            now,
        });
    }
    if grant.uses_consumed >= grant.max_uses {
        return Err(ShareError::UsesExhausted {
            id,
            max_uses: grant.max_uses,
        });
    }

    let tuple = TupleKey::new(
        grant.object.clone(),
        grant.granted_relation.clone(),
        SubjectRef::Direct(redeemer),
    );
    let zookie = store.add(tuple.clone()).map_err(|err| match err {
        IdError::ZookieOverflow { current } => ShareError::ZookieOverflow { current },
        other => ShareError::InvalidGrant {
            reason: other.to_string(),
        },
    })?;

    grant.uses_consumed += 1;
    let remaining_uses = grant.remaining_uses();

    Ok(ShareRedemption {
        share_id: id,
        tuple,
        zookie,
        remaining_uses,
    })
}

/// Revokes the share grant identified by `id`.
///
/// Returns `Ok(true)` if the grant transitioned from active to revoked, `Ok(false)` if it was
/// already revoked, or [`ShareError::ShareNotFound`] if missing.
///
/// # Errors
///
/// Returns [`ShareError::ShareNotFound`] when `id` is absent from `ledger`.
pub fn revoke_share(ledger: &mut ShareLedger, id: &ShareTokenId) -> Result<bool, ShareError> {
    let grant = ledger
        .grants
        .get_mut(id)
        .ok_or_else(|| ShareError::ShareNotFound { id: id.clone() })?;
    if grant.revoked {
        return Ok(false);
    }
    grant.revoked = true;
    Ok(true)
}

/// Revokes every non-revoked share grant in `ledger` targeting `object`, returning the count of
/// newly revoked grants.
pub fn revoke_object_shares(ledger: &mut ShareLedger, object: &ObjectRef) -> usize {
    let mut newly_revoked = 0_usize;
    for grant in ledger.grants.values_mut() {
        if &grant.object == object && !grant.revoked {
            grant.revoked = true;
            newly_revoked += 1;
        }
    }
    newly_revoked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SnapshotView as _;

    fn sample_spec(id: &str, token: &[u8], max_uses: u32) -> ShareGrantSpec {
        ShareGrantSpec {
            id: ShareTokenId::new(id).unwrap(),
            token_digest: hash_share_token(token),
            object: ObjectRef::parse("document:spec-1").unwrap(),
            granted_relation: RelationName::new("viewer").unwrap(),
            issuer: ObjectRef::parse("user:alice").unwrap(),
            issued_at: 1_000,
            expires_at: 2_000,
            max_uses,
        }
    }

    #[test]
    fn redeem_enforces_expiry_uses_revocation_and_constant_time_digest() {
        let mut ledger = ShareLedger::new();
        let mut store = TupleStore::new();

        let grant = ShareGrant::new(sample_spec("share-1", b"secret-token-v1", 2)).unwrap();
        let id = grant.id.clone();
        ledger.insert(grant).unwrap();

        // Wrong token fails without touching store or uses_consumed.
        assert_eq!(
            redeem_share(
                &mut ledger,
                &mut store,
                &hash_share_token(b"wrong-token"),
                ObjectRef::parse("user:friend").unwrap(),
                1_500,
            ),
            Err(ShareError::InvalidToken)
        );
        assert!(store.is_empty());

        // Clock before issued_at is rejected.
        assert!(matches!(
            redeem_share(
                &mut ledger,
                &mut store,
                &hash_share_token(b"secret-token-v1"),
                ObjectRef::parse("user:friend").unwrap(),
                999,
            ),
            Err(ShareError::ClockRegression { .. })
        ));

        // First redemption succeeds.
        let r1 = redeem_share(
            &mut ledger,
            &mut store,
            &hash_share_token(b"secret-token-v1"),
            ObjectRef::parse("user:friend-1").unwrap(),
            1_200,
        )
        .unwrap();
        assert_eq!(r1.remaining_uses, 1);
        assert!(store.contains(&r1.tuple));

        // Expired at exact boundary `now == expires_at`.
        assert_eq!(
            redeem_share(
                &mut ledger,
                &mut store,
                &hash_share_token(b"secret-token-v1"),
                ObjectRef::parse("user:friend-2").unwrap(),
                2_000,
            ),
            Err(ShareError::Expired {
                id: id.clone(),
                expires_at: 2_000,
                now: 2_000,
            })
        );

        // Second redemption before expiry consumes last use.
        let r2 = redeem_share(
            &mut ledger,
            &mut store,
            &hash_share_token(b"secret-token-v1"),
            ObjectRef::parse("user:friend-2").unwrap(),
            1_999,
        )
        .unwrap();
        assert_eq!(r2.remaining_uses, 0);

        // Third redemption fails with UsesExhausted.
        assert_eq!(
            redeem_share(
                &mut ledger,
                &mut store,
                &hash_share_token(b"secret-token-v1"),
                ObjectRef::parse("user:friend-3").unwrap(),
                1_999,
            ),
            Err(ShareError::UsesExhausted {
                id: id.clone(),
                max_uses: 2,
            })
        );

        // Revocation transitions cleanly and blocks further use.
        let g2 = ShareGrant::new(sample_spec("share-2", b"secret-token-v2", 5)).unwrap();
        let g2_id = g2.id.clone();
        ledger.insert(g2).unwrap();
        assert_eq!(revoke_share(&mut ledger, &g2_id), Ok(true));
        assert_eq!(revoke_share(&mut ledger, &g2_id), Ok(false));
        assert_eq!(
            redeem_share(
                &mut ledger,
                &mut store,
                &hash_share_token(b"secret-token-v2"),
                ObjectRef::parse("user:friend-3").unwrap(),
                1_200,
            ),
            Err(ShareError::Revoked { id: g2_id })
        );
    }

    #[test]
    fn revoke_object_shares_revokes_only_target_object() {
        let mut ledger = ShareLedger::new();
        let g1 = ShareGrant::new(sample_spec("s1", b"tok-1", 1)).unwrap();
        let mut s2 = sample_spec("s2", b"tok-2", 1);
        s2.object = ObjectRef::parse("document:other").unwrap();
        let g2 = ShareGrant::new(s2).unwrap();

        ledger.insert(g1).unwrap();
        ledger.insert(g2).unwrap();

        let count =
            revoke_object_shares(&mut ledger, &ObjectRef::parse("document:spec-1").unwrap());
        assert_eq!(count, 1);
        assert!(
            ledger
                .get(&ShareTokenId::new("s1").unwrap())
                .unwrap()
                .revoked
        );
        assert!(
            !ledger
                .get(&ShareTokenId::new("s2").unwrap())
                .unwrap()
                .revoked
        );
    }
}
