//! Capability grants, monotonic attenuation, and wildcard target containment.
//!
//! A [`CapabilityGrant`] binds a subject principal, an issuing [`Authority`], a bounded time
//! window `[issued_at, expires_at)`, a [`ScopeConstraint`], and a [`UseLimit`]. Derived grants
//! created via [`CapabilityGrant::attenuate`] or [`CapabilityGrant::attenuate_to_request`] can
//! only narrow constraints; any widening is rejected with [`AttenuationError::WideningForbidden`].

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::display::is_invisible;
use crate::effect::{EffectClass, EffectRequest, PayloadDigest, put_bytes};
use crate::error::{AttenuationError, CapabilityError, IdError};
use crate::principal::{Authority, PrincipalId};

/// Domain tag prefixed onto every canonical [`CapabilityGrant`] byte encoding.
pub const GRANT_DIGEST_TAG: &str = "bayt-capability-grant-v1";

/// Maximum byte length of a [`GrantId`].
pub const GRANT_ID_MAX_LEN: usize = 64;

/// Maximum byte length of a [`ScopeConstraint::Standing`] target pattern.
pub const TARGET_PATTERN_MAX_LEN: usize = 1024;

/// A validated capability grant identifier (`1..=64` ASCII bytes: leading `[a-zA-Z0-9]`,
/// remaining `[a-zA-Z0-9._:-]`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(String);

impl GrantId {
    /// Validates and constructs a [`GrantId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if empty, longer than [`GRANT_ID_MAX_LEN`], or containing invisible
    /// or disallowed characters.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
        Self::parse(raw.as_ref())
    }

    /// Parses a string slice into a [`GrantId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] on invalid grant identifier syntax.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        if text.is_empty() {
            return Err(IdError::Empty);
        }
        if text.len() > GRANT_ID_MAX_LEN {
            return Err(IdError::TooLong {
                max: GRANT_ID_MAX_LEN,
                found: text.len(),
            });
        }
        for (idx, ch) in text.char_indices() {
            if is_invisible(ch) || ch.is_control() {
                return Err(IdError::InvisibleCharacter {
                    codepoint: u32::from(ch),
                    position: idx,
                });
            }
            if idx == 0 {
                if !ch.is_ascii_alphanumeric() {
                    return Err(IdError::LeadingCharacter { ch });
                }
            } else if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-')) {
                return Err(IdError::InvalidCharacter { ch, position: idx });
            }
        }
        Ok(Self(text.to_owned()))
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for GrantId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for GrantId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GrantId({:?})", self.0)
    }
}

impl Serialize for GrantId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for GrantId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// How many times a [`CapabilityGrant`] may be committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum UseLimit {
    /// Linear capability: usable strictly once. Mandatory for all fixed-core effects.
    SingleUse,
    /// Usable up to `u32` times.
    Bounded(u32),
    /// Usable without a per-grant use counter ceiling (still bounded by time and revocations).
    Unlimited,
}

impl UseLimit {
    /// Returns the finite cap if bounded, or `None` for [`UseLimit::Unlimited`].
    #[must_use]
    pub const fn max_uses(self) -> Option<u32> {
        match self {
            Self::SingleUse => Some(1),
            Self::Bounded(n) => Some(n),
            Self::Unlimited => None,
        }
    }

    /// Returns the remaining uses given `consumed`, or `None` if unlimited.
    #[must_use]
    pub const fn remaining(self, consumed: u32) -> Option<u32> {
        match self.max_uses() {
            Some(max) => Some(max.saturating_sub(consumed)),
            None => None,
        }
    }

    /// Returns `true` if no further uses remain.
    #[must_use]
    pub const fn is_exhausted(self, consumed: u32) -> bool {
        match self.max_uses() {
            Some(max) => consumed >= max,
            None => false,
        }
    }

    /// Returns `true` if `self` permits no more invocations than `parent` still has remaining.
    #[must_use]
    pub const fn is_narrower_or_equal(self, parent: Self, parent_consumed: u32) -> bool {
        match (self.max_uses(), parent.remaining(parent_consumed)) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(child_max), Some(parent_remaining)) => child_max <= parent_remaining,
        }
    }
}

/// Scope of requests a [`CapabilityGrant`] may authorize.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScopeConstraint {
    /// Covers only requests whose canonical [`PayloadDigest`] equals this digest.
    ExactPayload(PayloadDigest),
    /// Covers non-fixed-core effects inside a single [`ScopeId`](crate::effect::ScopeId) whose
    /// effective class belongs to `allowed_classes`.
    JobScope {
        /// Enclosing task or job identifier.
        scope_id: crate::effect::ScopeId,
        /// Permitted non-fixed-core effect classes within this job.
        allowed_classes: BTreeSet<EffectClass>,
    },
    /// Covers non-fixed-core effects matching a case-insensitive `*`-wildcard target pattern.
    Standing {
        /// Case-insensitive `*`-wildcard target pattern (cannot be blank or solely `*`).
        target: String,
        /// Permitted non-fixed-core effect classes for matching targets.
        allowed_classes: BTreeSet<EffectClass>,
    },
}

impl ScopeConstraint {
    /// Validates structural invariants and rejects fixed-core classes inside [`JobScope`](Self::JobScope)
    /// or [`Standing`](Self::Standing).
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] if `allowed_classes` is empty, contains any fixed-core class,
    /// contains an invalid custom class, or has an invalid standing target pattern.
    pub fn validate(&self) -> Result<(), CapabilityError> {
        match self {
            Self::ExactPayload(_) => Ok(()),
            Self::JobScope {
                allowed_classes, ..
            } => validate_allowed_classes(allowed_classes),
            Self::Standing {
                target,
                allowed_classes,
            } => {
                validate_target_pattern(target)?;
                validate_allowed_classes(allowed_classes)
            }
        }
    }

    /// Returns `true` if `self` authorizes a strict or equal subset of what `parent` authorizes
    /// without requiring access to an underlying [`EffectRequest`].
    ///
    /// Note: narrowing `JobScope` or `Standing` to `ExactPayload` requires inspecting the target
    /// [`EffectRequest`] via [`CapabilityGrant::attenuate_to_request`]; without the request, an
    /// arbitrary digest cannot be proven to lie inside `parent`.
    #[must_use]
    pub fn is_narrower_or_equal(&self, parent: &Self) -> bool {
        match (self, parent) {
            (Self::ExactPayload(child), Self::ExactPayload(par)) => child == par,
            (
                Self::JobScope {
                    scope_id: child_scope,
                    allowed_classes: child_classes,
                },
                Self::JobScope {
                    scope_id: parent_scope,
                    allowed_classes: parent_classes,
                },
            ) => {
                child_scope == parent_scope
                    && !child_classes.is_empty()
                    && child_classes.is_subset(parent_classes)
            }
            (
                Self::Standing {
                    target: child_target,
                    allowed_classes: child_classes,
                },
                Self::Standing {
                    target: parent_target,
                    allowed_classes: parent_classes,
                },
            ) => {
                !child_classes.is_empty()
                    && child_classes.is_subset(parent_classes)
                    && target_pattern_is_narrower(parent_target, child_target)
            }
            _ => false,
        }
    }
}

fn validate_allowed_classes(classes: &BTreeSet<EffectClass>) -> Result<(), CapabilityError> {
    if classes.is_empty() {
        return Err(CapabilityError::InvalidGrant {
            reason: "allowed_classes must not be empty".to_owned(),
        });
    }
    for class in classes {
        if let EffectClass::Custom(name) = class {
            let _ = EffectClass::custom(name.clone())?;
        }
        if class.is_fixed_core() {
            return Err(CapabilityError::FixedCoreGrantForbidden {
                effect: class.clone(),
                reason: "fixed-core classes require exact-payload single-use owner grants"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

/// Validates a [`ScopeConstraint::Standing`] wildcard target pattern.
///
/// # Errors
///
/// Returns [`CapabilityError::InvalidGrant`] if blank, bare wildcard (`*` / `**`), oversized,
/// or containing control or invisible Unicode characters.
pub fn validate_target_pattern(pattern: &str) -> Result<(), CapabilityError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(CapabilityError::InvalidGrant {
            reason: "standing target pattern must not be blank".to_owned(),
        });
    }
    if trimmed.len() > TARGET_PATTERN_MAX_LEN {
        return Err(CapabilityError::InvalidGrant {
            reason: format!(
                "standing target pattern length {} exceeds {TARGET_PATTERN_MAX_LEN} bytes",
                trimmed.len()
            ),
        });
    }
    if trimmed.chars().all(|ch| ch == '*') {
        return Err(CapabilityError::InvalidGrant {
            reason: "bare wildcard standing target (`*`) is forbidden".to_owned(),
        });
    }
    for ch in trimmed.chars() {
        if is_invisible(ch) || ch.is_control() {
            return Err(CapabilityError::InvalidGrant {
                reason: format!(
                    "standing target pattern contains forbidden invisible/control character U+{:04X}",
                    u32::from(ch)
                ),
            });
        }
    }
    Ok(())
}

/// Case-insensitive `*`-wildcard matching where `*` matches zero or more characters across the
/// full `target`.
#[must_use]
pub fn target_matches(pattern: &str, target: &str) -> bool {
    let pattern: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let target: Vec<char> = target.to_lowercase().chars().collect();
    let (mut p, mut t) = (0_usize, 0_usize);
    let mut star: Option<(usize, usize)> = None;
    while t < target.len() {
        if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == target[t] {
            p += 1;
            t += 1;
        } else if let Some((star_p, from_t)) = star {
            p = star_p + 1;
            t = from_t + 1;
            star = Some((star_p, from_t + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|ch| *ch == '*')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlobAtom {
    Char(char),
    Star,
}

fn parse_glob_atoms(raw: &str) -> Vec<GlobAtom> {
    let mut atoms = Vec::new();
    for ch in raw.trim().to_lowercase().chars() {
        if ch == '*' {
            if !matches!(atoms.last(), Some(GlobAtom::Star)) {
                atoms.push(GlobAtom::Star);
            }
        } else {
            atoms.push(GlobAtom::Char(ch));
        }
    }
    atoms
}

/// Returns `true` iff the language matched by `child` is a subset of the language matched by
/// `parent` (`∀ s: target_matches(child, s) ⇒ target_matches(parent, s)`).
#[must_use]
pub fn target_pattern_is_narrower(parent: &str, child: &str) -> bool {
    let parent_atoms = parse_glob_atoms(parent);
    let child_atoms = parse_glob_atoms(child);
    let m = child_atoms.len();
    let n = parent_atoms.len();

    // `dp[c][p]` is true iff every string matching `child[c..]` also matches `parent[p..]`.
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for p in (0..n).rev() {
        dp[m][p] = parent_atoms[p] == GlobAtom::Star && dp[m][p + 1];
    }

    for c in (0..m).rev() {
        for p in (0..n).rev() {
            dp[c][p] = match (child_atoms[c], parent_atoms[p]) {
                (GlobAtom::Star | GlobAtom::Char(_), GlobAtom::Star) => {
                    dp[c + 1][p] || dp[c][p + 1]
                }
                (GlobAtom::Star, GlobAtom::Char(_)) => false,
                (GlobAtom::Char(ch_c), GlobAtom::Char(ch_p)) => ch_c == ch_p && dp[c + 1][p + 1],
            };
        }
    }

    dp[0][0]
}

/// Parameters for deriving an attenuated child grant from a parent [`CapabilityGrant`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttenuationSpec {
    /// Distinct [`GrantId`] for the child grant.
    pub grant_id: GrantId,
    /// Optional subject; when `Some`, must match the parent's `subject`.
    pub subject: Option<PrincipalId>,
    /// Optional issuer authority; when `Some`, the parent's `issuer` must satisfy it.
    pub issuer: Option<Authority>,
    /// Validity window start (must satisfy `issued_at >= parent.issued_at`).
    pub issued_at: u64,
    /// Validity window end (must satisfy `issued_at < expires_at <= parent.expires_at`).
    pub expires_at: u64,
    /// Derived scope (must satisfy `scope.is_narrower_or_equal(&parent.scope)`).
    pub scope: ScopeConstraint,
    /// Derived use limit (must satisfy `uses.is_narrower_or_equal(&parent.uses, parent.uses_consumed)`).
    pub uses: UseLimit,
}

/// An unforgeable, bounded capability grant evaluated by the [`ReferenceMonitor`](crate::monitor::ReferenceMonitor).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapabilityGrant {
    /// Unique identifier for this grant.
    pub id: GrantId,
    /// Principal authorized to exercise this grant.
    pub subject: PrincipalId,
    /// Authority that issued or attenuated this grant.
    pub issuer: Authority,
    /// Inclusive start timestamp (Unix seconds).
    pub issued_at: u64,
    /// Exclusive expiration timestamp (Unix seconds).
    pub expires_at: u64,
    /// Constraint defining which effects are covered.
    pub scope: ScopeConstraint,
    /// Invocation ceiling.
    pub uses: UseLimit,
    /// Number of invocations committed so far.
    pub uses_consumed: u32,
    /// Optional parent grant identifier when derived via attenuation.
    pub parent_grant_id: Option<GrantId>,
}

#[derive(Deserialize)]
struct RawCapabilityGrant {
    id: GrantId,
    subject: PrincipalId,
    issuer: Authority,
    issued_at: u64,
    expires_at: u64,
    scope: ScopeConstraint,
    uses: UseLimit,
    uses_consumed: u32,
    parent_grant_id: Option<GrantId>,
}

impl<'de> Deserialize<'de> for CapabilityGrant {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawCapabilityGrant::deserialize(deserializer)?;
        let grant = Self {
            id: raw.id,
            subject: raw.subject,
            issuer: raw.issuer,
            issued_at: raw.issued_at,
            expires_at: raw.expires_at,
            scope: raw.scope,
            uses: raw.uses,
            uses_consumed: raw.uses_consumed,
            parent_grant_id: raw.parent_grant_id,
        };
        grant.validate().map_err(serde::de::Error::custom)?;
        Ok(grant)
    }
}

impl CapabilityGrant {
    /// Validates and constructs a [`CapabilityGrant`].
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] if `issued_at >= expires_at`, `parent_grant_id == Some(&id)`,
    /// or `scope` fails validation.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit domain fields avoid unvalidated builder defaults"
    )]
    pub fn new(
        id: GrantId,
        subject: PrincipalId,
        issuer: Authority,
        issued_at: u64,
        expires_at: u64,
        scope: ScopeConstraint,
        uses: UseLimit,
        parent_grant_id: Option<GrantId>,
    ) -> Result<Self, CapabilityError> {
        let grant = Self {
            id,
            subject,
            issuer,
            issued_at,
            expires_at,
            scope,
            uses,
            uses_consumed: 0,
            parent_grant_id,
        };
        grant.validate()?;
        Ok(grant)
    }

    /// Validates all structural invariants of this grant.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] on invalid time windows, self-parenting, or invalid scope
    /// constraints.
    pub fn validate(&self) -> Result<(), CapabilityError> {
        if self.issued_at >= self.expires_at {
            return Err(CapabilityError::InvalidGrant {
                reason: format!(
                    "issued_at ({}) must be strictly less than expires_at ({})",
                    self.issued_at, self.expires_at
                ),
            });
        }
        if self.parent_grant_id.as_ref() == Some(&self.id) {
            return Err(CapabilityError::InvalidGrant {
                reason: format!("grant `{}` cannot list itself as parent", self.id),
            });
        }
        self.scope.validate()
    }

    /// Serializes the immutable terms of this grant into canonical length-prefixed bytes
    /// prefixed with [`GRANT_DIGEST_TAG`] (excluding mutable `uses_consumed`).
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        put_bytes(&mut out, GRANT_DIGEST_TAG.as_bytes());
        put_bytes(&mut out, self.id.as_str().as_bytes());
        put_bytes(&mut out, self.subject.as_str().as_bytes());

        match &self.issuer {
            Authority::Owner => out.push(0),
            Authority::Issuer(principal) => {
                out.push(1);
                put_bytes(&mut out, principal.as_str().as_bytes());
            }
            Authority::Autonomous => out.push(2),
        }

        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());

        match &self.scope {
            ScopeConstraint::ExactPayload(digest) => {
                out.push(0);
                out.extend_from_slice(digest.as_bytes());
            }
            ScopeConstraint::JobScope {
                scope_id,
                allowed_classes,
            } => {
                out.push(1);
                put_bytes(&mut out, scope_id.as_str().as_bytes());
                out.extend_from_slice(
                    &u64::try_from(allowed_classes.len())
                        .unwrap_or(u64::MAX)
                        .to_be_bytes(),
                );
                for class in allowed_classes {
                    put_bytes(&mut out, class.canonical_name().as_bytes());
                }
            }
            ScopeConstraint::Standing {
                target,
                allowed_classes,
            } => {
                out.push(2);
                put_bytes(&mut out, target.trim().to_lowercase().as_bytes());
                out.extend_from_slice(
                    &u64::try_from(allowed_classes.len())
                        .unwrap_or(u64::MAX)
                        .to_be_bytes(),
                );
                for class in allowed_classes {
                    put_bytes(&mut out, class.canonical_name().as_bytes());
                }
            }
        }

        match self.uses {
            UseLimit::SingleUse => out.push(0),
            UseLimit::Bounded(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_be_bytes());
            }
            UseLimit::Unlimited => out.push(2),
        }

        match &self.parent_grant_id {
            Some(parent_id) => {
                out.push(1);
                put_bytes(&mut out, parent_id.as_str().as_bytes());
            }
            None => out.push(0),
        }
        out
    }

    /// Computes the canonical SHA-256 [`PayloadDigest`] over [`Self::canonical_bytes`].
    #[must_use]
    pub fn digest(&self) -> PayloadDigest {
        PayloadDigest::sha256_raw(&self.canonical_bytes())
    }

    /// Returns `true` if `now` lies within `[issued_at, expires_at)`.
    #[must_use]
    pub const fn is_active_at(&self, now: u64) -> bool {
        self.issued_at <= now && now < self.expires_at
    }

    /// Returns `true` if all uses of this grant have been consumed.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.uses.is_exhausted(self.uses_consumed)
    }

    /// Returns the remaining uses of this grant, or `None` if unlimited.
    #[must_use]
    pub const fn remaining_uses(&self) -> Option<u32> {
        self.uses.remaining(self.uses_consumed)
    }

    /// Returns `true` if this grant covers `req` at timestamp `now`, enforcing fixed-core
    /// non-bypassability.
    #[must_use]
    pub fn covers_request(&self, req: &EffectRequest, now: u64) -> bool {
        self.check_request_coverage(req, now).is_ok()
    }

    /// Checks whether this grant covers `req` at `now`, returning a diagnostic reason on failure.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason string if validation, actor binding, time window, use
    /// limit, fixed-core rules, or scope constraints do not match `req`.
    pub fn check_request_coverage(&self, req: &EffectRequest, now: u64) -> Result<(), String> {
        if let Err(err) = self.validate() {
            return Err(err.to_string());
        }
        if self.subject != req.actor {
            return Err(format!(
                "grant subject `{}` does not match actor `{}`",
                self.subject, req.actor
            ));
        }
        if !self.is_active_at(now) {
            return Err(format!(
                "grant inactive at {now} (window {}..{})",
                self.issued_at, self.expires_at
            ));
        }
        if self.is_exhausted() {
            return Err("grant uses exhausted".to_owned());
        }

        let effective = req.effective_class();
        let digest = req.payload_digest();

        if effective.is_fixed_core() {
            if !self.issuer.is_owner() {
                return Err(format!(
                    "fixed-core effect `{effective}` requires owner issuer"
                ));
            }
            if self.parent_grant_id.is_some() {
                return Err(format!(
                    "fixed-core effect `{effective}` cannot use an attenuated grant"
                ));
            }
            if self.uses != UseLimit::SingleUse {
                return Err(format!(
                    "fixed-core effect `{effective}` requires SingleUse grant"
                ));
            }
            return match &self.scope {
                ScopeConstraint::ExactPayload(expected) if *expected == digest => Ok(()),
                ScopeConstraint::ExactPayload(_) => {
                    Err("exact payload digest mismatch for fixed-core request".to_owned())
                }
                ScopeConstraint::JobScope { .. } | ScopeConstraint::Standing { .. } => {
                    Err(format!(
                        "fixed-core effect `{effective}` cannot be covered by broad job/standing grant"
                    ))
                }
            };
        }

        match &self.scope {
            ScopeConstraint::ExactPayload(expected) => {
                if *expected == digest {
                    Ok(())
                } else {
                    Err("exact payload digest mismatch".to_owned())
                }
            }
            ScopeConstraint::JobScope {
                scope_id,
                allowed_classes,
            } => {
                if req.scope_id.as_ref() != Some(scope_id) {
                    return Err(format!("request scope_id does not match `{scope_id}`"));
                }
                if !allowed_classes.contains(&effective) {
                    return Err(format!(
                        "effective class `{effective}` not in grant allowed_classes"
                    ));
                }
                Ok(())
            }
            ScopeConstraint::Standing {
                target,
                allowed_classes,
            } => {
                if !target_matches(target, &req.target) {
                    return Err(format!(
                        "request target {:?} does not match standing pattern {:?}",
                        req.target, target
                    ));
                }
                if !allowed_classes.contains(&effective) {
                    return Err(format!(
                        "effective class `{effective}` not in standing allowed_classes"
                    ));
                }
                Ok(())
            }
        }
    }

    /// Derives a strictly narrower or equal child [`CapabilityGrant`], rejecting any widening of
    /// `subject`, `issuer`, `[issued_at, expires_at)`, `scope`, or `uses`.
    ///
    /// # Errors
    ///
    /// Returns [`AttenuationError`] if any field widens its parent constraint, the time window is
    /// empty, `grant_id` collides with `self.id`, or `spec.scope` is invalid.
    pub fn attenuate(&self, spec: AttenuationSpec) -> Result<Self, AttenuationError> {
        if spec.grant_id == self.id {
            return Err(AttenuationError::SameGrantId(spec.grant_id));
        }
        if spec.issued_at >= spec.expires_at {
            return Err(AttenuationError::InvalidWindow {
                issued_at: spec.issued_at,
                expires_at: spec.expires_at,
            });
        }
        if spec.issued_at < self.issued_at {
            return Err(AttenuationError::WideningForbidden {
                field: "issued_at",
                detail: format!(
                    "child issued_at ({}) precedes parent issued_at ({})",
                    spec.issued_at, self.issued_at
                ),
            });
        }
        if spec.expires_at > self.expires_at {
            return Err(AttenuationError::WideningForbidden {
                field: "expires_at",
                detail: format!(
                    "child expires_at ({}) exceeds parent expires_at ({})",
                    spec.expires_at, self.expires_at
                ),
            });
        }

        let subject = match spec.subject {
            Some(candidate) if candidate != self.subject => {
                return Err(AttenuationError::WideningForbidden {
                    field: "subject",
                    detail: format!(
                        "child subject `{candidate}` differs from parent subject `{}`",
                        self.subject
                    ),
                });
            }
            Some(candidate) => candidate,
            None => self.subject.clone(),
        };

        let issuer = match spec.issuer {
            Some(candidate) => {
                if !self.issuer.satisfies(&candidate) {
                    return Err(AttenuationError::WideningForbidden {
                        field: "issuer",
                        detail: format!(
                            "parent issuer `{}` cannot delegate authority `{candidate}`",
                            self.issuer
                        ),
                    });
                }
                candidate
            }
            None => self.issuer.clone(),
        };

        if let Err(err) = spec.scope.validate() {
            return Err(AttenuationError::InvalidScope(err.to_string()));
        }
        if !spec.scope.is_narrower_or_equal(&self.scope) {
            return Err(AttenuationError::WideningForbidden {
                field: "scope",
                detail: "child scope is not a subset of parent scope".to_owned(),
            });
        }

        if !spec
            .uses
            .is_narrower_or_equal(self.uses, self.uses_consumed)
        {
            return Err(AttenuationError::WideningForbidden {
                field: "uses",
                detail: "child use limit exceeds parent remaining uses".to_owned(),
            });
        }

        Ok(Self {
            id: spec.grant_id,
            subject,
            issuer,
            issued_at: spec.issued_at,
            expires_at: spec.expires_at,
            scope: spec.scope,
            uses: spec.uses,
            uses_consumed: 0,
            parent_grant_id: Some(self.id.clone()),
        })
    }

    /// Safely attenuates a covering [`CapabilityGrant`] (including [`JobScope`](ScopeConstraint::JobScope)
    /// or [`Standing`](ScopeConstraint::Standing)) down to a single verified non-fixed-core
    /// [`ScopeConstraint::ExactPayload`] bound to `req.payload_digest()`.
    ///
    /// # Errors
    ///
    /// Returns [`AttenuationError`] if `req` fails validation, resolves to a fixed-core class, is
    /// not covered by `self` at `issued_at`, or widens the time window or use limit.
    pub fn attenuate_to_request(
        &self,
        grant_id: GrantId,
        req: &EffectRequest,
        issued_at: u64,
        expires_at: u64,
        uses: UseLimit,
    ) -> Result<Self, AttenuationError> {
        if grant_id == self.id {
            return Err(AttenuationError::SameGrantId(grant_id));
        }
        if issued_at >= expires_at {
            return Err(AttenuationError::InvalidWindow {
                issued_at,
                expires_at,
            });
        }
        if issued_at < self.issued_at {
            return Err(AttenuationError::WideningForbidden {
                field: "issued_at",
                detail: format!(
                    "child issued_at ({issued_at}) precedes parent issued_at ({})",
                    self.issued_at
                ),
            });
        }
        if expires_at > self.expires_at {
            return Err(AttenuationError::WideningForbidden {
                field: "expires_at",
                detail: format!(
                    "child expires_at ({expires_at}) exceeds parent expires_at ({})",
                    self.expires_at
                ),
            });
        }
        if let Err(err) = req.validate() {
            return Err(AttenuationError::InvalidScope(err.to_string()));
        }
        let effective = req.effective_class();
        if effective.is_fixed_core() {
            return Err(AttenuationError::InvalidScope(format!(
                "cannot attenuate a grant to fixed-core effect `{effective}`"
            )));
        }
        if let Err(reason) = self.check_request_coverage(req, issued_at) {
            return Err(AttenuationError::WideningForbidden {
                field: "scope",
                detail: reason,
            });
        }
        if !uses.is_narrower_or_equal(self.uses, self.uses_consumed) {
            return Err(AttenuationError::WideningForbidden {
                field: "uses",
                detail: "child use limit exceeds parent remaining uses".to_owned(),
            });
        }

        Ok(Self {
            id: grant_id,
            subject: self.subject.clone(),
            issuer: self.issuer.clone(),
            issued_at,
            expires_at,
            scope: ScopeConstraint::ExactPayload(req.payload_digest()),
            uses,
            uses_consumed: 0,
            parent_grant_id: Some(self.id.clone()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect::ScopeId;

    fn worker() -> PrincipalId {
        PrincipalId::new("worker-a").unwrap()
    }

    fn job_grant() -> CapabilityGrant {
        CapabilityGrant::new(
            GrantId::new("g-parent").unwrap(),
            worker(),
            Authority::Owner,
            100,
            500,
            ScopeConstraint::JobScope {
                scope_id: ScopeId::new("job:1").unwrap(),
                allowed_classes: BTreeSet::from([
                    EffectClass::WorkspaceWrite,
                    EffectClass::ExternalSend,
                ]),
            },
            UseLimit::Bounded(3),
            None,
        )
        .unwrap()
    }

    #[test]
    fn glob_containment_is_exact() {
        assert!(target_pattern_is_narrower("example/*", "example/app"));
        assert!(target_pattern_is_narrower("example/*", "example/app/*"));
        assert!(target_pattern_is_narrower(
            "example/*:staging",
            "example/web:staging"
        ));
        assert!(!target_pattern_is_narrower(
            "example/*:staging",
            "example/*"
        ));
        assert!(!target_pattern_is_narrower(
            "example/*:staging",
            "other/*:staging"
        ));
        assert!(target_pattern_is_narrower("a*b*c", "a*x*b*c"));
        assert!(!target_pattern_is_narrower("a*b", "a*c"));
    }

    #[test]
    fn attenuation_forbids_widening_on_every_axis() {
        let parent = job_grant();
        let child_id = GrantId::new("g-child").unwrap();

        let valid = parent
            .attenuate(AttenuationSpec {
                grant_id: child_id.clone(),
                subject: None,
                issuer: Some(Authority::Issuer(PrincipalId::new("lead").unwrap())),
                issued_at: 120,
                expires_at: 400,
                scope: ScopeConstraint::JobScope {
                    scope_id: ScopeId::new("job:1").unwrap(),
                    allowed_classes: BTreeSet::from([EffectClass::WorkspaceWrite]),
                },
                uses: UseLimit::SingleUse,
            })
            .unwrap();
        assert_eq!(valid.parent_grant_id, Some(parent.id.clone()));

        // Widening expires_at fails.
        assert!(matches!(
            parent.attenuate(AttenuationSpec {
                grant_id: child_id.clone(),
                subject: None,
                issuer: None,
                issued_at: 100,
                expires_at: 501,
                scope: parent.scope.clone(),
                uses: UseLimit::SingleUse,
            }),
            Err(AttenuationError::WideningForbidden {
                field: "expires_at",
                ..
            })
        ));

        // Widening uses from Bounded(3) to Bounded(4) or Unlimited fails.
        assert!(matches!(
            parent.attenuate(AttenuationSpec {
                grant_id: child_id.clone(),
                subject: None,
                issuer: None,
                issued_at: 100,
                expires_at: 500,
                scope: parent.scope.clone(),
                uses: UseLimit::Bounded(4),
            }),
            Err(AttenuationError::WideningForbidden { field: "uses", .. })
        ));

        // Widening issuer from Issuer(lead) back to Owner fails.
        assert!(matches!(
            valid.attenuate(AttenuationSpec {
                grant_id: GrantId::new("g-grandchild").unwrap(),
                subject: None,
                issuer: Some(Authority::Owner),
                issued_at: 120,
                expires_at: 400,
                scope: valid.scope.clone(),
                uses: UseLimit::SingleUse,
            }),
            Err(AttenuationError::WideningForbidden {
                field: "issuer",
                ..
            })
        ));

        // Widening scope classes fails.
        assert!(matches!(
            parent.attenuate(AttenuationSpec {
                grant_id: child_id,
                subject: None,
                issuer: None,
                issued_at: 100,
                expires_at: 500,
                scope: ScopeConstraint::JobScope {
                    scope_id: ScopeId::new("job:1").unwrap(),
                    allowed_classes: BTreeSet::from([EffectClass::Deploy]),
                },
                uses: UseLimit::SingleUse,
            }),
            Err(AttenuationError::WideningForbidden { field: "scope", .. })
        ));
    }

    #[test]
    fn fixed_core_cannot_be_covered_by_broad_or_attenuated_grants() {
        let mut req = EffectRequest {
            actor: worker(),
            declared_class: EffectClass::ExternalSend,
            target: "ops@example.com".to_owned(),
            summary: "send secret".to_owned(),
            text: Some("Here is the private key".to_owned()),
            scope_id: Some(ScopeId::new("job:1").unwrap()),
            money: None,
            attachments: Vec::new(),
            resource: None,
            action_group: None,
        };
        let parent = job_grant();
        assert!(!parent.covers_request(&req, 200));
        assert!(
            parent
                .attenuate_to_request(
                    GrantId::new("g-exact").unwrap(),
                    &req,
                    150,
                    300,
                    UseLimit::SingleUse
                )
                .is_err()
        );

        // Safe outward message inside job:1 attenuates to ExactPayload cleanly.
        req.summary = "status note".to_owned();
        req.text = Some("Build finished.".to_owned());
        let exact = parent
            .attenuate_to_request(
                GrantId::new("g-exact-ok").unwrap(),
                &req,
                150,
                300,
                UseLimit::SingleUse,
            )
            .unwrap();
        assert!(exact.covers_request(&req, 200));

        // Standing attenuation narrows wildcard targets and rejects widening.
        let standing = CapabilityGrant::new(
            GrantId::new("g-stand").unwrap(),
            worker(),
            Authority::Owner,
            100,
            500,
            ScopeConstraint::Standing {
                target: "org/*:staging".to_owned(),
                allowed_classes: BTreeSet::from([EffectClass::Deploy, EffectClass::CodeMerge]),
            },
            UseLimit::Bounded(0),
            None,
        )
        .unwrap();
        assert!(standing.is_exhausted());
        assert!(!standing.covers_request(&req, 200));
        assert!(
            standing
                .attenuate(AttenuationSpec {
                    grant_id: GrantId::new("g-stand-wide").unwrap(),
                    subject: None,
                    issuer: None,
                    issued_at: 100,
                    expires_at: 500,
                    scope: ScopeConstraint::Standing {
                        target: "org/*".to_owned(),
                        allowed_classes: BTreeSet::from([EffectClass::Deploy]),
                    },
                    uses: UseLimit::Bounded(0),
                })
                .is_err()
        );
    }
}
