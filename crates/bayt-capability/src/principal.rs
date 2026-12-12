//! Principals and authority tiers: who acts and whose authority is required or delegated.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::display::is_invisible;
use crate::error::IdError;

/// Maximum byte length of a canonical [`PrincipalId`].
pub const PRINCIPAL_ID_MAX_LEN: usize = 64;

/// A validated principal identifier (`1..=64` ASCII bytes: leading `[a-z0-9]`, remaining
/// `[a-z0-9._-]`).
///
/// Control characters, invisible Unicode format characters, whitespace, and uppercase letters are
/// rejected at construction time so every principal has one canonical spelling.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId(String);

impl PrincipalId {
    /// Validates and constructs a [`PrincipalId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if empty, longer than [`PRINCIPAL_ID_MAX_LEN`] bytes, containing
    /// invisible or disallowed characters, or starting with punctuation.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
        Self::parse(raw.as_ref())
    }

    /// Parses a string slice into a [`PrincipalId`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if the string violates the principal identifier format.
    pub fn parse(text: &str) -> Result<Self, IdError> {
        if text.is_empty() {
            return Err(IdError::Empty);
        }
        if text.len() > PRINCIPAL_ID_MAX_LEN {
            return Err(IdError::TooLong {
                max: PRINCIPAL_ID_MAX_LEN,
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
                if !(ch.is_ascii_lowercase() || ch.is_ascii_digit()) {
                    return Err(IdError::LeadingCharacter { ch });
                }
            } else if !(ch.is_ascii_lowercase()
                || ch.is_ascii_digit()
                || matches!(ch, '.' | '_' | '-'))
            {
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

impl AsRef<str> for PrincipalId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for PrincipalId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrincipalId({:?})", self.0)
    }
}

impl Serialize for PrincipalId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PrincipalId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Who holds or must confer authority over an effect.
///
/// Forms a strict partial order of privilege:
/// - `Owner` dominates every authority tier.
/// - `Issuer(p)` satisfies `Issuer(p)` and `Autonomous`, never `Owner` or `Issuer(q)` for `q != p`.
/// - `Autonomous` satisfies only `Autonomous`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Authority {
    /// The human or root owner; mandatory for all fixed-core effects.
    Owner,
    /// A specific named external issuer or delegating authority.
    Issuer(PrincipalId),
    /// Pre-authorized autonomous execution without human elevation.
    Autonomous,
}

impl Authority {
    /// Returns `true` if this authority is [`Authority::Owner`].
    #[must_use]
    pub const fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }

    /// Returns `true` if this authority is [`Authority::Autonomous`].
    #[must_use]
    pub const fn is_autonomous(&self) -> bool {
        matches!(self, Self::Autonomous)
    }

    /// Returns the delegated issuer [`PrincipalId`] if this is [`Authority::Issuer`].
    #[must_use]
    pub const fn issuer_id(&self) -> Option<&PrincipalId> {
        match self {
            Self::Issuer(id) => Some(id),
            Self::Owner | Self::Autonomous => None,
        }
    }

    /// Returns `true` if `self` is at least as strong as `required`.
    ///
    /// - `Owner` satisfies any required authority.
    /// - `Issuer(a)` satisfies `Issuer(b)` iff `a == b`, and satisfies `Autonomous`.
    /// - `Autonomous` satisfies only `Autonomous`.
    #[must_use]
    pub fn satisfies(&self, required: &Self) -> bool {
        match (self, required) {
            (Self::Owner, _) | (_, Self::Autonomous) => true,
            (Self::Issuer(held), Self::Issuer(req)) => held == req,
            (Self::Issuer(_), Self::Owner) | (Self::Autonomous, Self::Owner | Self::Issuer(_)) => {
                false
            }
        }
    }
}

impl fmt::Display for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owner => f.write_str("owner"),
            Self::Issuer(id) => write!(f, "issuer:{id}"),
            Self::Autonomous => f.write_str("autonomous"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_id_validation_and_canonical_form() {
        let ok = PrincipalId::new("worker-01.prod_a").unwrap();
        assert_eq!(ok.as_str(), "worker-01.prod_a");
        assert_eq!(ok.to_string(), "worker-01.prod_a");

        assert_eq!(PrincipalId::parse(""), Err(IdError::Empty));
        assert!(matches!(
            PrincipalId::parse("-bad"),
            Err(IdError::LeadingCharacter { ch: '-' })
        ));
        assert!(matches!(
            PrincipalId::parse("Alice"),
            Err(IdError::LeadingCharacter { ch: 'A' })
        ));
        assert!(matches!(
            PrincipalId::parse("a\u{200B}b"),
            Err(IdError::InvisibleCharacter {
                codepoint: 0x200B,
                position: 1
            })
        ));
        assert!(matches!(
            PrincipalId::parse(&"a".repeat(PRINCIPAL_ID_MAX_LEN + 1)),
            Err(IdError::TooLong { .. })
        ));

        let json = serde_json::to_string(&ok).unwrap();
        assert_eq!(json, "\"worker-01.prod_a\"");
        assert_eq!(serde_json::from_str::<PrincipalId>(&json).unwrap(), ok);
        assert!(serde_json::from_str::<PrincipalId>("\"Upper\"").is_err());
    }

    #[test]
    fn authority_lattice_satisfies_invariant() {
        let alice = Authority::Issuer(PrincipalId::new("alice").unwrap());
        let bob = Authority::Issuer(PrincipalId::new("bob").unwrap());

        assert!(Authority::Owner.satisfies(&Authority::Owner));
        assert!(Authority::Owner.satisfies(&alice));
        assert!(Authority::Owner.satisfies(&Authority::Autonomous));

        assert!(!alice.satisfies(&Authority::Owner));
        assert!(alice.satisfies(&alice));
        assert!(!alice.satisfies(&bob));
        assert!(alice.satisfies(&Authority::Autonomous));

        assert!(!Authority::Autonomous.satisfies(&Authority::Owner));
        assert!(!Authority::Autonomous.satisfies(&alice));
        assert!(Authority::Autonomous.satisfies(&Authority::Autonomous));
    }
}
