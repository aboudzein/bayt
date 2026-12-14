//! Validated identifiers for Spaces, Scopes, agents and people, and the ordered [`MessageId`].
//!
//! String identifiers are opaque to the crate: it only compares and orders them. They are kept to
//! a small ASCII alphabet so they can be logged, used as map keys and embedded in a lane key
//! without escaping.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::IdError;

/// Maximum length of a string identifier, in bytes.
pub const ID_MAX_LEN: usize = 128;

fn validate(value: &str) -> Result<(), IdError> {
    let Some(first) = value.chars().next() else {
        return Err(IdError::Empty);
    };
    if value.len() > ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: ID_MAX_LEN,
            found: value.len(),
        });
    }
    if !first.is_ascii_alphanumeric() {
        return Err(IdError::LeadingCharacter { ch: first });
    }
    for (position, ch) in value.char_indices() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':')) {
            return Err(IdError::InvalidCharacter { ch, position });
        }
    }
    Ok(())
}

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Validates and wraps an identifier.
            ///
            /// # Errors
            ///
            /// [`IdError`] when the value is empty, longer than [`ID_MAX_LEN`] bytes, does not
            /// start with an ASCII letter or digit, or contains a character outside
            /// `[A-Za-z0-9._:-]`.
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                validate(&value)?;
                Ok(Self(value))
            }

            /// The identifier as a string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, IdError> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.pad(&self.0)
            }
        }
    };
}

string_id! {
    /// A participant that takes turns: the owner's assistant or any configured agent.
    AgentId
}

string_id! {
    /// A person who writes messages. The crate never routes turns to people; it only needs to
    /// know that a message came from one.
    PersonId
}

string_id! {
    /// One conversation: a Channel (ongoing), a Thread or a Task (bounded).
    ScopeId
}

string_id! {
    /// A container for people, agents and Scopes.
    SpaceId
}

/// A message's position in its Scope's log.
///
/// Ids only need to be strictly increasing within a Scope; they do not need to be dense. A read
/// cursor compares them, so a larger id always means a later message.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct MessageId(u64);

impl MessageId {
    /// Wraps a raw message id.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw message id.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_plain_alphabet() {
        for ok in ["assistant", "agent:critic", "C042", "launch-plan", "a.b_c"] {
            assert_eq!(AgentId::new(ok).unwrap().as_str(), ok);
        }
    }

    #[test]
    fn refuses_empty_long_and_odd_characters() {
        assert_eq!(ScopeId::new(""), Err(IdError::Empty));
        assert!(matches!(
            ScopeId::new("x".repeat(ID_MAX_LEN + 1)),
            Err(IdError::TooLong { .. })
        ));
        assert_eq!(
            SpaceId::new("-lead"),
            Err(IdError::LeadingCharacter { ch: '-' })
        );
        assert_eq!(
            PersonId::new("a b"),
            Err(IdError::InvalidCharacter {
                ch: ' ',
                position: 1
            })
        );
        assert!(AgentId::new("agent\u{200b}").is_err());
    }

    #[test]
    fn serde_validates_on_the_way_in() {
        let id: AgentId = serde_json::from_str("\"critic\"").unwrap();
        assert_eq!(id.as_str(), "critic");
        assert!(serde_json::from_str::<AgentId>("\"bad id\"").is_err());
        assert_eq!(serde_json::to_string(&MessageId::new(7)).unwrap(), "7");
    }

    #[test]
    fn message_ids_order_numerically() {
        assert!(MessageId::new(9) < MessageId::new(10));
        assert_eq!(MessageId::new(42).to_string(), "#42");
    }
}
