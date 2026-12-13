//! Validated ASCII identifiers ([`NodeId`], [`WorkloadId`]), strictly lowercase
//! [`CapabilityTag`]s, and canonical constant-time SHA-256 [`ContentDigest`] values.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::IdError;

/// Maximum byte length of validated identifiers ([`NodeId`], [`WorkloadId`], and
/// [`CapabilityTag`]).
pub const ID_MAX_LEN: usize = 128;

/// Default domain tag used by [`ContentDigest::of_bytes`].
pub const CONTENT_DIGEST_TAG: &str = "bayt-fleet-content-v1";

fn validate_id(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: ID_MAX_LEN,
            found: text.len(),
        });
    }
    if text.contains("..") {
        return Err(IdError::TraversalForbidden);
    }
    for (idx, ch) in text.char_indices() {
        if ch.is_control() {
            return Err(IdError::ControlCharacter {
                codepoint: u32::from(ch),
                position: idx,
            });
        }
        if idx == 0 {
            if !ch.is_ascii_alphanumeric() {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-')) {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

fn validate_capability_tag(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: ID_MAX_LEN,
            found: text.len(),
        });
    }
    if text.contains("..") {
        return Err(IdError::TraversalForbidden);
    }
    for (idx, ch) in text.char_indices() {
        if ch.is_control() {
            return Err(IdError::ControlCharacter {
                codepoint: u32::from(ch),
                position: idx,
            });
        }
        if ch.is_ascii_uppercase() {
            return Err(IdError::UppercaseForbidden { ch, position: idx });
        }
        if idx == 0 {
            if !(ch.is_ascii_lowercase() || ch.is_ascii_digit()) {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_lowercase()
            || ch.is_ascii_digit()
            || matches!(ch, '.' | '_' | ':' | '/' | '-'))
        {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

macro_rules! define_validated_string {
    ($(#[$meta:meta])* $name:ident, $label:literal, $validator:path) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validates and constructs a new value from `raw`.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if empty, longer than [`ID_MAX_LEN`], containing `..`, or using
            /// disallowed or control characters.
            pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
                Self::parse(raw.as_ref())
            }

            /// Parses a string slice into a validated value.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if validation fails.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                $validator(text)?;
                Ok(Self(text.to_owned()))
            }

            /// Returns the underlying string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", $label, self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <Cow<'de, str>>::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_validated_string!(
    /// Validated identifier for a fleet node (`1..=128` ASCII bytes, leading `[a-zA-Z0-9]`,
    /// remaining `[a-zA-Z0-9._:/-]`, rejecting `..` traversal).
    NodeId,
    "NodeId",
    validate_id
);

define_validated_string!(
    /// Validated identifier for a schedulable workload or lease (`1..=128` ASCII bytes, leading
    /// `[a-zA-Z0-9]`, remaining `[a-zA-Z0-9._:/-]`, rejecting `..` traversal).
    WorkloadId,
    "WorkloadId",
    validate_id
);

define_validated_string!(
    /// Validated strictly lowercase capability tag advertised by nodes and required by workloads
    /// (for example `"macos"`, `"xcode"`, `"linux"`, `"gpu:rtx5090"`, or `"browser"`).
    CapabilityTag,
    "CapabilityTag",
    validate_capability_tag
);

/// Canonical 256-bit SHA-256 digest with constant-time equality (`subtle`) and strict lowercase
/// 64-character hexadecimal encoding.
#[derive(Clone, Copy)]
pub struct ContentDigest([u8; 32]);

impl ContentDigest {
    /// Computes the raw SHA-256 digest of `bytes`.
    #[must_use]
    pub fn sha256_raw(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Computes a domain-tagged, length-prefixed SHA-256 digest over `(tag, payload)`.
    ///
    /// Encodes `u64_be(tag.len()) || tag || u64_be(payload.len()) || payload`.
    #[must_use]
    pub fn of_tagged(tag: &str, payload: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(len_u64(tag.len()).to_be_bytes());
        hasher.update(tag.as_bytes());
        hasher.update(len_u64(payload.len()).to_be_bytes());
        hasher.update(payload);
        Self(hasher.finalize().into())
    }

    /// Computes a canonical tagged SHA-256 digest using [`CONTENT_DIGEST_TAG`].
    #[must_use]
    pub fn of_bytes(payload: &[u8]) -> Self {
        Self::of_tagged(CONTENT_DIGEST_TAG, payload)
    }

    /// Constructs a digest directly from 32 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Constructs a digest from a byte slice if its length is exactly 32.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::InvalidDigestLength`] if `bytes.len() != 32`.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, IdError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdError::InvalidDigestLength { found: bytes.len() })?;
        Ok(Self(arr))
    }

    /// Returns the raw 32-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        HEXLOWER.encode(&self.0)
    }
}

impl PartialEq for ContentDigest {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for ContentDigest {}

impl std::hash::Hash for ContentDigest {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialOrd for ContentDigest {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ContentDigest {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl FromStr for ContentDigest {
    type Err = IdError;

    /// Parses strictly 64 lowercase hexadecimal digits, rejecting uppercase letters.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 64 {
            return Err(IdError::InvalidDigestLength { found: text.len() });
        }
        let mut out = [0_u8; 32];
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        for (idx, pair) in pairs.iter().enumerate() {
            let hi =
                decode_lower_hex(pair[0]).ok_or(IdError::InvalidDigestHex { position: idx * 2 })?;
            let lo = decode_lower_hex(pair[1]).ok_or(IdError::InvalidDigestHex {
                position: idx * 2 + 1,
            })?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

const fn decode_lower_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentDigest({self})")
    }
}

impl Serialize for ContentDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

pub(crate) fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_u64(bytes.len()).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_and_workload_ids_validate_alphabet_and_traversal() {
        assert!(NodeId::new("linux-pc").is_ok());
        assert!(NodeId::new("macbook.m4_01:runner/a").is_ok());
        assert!(WorkloadId::new("task:5599/run-1").is_ok());

        assert_eq!(NodeId::new(""), Err(IdError::Empty));
        assert_eq!(
            NodeId::new("-leading-dash"),
            Err(IdError::LeadingCharacter { ch: '-' })
        );
        assert_eq!(
            NodeId::new("node/../escape"),
            Err(IdError::TraversalForbidden)
        );
        assert_eq!(
            NodeId::new("node\nbad"),
            Err(IdError::ControlCharacter {
                codepoint: 10,
                position: 4,
            })
        );
        assert_eq!(
            NodeId::new("bad$char"),
            Err(IdError::InvalidCharacter {
                ch: '$',
                position: 3,
            })
        );
        assert_eq!(
            NodeId::new("a".repeat(ID_MAX_LEN + 1)),
            Err(IdError::TooLong {
                max: ID_MAX_LEN,
                found: ID_MAX_LEN + 1,
            })
        );
    }

    #[test]
    fn capability_tags_enforce_strictly_lowercase_ascii() {
        for tag in [
            "macos",
            "xcode",
            "linux",
            "gpu:rtx5090",
            "browser",
            "arm64/v9",
        ] {
            assert!(CapabilityTag::new(tag).is_ok(), "tag {tag} should parse");
        }
        assert_eq!(
            CapabilityTag::new("MacOS"),
            Err(IdError::UppercaseForbidden {
                ch: 'M',
                position: 0,
            })
        );
        assert_eq!(
            CapabilityTag::new("gpu:RTX5090"),
            Err(IdError::UppercaseForbidden {
                ch: 'R',
                position: 4,
            })
        );
        assert_eq!(
            CapabilityTag::new(":leading"),
            Err(IdError::LeadingCharacter { ch: ':' })
        );
        assert_eq!(CapabilityTag::new("a..b"), Err(IdError::TraversalForbidden));
    }

    #[test]
    fn content_digest_strict_lowercase_hex_and_tag_isolation() {
        let raw = ContentDigest::sha256_raw(b"abc");
        assert_eq!(
            raw.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            ContentDigest::from_str(&raw.to_hex().to_uppercase()),
            Err(IdError::InvalidDigestHex { position: 0 })
        );
        assert_eq!(
            ContentDigest::from_str("abcd"),
            Err(IdError::InvalidDigestLength { found: 4 })
        );
        assert_ne!(ContentDigest::of_bytes(b"abc"), raw);
        let parsed: ContentDigest = raw.to_hex().parse().unwrap();
        assert_eq!(parsed, raw);
    }
}
