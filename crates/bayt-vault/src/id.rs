//! Validated ASCII identifiers (`VaultId`, `SecretName`, `DeviceId`), monotonic `KeyEpoch` and
//! `Version` counters, canonical constant-time SHA-256 `ContentDigest` values, and length-prefixed
//! byte encoding helpers.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::{CounterKind, IdError};

/// Maximum byte length of validated identifiers (`VaultId`, `SecretName`, and `DeviceId`).
pub const ID_MAX_LEN: usize = 128;

/// Default domain tag used by [`ContentDigest::of_bytes`].
pub const CONTENT_DIGEST_TAG: &str = "bayt-vault-content-v1";

fn validate_general_id(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: ID_MAX_LEN,
            found: text.len(),
        });
    }
    if text.contains("..") || text.contains('/') || text.contains('\\') {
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
        } else if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-')) {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

fn validate_secret_name(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: ID_MAX_LEN,
            found: text.len(),
        });
    }
    if text.contains("..") || text.contains('/') || text.contains('\\') {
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
            if !(ch.is_ascii_lowercase() || ch.is_ascii_digit()) {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-') {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    if let Some(last) = text.chars().next_back()
        && !(last.is_ascii_lowercase() || last.is_ascii_digit())
    {
        return Err(IdError::TrailingCharacter { ch: last });
    }
    Ok(())
}

macro_rules! define_validated_id {
    ($(#[$meta:meta])* $name:ident, $label:literal, $validator:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validates and constructs a new identifier.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if validation fails.
            pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
                Self::parse(raw.as_ref())
            }

            /// Parses a string slice into a validated identifier.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if validation fails.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                $validator(text)?;
                Ok(Self(text.to_owned()))
            }

            /// Returns the identifier as a string slice.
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

define_validated_id!(
    /// Validated identifier for a vault (`1..=128` ASCII bytes, leading `[a-zA-Z0-9]`, remaining
    /// `[a-zA-Z0-9._:-]`, rejecting traversal and path separators).
    VaultId,
    "VaultId",
    validate_general_id
);

define_validated_id!(
    /// Strict lowercase kebab/alphanumeric identifier for a secret slot (`1..=128` ASCII bytes,
    /// leading and trailing `[a-z0-9]`, interior `[a-z0-9-]`, rejecting path traversal, uppercase,
    /// whitespace, and control characters).
    SecretName,
    "SecretName",
    validate_secret_name
);

define_validated_id!(
    /// Validated identifier for a wrapped device (`1..=128` ASCII bytes, leading `[a-zA-Z0-9]`,
    /// remaining `[a-zA-Z0-9._:-]`, rejecting traversal and path separators).
    DeviceId,
    "DeviceId",
    validate_general_id
);

macro_rules! define_monotonic_counter {
    ($(#[$meta:meta])* $name:ident, $kind:expr) => {
        $(#[$meta])*
        #[derive(
            Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(u64);

        impl $name {
            /// Uninitialized zero value (`0`), rejected where an active counter (`>= 1`) is
            /// required.
            pub const ZERO: Self = Self(0);

            /// First valid active value (`1`).
            pub const FIRST: Self = Self(1);

            /// Wraps a raw `u64` value.
            #[must_use]
            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            /// Returns the underlying `u64` value.
            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }

            /// Returns `true` when the counter is `0`.
            #[must_use]
            pub const fn is_zero(self) -> bool {
                self.0 == 0
            }

            /// Advances the counter strictly by `+1`.
            ///
            /// # Errors
            ///
            /// Returns [`IdError::Overflow`] if the counter is already `u64::MAX`.
            pub const fn next(self) -> Result<Self, IdError> {
                match self.0.checked_add(1) {
                    Some(next) => Ok(Self(next)),
                    None => Err(IdError::Overflow { kind: $kind }),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

define_monotonic_counter!(
    /// Monotonic 64-bit vault key rotation epoch (`1, 2, 3, ...`).
    KeyEpoch,
    CounterKind::KeyEpoch
);

define_monotonic_counter!(
    /// Monotonic 64-bit per-secret version (`1, 2, 3, ...`).
    Version,
    CounterKind::Version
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

pub(crate) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_and_device_ids_reject_traversal_and_bad_chars() {
        assert!(VaultId::new("vault-prod:01.us").is_ok());
        assert!(DeviceId::new("iphone-16-pro_01").is_ok());
        assert!(VaultId::new("").is_err());
        assert!(VaultId::new("-bad").is_err());
        assert!(VaultId::new("vault/../other").is_err());
        assert!(VaultId::new("vault/sub").is_err());
        assert!(VaultId::new("vault\\sub").is_err());
        assert!(VaultId::new("vault\n01").is_err());
        assert!(VaultId::new("a".repeat(ID_MAX_LEN + 1)).is_err());
    }

    #[test]
    fn secret_name_enforces_strict_kebab_alnum() {
        assert!(SecretName::new("openai-api-key").is_ok());
        assert!(SecretName::new("a1").is_ok());
        assert!(SecretName::new("0").is_ok());
        assert!(matches!(SecretName::new(""), Err(IdError::Empty)));
        assert!(matches!(
            SecretName::new("-leading"),
            Err(IdError::LeadingCharacter { .. })
        ));
        assert!(matches!(
            SecretName::new("trailing-"),
            Err(IdError::TrailingCharacter { .. })
        ));
        assert!(matches!(
            SecretName::new("OpenAI"),
            Err(IdError::LeadingCharacter { ch: 'O' })
        ));
        assert!(matches!(
            SecretName::new("openAI"),
            Err(IdError::InvalidCharacter {
                ch: 'A',
                position: 4
            })
        ));
        assert!(matches!(
            SecretName::new("a_b"),
            Err(IdError::InvalidCharacter { .. })
        ));
        assert!(matches!(
            SecretName::new("a.b"),
            Err(IdError::InvalidCharacter { .. })
        ));
        assert!(matches!(
            SecretName::new("a..b"),
            Err(IdError::TraversalForbidden)
        ));
        assert!(matches!(
            SecretName::new("a/b"),
            Err(IdError::TraversalForbidden)
        ));
        assert!(matches!(
            SecretName::new("a\tb"),
            Err(IdError::ControlCharacter { .. })
        ));
    }

    #[test]
    fn counters_advance_and_detect_overflow() {
        let e1 = KeyEpoch::ZERO.next().unwrap();
        assert_eq!(e1, KeyEpoch::FIRST);
        assert_eq!(e1.next().unwrap().get(), 2);
        assert_eq!(
            KeyEpoch::new(u64::MAX).next(),
            Err(IdError::Overflow {
                kind: CounterKind::KeyEpoch
            })
        );
        assert_eq!(
            Version::new(u64::MAX).next(),
            Err(IdError::Overflow {
                kind: CounterKind::Version
            })
        );
    }

    #[test]
    fn content_digest_rejects_uppercase_hex() {
        let raw = ContentDigest::sha256_raw(b"abc");
        assert_eq!(
            raw.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            ContentDigest::from_str(&raw.to_hex().to_uppercase()),
            Err(IdError::InvalidDigestHex { position: 0 })
        );
        assert_ne!(ContentDigest::of_bytes(b"abc"), raw);
    }
}
