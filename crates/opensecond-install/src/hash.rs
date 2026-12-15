//! Content hashing: canonical lowercase hexadecimal SHA-256 digests.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

use crate::error::HashError;

/// A 256-bit SHA-256 digest with a canonical lowercase 64-character hex spelling.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    /// Computes the SHA-256 digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        Self(digest.into())
    }

    /// Constructs a digest from raw 32-byte output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use std::fmt::Write as _;

        let mut out = String::with_capacity(64);
        for byte in self.0 {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl FromStr for ContentHash {
    type Err = HashError;

    /// Parses 64 lowercase hexadecimal characters. Uppercase hex is rejected so every digest has
    /// one canonical text form.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 64 {
            return Err(HashError::Length { found: text.len() });
        }
        let bytes = text.as_bytes();
        let mut out = [0_u8; 32];
        let (chunks, _) = bytes.as_chunks::<2>();
        for (idx, chunk) in chunks.iter().enumerate() {
            let hi =
                decode_lower_nibble(chunk[0]).ok_or(HashError::Character { position: idx * 2 })?;
            let lo = decode_lower_nibble(chunk[1]).ok_or(HashError::Character {
                position: idx * 2 + 1,
            })?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

const fn decode_lower_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHash({self})")
    }
}

impl Serialize for ContentHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ContentHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_digest_matches_known_sha256() {
        let hash = ContentHash::of(b"");
        assert_eq!(
            hash.to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(hash.to_hex().parse::<ContentHash>(), Ok(hash));
    }

    #[test]
    fn uppercase_and_wrong_lengths_are_rejected() {
        let upper = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        assert_eq!(
            upper.parse::<ContentHash>(),
            Err(HashError::Character { position: 0 })
        );
        assert_eq!(
            "abcd".parse::<ContentHash>(),
            Err(HashError::Length { found: 4 })
        );
    }
}
