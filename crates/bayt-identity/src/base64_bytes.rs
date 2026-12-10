//! Fixed-length binary values that have no type of their own, written as base64url without
//! padding: a sealed pairing's CPace shares and confirmation tags.

use std::fmt;
use std::str::FromStr;

use crate::encoding::{DecodeError, base64url, from_base64url};

/// `N` bytes, whose text is base64url without padding, with one spelling (as every binary
/// value in the contract).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Base64Bytes<const N: usize>([u8; N]);

impl<const N: usize> Base64Bytes<N> {
    /// The value whose bytes are `bytes`.
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// Its bytes, by value.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; N] {
        self.0
    }
}

impl<const N: usize> From<[u8; N]> for Base64Bytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> fmt::Display for Base64Bytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base64url(&self.0))
    }
}

impl<const N: usize> fmt::Debug for Base64Bytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Base64Bytes({self})")
    }
}

impl<const N: usize> FromStr for Base64Bytes<N> {
    type Err = DecodeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        from_base64url(text).map(Self)
    }
}

#[cfg(feature = "serde")]
impl<const N: usize> serde::Serialize for Base64Bytes<N> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(feature = "serde")]
impl<'de, const N: usize> serde::Deserialize<'de> for Base64Bytes<N> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_read_back_and_have_one_spelling() {
        let value = Base64Bytes::new([0xff_u8; 32]);
        assert_eq!(value.to_string().len(), 43);
        assert_eq!(value.to_string().parse(), Ok(value));
        assert!("AAAA".parse::<Base64Bytes<32>>().is_err());
    }
}
